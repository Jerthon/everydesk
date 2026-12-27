#!/usr/bin/env python3
"""Impressão SHA-256 do certificado TLS de um servidor RDP, por um canal independente do cliente
EveryDesk (biblioteca padrão do Python), para conferir a fixação no laboratório.

Uso: rdp-cert.py <host> <porta>
Faz a negociação X.224 pedindo TLS/CredSSP, abre o TLS sem validar (só para ler o certificado) e
encerra antes de qualquer credencial.
"""
import hashlib
import socket
import ssl
import struct
import sys

PROTOCOL_SSL, PROTOCOL_HYBRID = 0x1, 0x2


def main():
    host, port = sys.argv[1], int(sys.argv[2])
    neg = struct.pack("<BBHI", 0x01, 0, 8, PROTOCOL_SSL | PROTOCOL_HYBRID)
    x224 = bytes([6 + len(neg), 0xE0, 0, 0, 0, 0, 0]) + neg
    tpkt = struct.pack(">BBH", 3, 0, 4 + len(x224)) + x224
    with socket.create_connection((host, port), timeout=10) as sock:
        sock.sendall(tpkt)
        header = sock.recv(4)
        length = struct.unpack(">H", header[2:4])[0]
        body = b""
        while len(body) < length - 4:
            body += sock.recv(length - 4 - len(body))
        neg_rsp = body[7:]
        if not neg_rsp or neg_rsp[0] != 0x02:
            print("servidor recusou a negociação TLS/CredSSP", file=sys.stderr)
            sys.exit(1)
        selected = struct.unpack("<I", neg_rsp[4:8])[0]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    digest = hashlib.sha256(der).hexdigest().upper()
    print(f"protocolo={'CredSSP' if selected & PROTOCOL_HYBRID else 'TLS'}")
    print("sha256=" + ":".join(digest[i:i + 2] for i in range(0, len(digest), 2)))


if __name__ == "__main__":
    main()
