#!/usr/bin/env python3
"""Troca de arquivos com uma VM do laboratório pela rede user do QEMU (o host é 10.0.2.2 na VM).

Uso: http-exchange.py <porta> <dir-de-entrada> <dir-de-saída>
  GET  /<nome>         entrega <dir-de-entrada>/<nome> (só arquivos do primeiro nível)
  PUT  /upload/<nome>  grava em <dir-de-saída>/<nome>

Escuta só em 127.0.0.1: nada fica exposto na LAN, e só a VM (via NAT do QEMU) e o próprio usuário
alcançam a porta. Nomes restritos a [A-Za-z0-9._-] para não haver travessia de diretório.
"""
import http.server
import re
import sys
from pathlib import Path

NAME = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
MAX_UPLOAD = 512 * 1024 * 1024
TYPES = {".ps1": "text/plain; charset=utf-8", ".txt": "text/plain; charset=utf-8",
         ".wxs": "application/xml"}


class Handler(http.server.BaseHTTPRequestHandler):
    src: Path
    dst: Path

    def _name(self, prefix):
        name = self.path.removeprefix(prefix)
        return name if self.path.startswith(prefix) and NAME.match(name) and name not in (".", "..") else None

    def do_GET(self):
        name = self._name("/")
        path = self.src / name if name else None
        if path is None or not path.is_file():
            self.send_error(404)
            return
        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", TYPES.get(path.suffix, "application/octet-stream"))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_PUT(self):
        name = self._name("/upload/")
        length = int(self.headers.get("Content-Length", "0"))
        if name is None or not 0 <= length <= MAX_UPLOAD:
            self.send_error(400)
            return
        tmp = self.dst / f".{name}.part"
        with tmp.open("wb") as out:
            remaining = length
            while remaining:
                chunk = self.rfile.read(min(remaining, 1 << 20))
                if not chunk:
                    break
                out.write(chunk)
                remaining -= len(chunk)
        if remaining:
            tmp.unlink(missing_ok=True)
            self.send_error(400)
            return
        tmp.rename(self.dst / name)
        self.send_response(201)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.command, self.path))


def main():
    if len(sys.argv) != 4:
        print(__doc__)
        sys.exit(2)
    Handler.src = Path(sys.argv[2]).resolve()
    Handler.dst = Path(sys.argv[3]).resolve()
    Handler.dst.mkdir(parents=True, exist_ok=True)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
