#!/usr/bin/env python3
"""Cliente QMP mínimo (só biblioteca padrão) para o laboratório virtual.

Uso: qmp.py <socket> <comando> [args]
  screendump <arquivo.png>     captura a "tela física" da VM (o que um monitor real mostraria)
  keys <tecla> [<tecla>...]    pressiona teclas no teclado físico emulado (ex.: ret, spc)
  type <texto>                 digita texto ASCII no teclado físico emulado
  type-stdin                   idem, com o texto lido da entrada padrão (senhas: fora do argv e do ps)
  type-abnt2 <texto>           idem, para convidado com teclado ABNT2 (VM Windows pt-BR)
  click <x> <y> [larg alt]     clique esquerdo em coordenadas da tela (usb-tablet; padrão 1280x800)
  drag <x1> <y1> <x2> <y2>     arrasto com o botão esquerdo (borda de janela), na tela de 1280x800
  powerdown | quit | status
"""
import json
import socket
import sys
import time

KEYMAP = {" ": "spc", "\n": "ret", "-": "minus", ".": "dot", "/": "slash", ":": ("shift", "semicolon"),
          "_": ("shift", "minus"), "@": ("shift", "2")}

# O QMP envia posições físicas de tecla; no ABNT2 os símbolos ficam em outras posições que no US.
# A barra vem do teclado numérico, que gera "/" em qualquer layout e independe do NumLock.
ABNT2 = {" ": "spc", "\n": "ret", "-": "minus", "_": ("shift", "minus"), "=": "equal",
         "+": ("shift", "equal"), ".": "dot", ",": "comma", ";": "slash", ":": ("shift", "slash"),
         "/": "kp_divide", "\\": "less", "|": ("shift", "less"), "'": "grave_accent",
         '"': ("shift", "grave_accent"), "(": ("shift", "9"), ")": ("shift", "0"),
         "[": "bracket_right", "{": ("shift", "bracket_right"), "]": "backslash",
         "}": ("shift", "backslash"), "@": ("shift", "2"), "#": ("shift", "3"), "$": ("shift", "4"),
         "%": ("shift", "5"), "&": ("shift", "7"), "*": ("shift", "8"), "!": ("shift", "1"),
         "<": ("shift", "comma"), ">": ("shift", "dot")}


class Qmp:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(30)
        self.sock.connect(path)
        self.buf = b""
        self._read()  # saudação
        self.call("qmp_capabilities")

    def _read(self):
        while b"\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("QMP fechou")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line)

    def call(self, cmd, **args):
        msg = {"execute": cmd}
        if args:
            msg["arguments"] = args
        self.sock.sendall(json.dumps(msg).encode() + b"\n")
        while True:
            reply = self._read()
            if "event" in reply:
                continue
            if "error" in reply:
                raise RuntimeError(reply["error"].get("desc", reply["error"]))
            return reply.get("return")

    def keys(self, *names):
        self.call("send-key", keys=[{"type": "qcode", "data": n} for n in names])

    def move(self, x, y, width=1280, height=800):
        # O usb-tablet usa coordenadas absolutas de 0 a 32767 nos dois eixos.
        self.call("input-send-event", events=[
            {"type": "abs", "data": {"axis": "x", "value": x * 32767 // width}},
            {"type": "abs", "data": {"axis": "y", "value": y * 32767 // height}}])

    def button(self, down):
        self.call("input-send-event", events=[{"type": "btn", "data": {"down": down, "button": "left"}}])

    def click(self, x, y, width=1280, height=800):
        self.move(x, y, width, height)
        time.sleep(0.1)
        for down in (True, False):
            self.button(down)
            time.sleep(0.05)

    def drag(self, x1, y1, x2, y2):
        # Em passos: o Windows só redimensiona a janela com o ponteiro andando com o botão apertado.
        self.move(x1, y1)
        time.sleep(0.3)
        self.button(True)
        time.sleep(0.3)
        for i in range(1, 21):
            self.move(x1 + (x2 - x1) * i // 20, y1 + (y2 - y1) * i // 20)
            time.sleep(0.05)
        time.sleep(0.3)
        self.button(False)


def type_text(q, text, keymap=KEYMAP):
    for ch in text:
        if ch.isalpha() and ch.isupper():
            q.keys("shift", ch.lower())
        elif ch.isalnum():
            q.keys(ch)
        else:
            k = keymap.get(ch)
            if k is None:
                # Sem ecoar o caractere: o texto pode ser uma senha.
                raise ValueError("caractere sem mapeamento no layout")
            q.keys(*(k if isinstance(k, tuple) else (k,)))
        time.sleep(0.03)


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    q = Qmp(sys.argv[1])
    cmd, args = sys.argv[2], sys.argv[3:]
    if cmd == "screendump":
        q.call("screendump", filename=args[0], format="png")
    elif cmd == "keys":
        q.keys(*args)
    elif cmd == "type":
        type_text(q, " ".join(args))
    elif cmd == "type-stdin":
        type_text(q, sys.stdin.readline().rstrip("\n"))
    elif cmd == "type-abnt2":
        type_text(q, " ".join(args), ABNT2)
    elif cmd == "click":
        q.click(*(int(a) for a in args))
    elif cmd == "drag":
        q.drag(*(int(a) for a in args[:4]))
    elif cmd == "powerdown":
        q.call("system_powerdown")
    elif cmd == "quit":
        q.call("quit")
    elif cmd == "status":
        print(json.dumps(q.call("query-status")))
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main()
