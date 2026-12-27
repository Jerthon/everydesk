# Firmware do emulador USB HID da bancada EveryDesk para RP2040
# com CircuitPython e adafruit_hid. Uma linha JSON por comando; cada linha
# recebe uma resposta {"id": ..., "ok": true|false, "error": "..."}.
#
# Limitações conhecidas (não há como testar fora do hardware):
# - Sem toque: adafruit_hid não traz digitalizador; exigiria descritor HID
#   próprio em boot.py. O roteiro de testes pede toque, então essa parte segue pendente.
# - "type" usa KeyboardLayoutUS: só ASCII, e o host precisa estar com layout US
#   (em ABNT2 os símbolos saem trocados; letras e dígitos não mudam).
# - Movimentos maiores que 127 viram vários relatórios HID; o host vê vários eventos.
# - A coleta de lixo do CircuitPython pode atrasar um comando em alguns ms; a
#   referência de tempo da evidência é o log do ed-hid, não este firmware.
# - O hotplug pelo hub USB comutável é feito pela automação, não aqui.

import json
import time

import supervisor
import usb_cdc
import usb_hid
from adafruit_hid.keyboard import Keyboard
from adafruit_hid.keyboard_layout_us import KeyboardLayoutUS
from adafruit_hid.keycode import Keycode
from adafruit_hid.mouse import Mouse

# Controlar o emulador pela USB do próprio host em teste obriga a rodar o ed-hid
# nele. Com pinos UART (ex.: (board.GP0, board.GP1)) ligados a um adaptador na
# máquina da automação, o host em teste só enxerga teclado e mouse.
UART_PINS = None
MAX_LINE = 2048

# Regravar o drive CIRCUITPY recarregaria o código e reenumeraria o USB no meio de um ciclo.
supervisor.runtime.autoreload = False

BUTTONS = {
    "left": Mouse.LEFT_BUTTON,
    "right": Mouse.RIGHT_BUTTON,
    "middle": Mouse.MIDDLE_BUTTON,
}

keyboard = Keyboard(usb_hid.devices)
layout = KeyboardLayoutUS(keyboard)
mouse = Mouse(usb_hid.devices)


def open_channel():
    if UART_PINS is not None:
        import busio

        return busio.UART(UART_PINS[0], UART_PINS[1], baudrate=115200, timeout=0.05)
    if usb_cdc.data is not None:
        usb_cdc.data.timeout = 0.05
    return usb_cdc.data


def keycodes(names):
    codes = []
    for name in names:
        # getattr com texto vindo da serial: só nomes públicos em maiúsculas,
        # para não alcançar outros atributos da classe.
        valid = isinstance(name, str) and name.isupper() and not name.startswith("_")
        code = getattr(Keycode, name, None) if valid else None
        if not isinstance(code, int):
            raise ValueError("tecla desconhecida: " + str(name))
        codes.append(code)
    return codes


def execute(message):
    cmd = message.get("cmd")
    if cmd == "ping":
        return
    if cmd == "key":
        codes = keycodes(message["keys"])
        action = message.get("action", "tap")
        if action == "tap":
            keyboard.send(*codes)
        elif action == "press":
            keyboard.press(*codes)
        elif action == "release":
            keyboard.release(*codes)
        else:
            raise ValueError("ação desconhecida: " + str(action))
    elif cmd == "type":
        layout.write(message["text"])
    elif cmd == "move":
        mouse.move(x=int(message["dx"]), y=int(message["dy"]))
    elif cmd == "click":
        mouse.click(BUTTONS[message.get("button", "left")])
    elif cmd == "scroll":
        mouse.move(wheel=int(message["amount"]))
    elif cmd == "release_all":
        keyboard.release_all()
        mouse.release_all()
    else:
        raise ValueError("comando desconhecido: " + str(cmd))


def reply(channel, message_id, error=None):
    answer = {"id": message_id, "ok": error is None}
    if error is not None:
        answer["error"] = error
    channel.write((json.dumps(answer) + "\n").encode())


def handle(channel, line):
    message_id = None
    try:
        message = json.loads(line.decode("utf-8"))
        message_id = message.get("id")
        execute(message)
        reply(channel, message_id)
    except Exception as err:  # o host precisa saber de qualquer falha, de qualquer tipo
        # Nunca deixar tecla ou botão presos depois de um comando que falhou no meio.
        keyboard.release_all()
        mouse.release_all()
        reply(channel, message_id, str(err))


def main():
    channel = open_channel()
    if channel is None:
        # boot.py não habilitou a serial de dados e não há UART: nada a fazer.
        while True:
            time.sleep(1)
    pending = b""
    while True:
        chunk = channel.read(channel.in_waiting or 1)
        if not chunk:
            continue
        pending += chunk
        while b"\n" in pending:
            line, pending = pending.split(b"\n", 1)
            line = line.strip()
            if line:
                handle(channel, line)
        if len(pending) > MAX_LINE:
            pending = b""
            reply(channel, None, "linha longa demais")


main()
