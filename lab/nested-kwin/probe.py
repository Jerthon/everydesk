#!/usr/bin/env python3
"""Janela de prova do KWin aninhado: tela cheia numa cor só, registra teclas e cliques num arquivo.

Uso: probe.py <arquivo-de-registro> [conector]. Com o conector, a janela espera o monitor cujo conector
o contém (o monitor virtual do modo privado), ou é igual a ele com "=" na frente, e fica em tela cheia
nele. Linhas: "key <keyval> <keycode>" e "button <n> <x> <y>", com a posição relativa à janela.
"""

import sys

import gi

gi.require_version("Gdk", "4.0")
gi.require_version("Gtk", "4.0")
from gi.repository import Gdk, Gio, Gtk  # noqa: E402

# Cor que o teste procura no centro da tela (rdpd_portal.rs, constante PROBE).
CSS = "window { background: #d02090; }"


def main() -> None:
    log = open(sys.argv[1], "a", buffering=1, encoding="utf-8")
    connector = sys.argv[2] if len(sys.argv) > 2 else None

    def on_key(_controller, keyval, keycode, _state):
        log.write(f"key {Gdk.keyval_name(keyval)} {keycode}\n")
        return False

    def on_click(gesture, _presses, x, y):
        log.write(f"button {gesture.get_current_button()} {round(x)} {round(y)}\n")

    def on_activate(app):
        provider = Gtk.CssProvider()
        provider.load_from_string(CSS)
        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
        window = Gtk.ApplicationWindow(application=app, title="everydesk-probe")
        keys = Gtk.EventControllerKey()
        keys.connect("key-pressed", on_key)
        window.add_controller(keys)
        click = Gtk.GestureClick(button=0)
        click.connect("pressed", on_click)
        window.add_controller(click)
        window.connect("map", lambda _w: log.write("ready\n"))
        if connector is None:
            window.fullscreen()
            window.present()
            return
        monitors = Gdk.Display.get_default().get_monitors()
        placed = []

        def wanted(name):
            return name == connector[1:] if connector.startswith("=") else connector in name

        def place(*_args):
            for i in range(monitors.get_n_items()):
                monitor = monitors.get_item(i)
                if not placed and wanted(monitor.get_connector() or ""):
                    placed.append(monitor)
                    window.fullscreen_on_monitor(monitor)
                    window.present()

        monitors.connect("items-changed", place)
        place()

    # Uma segunda janela de prova roda junto com a primeira.
    app = Gtk.Application(application_id="org.everydesk.Probe", flags=Gio.ApplicationFlags.NON_UNIQUE)
    app.connect("activate", on_activate)
    app.run([])


if __name__ == "__main__":
    main()
