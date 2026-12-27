# Roda antes do USB enumerar; só aqui dá para mudar as interfaces expostas.
import usb_cdc

# Porta serial de dados separada do console: um byte 0x03 chegando pelo console
# viraria Ctrl-C e derrubaria o firmware no meio de um ciclo da bancada.
usb_cdc.enable(console=True, data=True)

# Em bancada de produção, sem o drive CIRCUITPY o host em teste não monta um
# disco USB a cada hotplug do emulador. Editar o firmware passa a exigir o modo
# de segurança, por isso fica desligado por padrão.
# import storage
# storage.disable_usb_drive()
