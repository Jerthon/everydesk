#!/usr/bin/env bash
# Copia arquivos do host para a VM. Uso: scp.sh <nome> <destino-na-vm> <arquivo>...
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"
DEST=${2:?destino}
shift 2
# shellcheck disable=SC2046
exec scp -q $(ssh_opts | sed 's/-p /-P /') "$@" "lab@127.0.0.1:$DEST"
