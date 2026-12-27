#!/usr/bin/env bash
# Espera o SSH da VM responder (cloud-init pronto). Uso: wait-ssh.sh <nome> [segundos=300]
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"
LIMIT=${2:-300}
for _ in $(seq "$LIMIT"); do
    # shellcheck disable=SC2046
    if ssh $(ssh_opts) -o BatchMode=yes lab@127.0.0.1 true 2>/dev/null; then
        echo "SSH de $VM_NAME pronto"
        exit 0
    fi
    sleep 1
done
die "SSH de $VM_NAME não respondeu em ${LIMIT}s (veja $VM_DIR/serial.log)"
