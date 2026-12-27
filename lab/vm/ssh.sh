#!/usr/bin/env bash
# SSH na VM com a chave do laboratório. Uso: ssh.sh <nome> [comando...]
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"
shift
# shellcheck disable=SC2046
exec ssh $(ssh_opts) lab@127.0.0.1 "$@"
