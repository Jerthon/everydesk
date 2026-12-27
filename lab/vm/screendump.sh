#!/usr/bin/env bash
# Captura a "tela física" da VM em PNG. Uso: screendump.sh <nome> <arquivo.png>
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"
OUT=$(realpath -m "${2:?arquivo de saída}")
python3 -I "$LAB_SRC/qmp.py" "$VM_DIR/qmp.sock" screendump "$OUT"
echo "$OUT"
