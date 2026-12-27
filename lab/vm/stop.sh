#!/usr/bin/env bash
# Desliga a VM pedindo ACPI powerdown; se não desligar em 90 s, encerra o QEMU.
# Uso: stop.sh <nome>
source "$(dirname "$0")/lib.sh"

load_vm "${1:?nome da VM}"
if vm_running; then
    python3 -I "$LAB_SRC/qmp.py" "$VM_DIR/qmp.sock" powerdown || true
    for _ in $(seq 90); do
        vm_running || break
        sleep 1
    done
    vm_running && python3 -I "$LAB_SRC/qmp.py" "$VM_DIR/qmp.sock" quit || true
fi
[[ -f $VM_DIR/swtpm.pid ]] && kill "$(cat "$VM_DIR/swtpm.pid")" 2>/dev/null || true
rm -f "$VM_DIR/qemu.pid" "$VM_DIR/swtpm.pid"
echo "VM $VM_NAME desligada"
