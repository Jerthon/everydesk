#!/usr/bin/env bash
# Liga a VM Windows com a mídia de instalação e passa pelo "Pressione qualquer tecla para iniciar do
# CD" (o carregador da Microsoft espera uma tecla; sem ela o firmware cai no disco vazio).
# Uso: windows-install.sh <nome>
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"
"$LAB_SRC/start.sh" "$VM_NAME"
for _ in $(seq 40); do
    python3 -I "$LAB_SRC/qmp.py" "$VM_DIR/qmp.sock" keys ret >/dev/null 2>&1 || true
    sleep 0.5
done
# O instalador novo do 24H2 pede chave mesmo com a edição escolhida no autounattend; Tab+Enter aciona
# "Não tenho uma chave de produto" (VM de teste, não ativada). A espera cobre o carregamento do WinPE.
sleep 25
python3 -I "$LAB_SRC/qmp.py" "$VM_DIR/qmp.sock" keys tab
sleep 1
python3 -I "$LAB_SRC/qmp.py" "$VM_DIR/qmp.sock" keys ret
echo "Instalação em andamento; acompanhe com screendump.sh $VM_NAME <arquivo.png>"
