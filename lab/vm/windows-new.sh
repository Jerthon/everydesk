#!/usr/bin/env bash
# Cria a VM Windows 11 Pro de teste a partir da ISO oficial da Microsoft (sem chave; não ativada).
# Uso: windows-new.sh <nome> <caminho-da-iso> [memória_MB=6144] [cpus=4]
# Contas "labadmin" (administrador) e "labuser" (Usuários da área de trabalho remota) com senhas
# aleatórias em <vm>/labadmin.password e <vm>/labuser.password (0600).
source "$(dirname "$0")/lib.sh"

NAME=${1:?nome da VM}
ISO=${2:?ISO do Windows 11}
MEM=${3:-6144}
CPUS=${4:-4}
[[ -f $ISO ]] || die "ISO não encontrada: $ISO"
DIR=$(vm_dir "$NAME")
[[ -e $DIR ]] && die "VM '$NAME' já existe em $DIR"
mkdir -p "$DIR/tpm" "$DIR/unattend"
chmod 700 "$DIR" "$DIR/tpm" "$DIR/unattend"

qemu-img create -q -f qcow2 "$DIR/disk.qcow2" 64G
cp /usr/share/edk2/ovmf/OVMF_VARS_4M.secboot.qcow2 "$DIR/OVMF_VARS.qcow2"
swtpm_setup --tpm2 --tpmstate "$DIR/tpm" --config "$(swtpm_config)" --create-ek-cert \
    --create-platform-cert --lock-nvram --overwrite >/dev/null

new_secret "$DIR/labadmin.password"
new_secret "$DIR/labuser.password"
# Mídia do autounattend: XML sem segredos + script de contas + senhas (0600 no host).
cp "$LAB_SRC/windows/autounattend.xml.in" "$DIR/unattend/autounattend.xml"
cp "$LAB_SRC/windows/setup-lab.ps1" "$DIR/unattend/setup-lab.ps1"
install -m 0600 "$DIR/labadmin.password" "$DIR/unattend/labadmin.txt"
install -m 0600 "$DIR/labuser.password" "$DIR/unattend/labuser.txt"
(umask 077; genisoimage -quiet -output "$DIR/unattend.iso" -volid UNATTEND -joliet -rock "$DIR/unattend")
echo "$ISO" > "$DIR/install-media"

SSH_PORT=$(free_port 2322)
RDP_PORT=$(free_port 13489)
cat > "$DIR/vm.conf" <<CONF
KIND=windows
MEM=$MEM
CPUS=$CPUS
SSH_PORT=$SSH_PORT
RDP_PORT=$RDP_PORT
EXTRA_FWD=""
CONF
echo "VM $NAME criada: RDP 127.0.0.1:$RDP_PORT. Ligue com windows-install.sh $NAME"
