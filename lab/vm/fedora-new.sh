#!/usr/bin/env bash
# Cria uma VM Fedora 44 Cloud a partir da imagem oficial verificada (ver fedora-image.sh).
# Uso: fedora-new.sh <nome> [memória_MB=4096] [disco_GB=30] [cpus=2]
# Disco em overlay (a imagem base nunca muda), usuário "lab" com a chave do laboratório e sudo sem
# senha; a senha da conta (usada só para login PAM pelo RDP) fica em <vm>/password, modo 0600.
source "$(dirname "$0")/lib.sh"

NAME=${1:?nome da VM}
MEM=${2:-4096}
DISK=${3:-30}
CPUS=${4:-2}
[[ -f $FEDORA_IMAGE ]] || die "imagem base ausente; rode fedora-image.sh"
ensure_lab_key
DIR=$(vm_dir "$NAME")
[[ -e $DIR ]] && die "VM '$NAME' já existe em $DIR"
mkdir -p "$DIR"
chmod 700 "$DIR"

qemu-img create -q -f qcow2 -F qcow2 -b "$FEDORA_IMAGE" "$DIR/disk.qcow2" "${DISK}G"
new_secret "$DIR/password"
HASH=$(openssl passwd -6 -stdin < "$DIR/password")
PUB=$(cat "$LAB_KEY.pub")

cat > "$DIR/user-data" <<UD
#cloud-config
hostname: $NAME
users:
  - name: lab
    gecos: Conta de laboratório
    groups: [wheel]
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    lock_passwd: false
    passwd: "$HASH"
    ssh_authorized_keys:
      - $PUB
ssh_pwauth: false
# Atualização completa fica a cargo de cada cenário (KDE 6.8 vem dos updates).
package_update: false
UD
chmod 600 "$DIR/user-data"
printf 'instance-id: %s\nlocal-hostname: %s\n' "$NAME" "$NAME" > "$DIR/meta-data"
genisoimage -quiet -output "$DIR/seed.iso" -volid cidata -joliet -rock "$DIR/user-data" "$DIR/meta-data"
rm -f "$DIR/user-data"

SSH_PORT=$(free_port 2222)
RDP_PORT=$(free_port $((SSH_PORT + 11100)))
cat > "$DIR/vm.conf" <<CONF
KIND=fedora
MEM=$MEM
CPUS=$CPUS
SSH_PORT=$SSH_PORT
RDP_PORT=$RDP_PORT
# Portas extras "convidado:host" (ex.: "3390:13400"); host sempre em 127.0.0.1.
EXTRA_FWD=""
CONF
echo "VM $NAME criada: ssh 127.0.0.1:$SSH_PORT, RDP 127.0.0.1:$RDP_PORT"
