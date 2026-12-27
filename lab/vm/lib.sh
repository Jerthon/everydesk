# Funções comuns do laboratório virtual (T-009 virtual). Tudo roda como usuário comum: QEMU com KVM,
# rede user-mode e portas encaminhadas só em 127.0.0.1, para nada do laboratório ficar exposto na LAN.
# Discos, senhas e sockets ficam em $LAB_DIR (fora do repositório, modo 0700).

set -euo pipefail

LAB_DIR=${EVERYDESK_LAB_DIR:-$HOME/.local/share/everydesk-lab}
LAB_SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
FEDORA_IMAGE=$LAB_DIR/images/Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2
LAB_KEY=$LAB_DIR/id_ed25519

die() { echo "erro: $*" >&2; exit 1; }

vm_dir() { echo "$LAB_DIR/vms/$1"; }

load_vm() {
    local dir
    dir=$(vm_dir "$1")
    [[ -f $dir/vm.conf ]] || die "VM '$1' não existe (crie com fedora-new.sh ou windows-new.sh)"
    # shellcheck source=/dev/null
    source "$dir/vm.conf"
    VM_NAME=$1
    VM_DIR=$dir
}

vm_running() {
    [[ -f $VM_DIR/qemu.pid ]] && kill -0 "$(cat "$VM_DIR/qemu.pid")" 2>/dev/null
}

# Senha aleatória gravada direto em arquivo 0600: nunca passa por argumento, eco ou log.
new_secret() {
    local file=$1
    (umask 077; python3 -I -c 'import secrets,string; a=string.ascii_letters+string.digits; print("Ed-"+"".join(secrets.choice(a) for _ in range(20)), end="")' > "$file")
}

ensure_lab_key() {
    mkdir -p "$LAB_DIR"
    chmod 700 "$LAB_DIR"
    [[ -f $LAB_KEY ]] || ssh-keygen -q -t ed25519 -N "" -C everydesk-lab -f "$LAB_KEY"
}

ssh_opts() {
    echo "-i $LAB_KEY -p $SSH_PORT -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$LAB_DIR/known_hosts -o ConnectTimeout=5 -o LogLevel=ERROR"
}

# Porta livre em 127.0.0.1 a partir de uma base, para várias VMs não colidirem. A porta de outra VM
# desligada também conta: a chave SSH dela fica no known_hosts com a porta, e a VM nova seria recusada.
free_port() {
    # shellcheck disable=SC2046
    python3 -I - "$1" $(sed -n 's/^[A-Z]*_PORT=//p' "$LAB_DIR"/vms/*/vm.conf 2>/dev/null) <<'PY'
import socket, sys
port = int(sys.argv[1])
taken = {int(p) for p in sys.argv[2:] if p.isdigit()}
while True:
    if port not in taken:
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                print(port)
                break
            except OSError:
                pass
    port += 1
PY
}

# CA local do swtpm dentro do laboratório: o padrão do pacote usa /var/lib/swtpm-localca, que exige root.
swtpm_config() {
    local dir=$LAB_DIR/swtpm
    mkdir -p "$dir/localca"
    chmod 700 "$dir" "$dir/localca"
    cat > "$dir/swtpm-localca.conf" <<CONF
statedir = $dir/localca
signingkey = $dir/localca/signkey.pem
issuercert = $dir/localca/issuercert.pem
certserial = $dir/localca/certserial
CONF
    cat > "$dir/swtpm-localca.options" <<CONF
--platform-manufacturer EveryDeskLab
--platform-version 2.1
--platform-model QEMU
CONF
    cat > "$dir/swtpm_setup.conf" <<CONF
create_certs_tool = /usr/bin/swtpm_localca
create_certs_tool_config = $dir/swtpm-localca.conf
create_certs_tool_options = $dir/swtpm-localca.options
CONF
    echo "$dir/swtpm_setup.conf"
}
