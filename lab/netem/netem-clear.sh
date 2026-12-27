#!/usr/bin/env bash
# Remove a emulação aplicada por netem-profile.sh e devolve a interface ao qdisc padrão.
set -euo pipefail

usage() {
    echo "uso: $(basename "$0") [--dry-run] <interface>" >&2
    exit 2
}

die() {
    echo "erro: $*" >&2
    exit 2
}

dry_run=0
if [[ ${1:-} == --dry-run ]]; then
    dry_run=1
    shift
fi
[[ $# -eq 1 ]] || usage
iface=$1

[[ $iface =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || die "interface inválida: $iface"
[[ -e /sys/class/net/$iface ]] || die "interface inexistente: $iface"

# Só remove o netem que o netem-profile.sh instala (handle 1:): outro qdisc raiz
# pode ser configuração da bancada que este script não deve desfazer.
if ! tc qdisc show dev "$iface" | grep -q '^qdisc netem 1:'; then
    echo "nenhuma emulação netem-profile ativa em $iface"
    exit 0
fi

if ((dry_run)); then
    printf '%q ' tc qdisc del dev "$iface" root
    echo
    exit 0
fi
((EUID == 0)) || die "tc exige root (ou use --dry-run)"
tc qdisc del dev "$iface" root
tc qdisc show dev "$iface"
