#!/usr/bin/env bash
# Aplica um perfil de rede da bancada com tc netem + tbf.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly PROFILES="${NETEM_PROFILES:-$SCRIPT_DIR/profiles.conf}"

usage() {
    cat >&2 <<EOF
uso: $(basename "$0") [--dry-run] <interface> <perfil>
     $(basename "$0") --list
perfis: $PROFILES
EOF
    exit 2
}

die() {
    echo "erro: $*" >&2
    exit 2
}

profile_lines() {
    grep -Ev '^[[:space:]]*(#|$)' "$PROFILES"
}

[[ -r $PROFILES ]] || die "arquivo de perfis ilegível: $PROFILES"

dry_run=0
case "${1:-}" in
    --list)
        [[ $# -eq 1 ]] || usage
        printf '%-16s %10s %7s %10s %10s\n' perfil taxa_kbit rtt_ms jitter_ms perda_pct
        profile_lines | awk '{ printf "%-16s %10s %7s %10s %10s\n", $1, $2, $3, $4, $5 }'
        exit 0
        ;;
    --dry-run)
        dry_run=1
        shift
        ;;
    -h | --help)
        usage
        ;;
esac
[[ $# -eq 2 ]] || usage
iface=$1
profile=$2

# Os valores viram argumentos do tc executado como root; só o formato esperado passa.
[[ $iface =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || die "interface inválida: $iface"
[[ $profile =~ ^[a-z0-9._-]+$ ]] || die "nome de perfil inválido: $profile"
[[ -e /sys/class/net/$iface ]] || die "interface inexistente: $iface"

line=$(profile_lines | awk -v name="$profile" '$1 == name { print; exit }')
[[ -n $line ]] || die "perfil desconhecido: $profile (veja --list)"
read -r _ rate_kbit rtt_ms jitter_ms loss_pct extra <<<"$line"
[[ -z ${extra:-} ]] || die "linha de perfil com campos demais: $line"
[[ $rate_kbit =~ ^[0-9]+$ && $rtt_ms =~ ^[0-9]+$ && $jitter_ms =~ ^[0-9]+$ ]] ||
    die "valores inválidos no perfil: $line"
[[ $loss_pct =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "perda inválida no perfil: $line"

if ((!dry_run && EUID != 0)); then
    die "tc exige root (ou use --dry-run para só exibir os comandos)"
fi

run() {
    if ((dry_run)); then
        printf '%q ' "$@"
        echo
    else
        "$@"
    fi
}

# Microssegundos para manter a aritmética inteira mesmo com RTT ímpar (1 ms -> 500 us por sentido).
delay_us=$((rtt_ms * 1000 / 2))
jitter_us=$((jitter_ms * 1000))

# limit alto: a fila padrão de 1000 pacotes descartaria tráfego em 100 Mbit/s com
# 100 ms de atraso, e essa perda não faz parte do perfil.
netem=(tc qdisc replace dev "$iface" root handle 1: netem limit 10000 delay "${delay_us}us")
if ((jitter_us > 0)); then
    # Jitter no netem reordena pacotes, como em enlaces reais congestionados.
    netem+=("${jitter_us}us" distribution normal)
fi
netem+=(loss "${loss_pct}%")
run "${netem[@]}"

if ((rate_kbit > 0)); then
    mtu=$(<"/sys/class/net/$iface/mtu")
    [[ $mtu =~ ^[0-9]+$ ]] || die "MTU ilegível em $iface"
    # burst de 10 ms de tráfego para o tbf não limitar pacote a pacote, e nunca
    # menor que um quadro inteiro: pacote maior que o balde é descartado (jumbo, loopback).
    burst=$((rate_kbit * 1000 / 8 / 100))
    if ((burst < mtu + 64)); then
        burst=$((mtu + 64))
    fi
    run tc qdisc replace dev "$iface" parent 1:1 handle 10: tbf rate "${rate_kbit}kbit" burst "$burst" latency 100ms
elif tc qdisc show dev "$iface" | grep -q '^qdisc tbf 10:'; then
    # Trocar para um perfil sem limite precisa remover o tbf deixado pelo perfil anterior.
    run tc qdisc del dev "$iface" parent 1:1 handle 10:
fi

if ((!dry_run)); then
    tc -s qdisc show dev "$iface"
fi
