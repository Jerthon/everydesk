#!/usr/bin/env bash
# Um ciclo da PoC G, chamado por lab-nightly.yml enquanto a captura física e a sonda
# de integridade rodam por fora: bloquear a sessão no host, conectar, manter a sessão durante os
# transientes, derrubar o transporte de forma abrupta e, se configurado, retomar presencialmente.
# Contrato: 0 = ciclo executado, 1 = falha do produto, 2 = bancada quebrada.
set -euo pipefail

usage() {
    echo "uso: $0 --host <host> --cycle <n>" >&2
    exit 2
}

host="" cycle=""
while [ $# -gt 0 ]; do
    case "$1" in
        --host) host=${2:-}; shift 2 ;;
        --cycle) cycle=${2:-}; shift 2 ;;
        *) usage ;;
    esac
done
[[ "$host" =~ ^[A-Za-z0-9.-]+$ && "$cycle" =~ ^[0-9]+$ ]] || usage

cli=${EVERYDESK_CLI:-everydesk-cli}
profile=${LAB_PROFILE:-lab-privado}
hold=${LAB_HOLD_SECONDS:-60}
ssh_user=${LAB_SSH_USER:-lab}
evidence=${LAB_EVIDENCE_DIR:-${RUNNER_TEMP:-/tmp}/evidence/handoff}/ciclo-$cycle
mkdir -p "$evidence"
command -v "$cli" >/dev/null 2>&1 || { echo "everydesk-cli não encontrado" >&2; exit 2; }
[ -n "${LAB_RDP_PASSWORD:-}" ] || { echo "LAB_RDP_PASSWORD não definido" >&2; exit 2; }
[[ "$hold" =~ ^[0-9]+$ ]] || usage

remote() { ssh -o BatchMode=yes -o ConnectTimeout=10 "$ssh_user@$host" "$@"; }

# 1. Bloqueio pelo mecanismo normal do SO (nunca Super+L injetado).
remote loginctl lock-sessions || { echo "falha ao bloquear a sessão no host" >&2; exit 2; }
sleep 3

# 2. Conexão mantida aberta; o encerramento abrupto no fim é um dos transientes exigidos.
printf '%s\n' "$LAB_RDP_PASSWORD" | "$cli" --no-vault connect "$profile" --password-stdin --json \
    --frames 1000000 --timeout $((hold + 60)) >"$evidence/events.jsonl" 2>"$evidence/stderr.log" &
client=$!

connected=0
for _ in $(seq 1 30); do
    if grep -q '"type":"connected"' "$evidence/events.jsonl" 2>/dev/null; then
        connected=1
        break
    fi
    if ! kill -0 "$client" 2>/dev/null; then
        break
    fi
    sleep 1
done
if [ "$connected" -ne 1 ]; then
    kill "$client" 2>/dev/null || true
    wait "$client" 2>/dev/null || true
    echo "ciclo $cycle: a sessão remota não foi estabelecida" >&2
    exit 1
fi

# 3. Transientes físicos (hotplug, dock, DPMS, VT) vêm do hardware da bancada, se houver gancho.
if [ -n "${LAB_TRANSIENTS_CMD:-}" ]; then
    $LAB_TRANSIENTS_CMD "$cycle" || { kill "$client" 2>/dev/null || true; exit 2; }
else
    sleep "$hold"
fi

# 4. Queda abrupta do transporte: o host precisa manter cortina e bloqueio.
kill -9 "$client" 2>/dev/null || true
wait "$client" 2>/dev/null || true
sleep 5

# 5. Retomada presencial pelo emulador HID (senha digitada no greeter), quando configurada.
if [ -n "${LAB_RECLAIM_SCENARIO:-}" ]; then
    [ -n "${LAB_HID_PORT:-}" ] || { echo "LAB_HID_PORT não definido para o cenário de retomada" >&2; exit 2; }
    ed-hid run --port "$LAB_HID_PORT" --log "$evidence/hid.jsonl" "$LAB_RECLAIM_SCENARIO" \
        || { echo "falha no emulador HID" >&2; exit 2; }
fi
exit 0
