#!/usr/bin/env bash
# Driver de conexão da suíte de interoperabilidade (T-160), chamado por lab-nightly.yml.
# Contrato das ferramentas de laboratório: 0 = sucesso, 1 = falha do produto (a bancada segue
# coletando), 2 = bancada quebrada (o job aborta).
set -euo pipefail

usage() {
    echo "uso: $0 --target <perfil> --report <arquivo.json> [--frames N] [--timeout S]" >&2
    exit 2
}

target="" report="" frames=3 timeout=60
while [ $# -gt 0 ]; do
    case "$1" in
        --target) target=${2:-}; shift 2 ;;
        --report) report=${2:-}; shift 2 ;;
        --frames) frames=${2:-}; shift 2 ;;
        --timeout) timeout=${2:-}; shift 2 ;;
        *) usage ;;
    esac
done
# O nome do perfil vai para o relatório JSON sem escape: só caracteres que não precisam dele.
[[ "$target" =~ ^[A-Za-z0-9._-]+$ ]] || usage
[ -n "$report" ] || usage
[[ "$frames" =~ ^[0-9]+$ && "$timeout" =~ ^[0-9]+$ ]] || usage

cli=${EVERYDESK_CLI:-everydesk-cli}
command -v "$cli" >/dev/null 2>&1 || { echo "everydesk-cli não encontrado (defina EVERYDESK_CLI)" >&2; exit 2; }
if [ -z "${LAB_RDP_PASSWORD:-}" ]; then
    echo "LAB_RDP_PASSWORD não definido" >&2
    exit 2
fi

dir=$(dirname "$report")
mkdir -p "$dir"
shot="$dir/screenshot.png"
events="$dir/events.jsonl"

# A senha vai por stdin: nunca aparece em argv, no relatório nem nos eventos (o cliente os redige).
set +e
printf '%s\n' "$LAB_RDP_PASSWORD" | "$cli" --no-vault connect "$target" \
    --password-stdin --json --frames "$frames" --timeout "$timeout" --screenshot "$shot" \
    >"$events" 2>"$dir/stderr.log"
rc=$?
set -e

# Saída do everydesk-cli: 0 ok, 1 falha de conexão, 2 uso/política, 3 tempo esgotado.
case $rc in
    0) verdict=PASS out=0 ;;
    1 | 3) verdict=FAIL out=1 ;;
    *) verdict=ERROR out=2 ;;
esac
codes=$(grep -o '"ED-[A-Z]*-[0-9]*"' "$events" 2>/dev/null | tr -d '"' | sort -u | paste -sd, - || true)
screenshot=null
[ -s "$shot" ] && screenshot='"screenshot.png"'
printf '{"target":"%s","verdict":"%s","cli_exit":%d,"codes":"%s","screenshot":%s}\n' \
    "$target" "$verdict" "$rc" "$codes" "$screenshot" >"$report"
exit "$out"
