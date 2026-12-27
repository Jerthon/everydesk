#!/usr/bin/env bash
# PRIVATE_EXISTING com NLA no KRdp 6.8 exclusivo, de ponta a ponta em VM (T-019, ADR-023):
#   1. instala agentd/agente de sessão/everydeskctl recém-compilados (sem refazer o RPM);
#   2. reprovisiona o endpoint KRdp pelo agente: conta própria do titular e senha de transporte no chaveiro;
#   3. conecta do host com `everydesk-cli --engine freerdp` (NLA) e acompanha o estado publicado pelo broker;
#   4. confere a volta a LOCAL_LOCKED com a sessão bloqueada depois da desconexão.
# A senha de transporte vai direto para arquivo 0600 no laboratório: nunca aparece na saída nem em log.
# Pré-requisitos: kde-setup.sh, policy.sh, carteira do KDE aberta na sessão do "lab" e binários em
# target/<dir>/release. Uso: scenario-kde-nla.sh <vm> [diretório-de-build=target/wp-backends] [cli]
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"
set +e
REPO=$(cd "$LAB_SRC/../.." && pwd)
BUILD=${2:-$REPO/target/wp-backends}/release
CLI=${3:-$REPO/target/wp-lab/release/everydesk-cli}
OUT=$LAB_DIR/results/kde-nla
CFG=$LAB_DIR/cli-config-kde-nla
SECRET=$VM_DIR/krdp-endpoint.password
rm -rf "$OUT" "$CFG"
mkdir -p "$OUT" "$CFG"
user_env='export XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus'
vm() { "$LAB_SRC/ssh.sh" "$VM_NAME" "$user_env; $*"; }
state() {
    vm 'sudo everydeskctl status --json 2>/dev/null | tr -d "\n "; echo; for s in $(loginctl list-sessions --no-legend | awk "{print \$1}"); do loginctl show-session $s -p Id -p Seat -p Class -p Active -p LockedHint | paste -sd" "; done' > "$OUT/$1.txt" 2>&1
    printf '%-14s %s | %s\n' "$1" \
        "$(grep -oE '"(handoff|privacy)":"[A-Z_]+"' "$OUT/$1.txt" | cut -d'"' -f4 | paste -sd/)" \
        "$(grep -E 'Seat=seat0' "$OUT/$1.txt" | grep -oE '(Id|Class|Active|LockedHint)=[^ ]+' | paste -sd' ' | tr '\n' ' ')"
}

echo "== binários"
"$LAB_SRC/scp.sh" "$VM_NAME" /tmp/ "$BUILD/everydesk-agentd" "$BUILD/everydesk-session-agent" "$BUILD/everydeskctl"
vm 'sudo install -m0755 /tmp/everydesk-agentd /tmp/everydesk-session-agent /usr/libexec/everydesk/ \
    && sudo install -m0755 /tmp/everydeskctl /usr/bin/everydeskctl \
    && sudo restorecon /usr/libexec/everydesk/* /usr/bin/everydeskctl \
    && sudo systemctl restart everydesk-agentd && sleep 2 \
    && systemctl --user restart everydesk-session-agent && sleep 3 \
    && systemctl is-active everydesk-agentd && systemctl --user is-active everydesk-session-agent'

echo "== endpoint reprovisionado pelo agente"
vm 'sudo everydeskctl endpoints remove privado >/dev/null 2>&1; true'
umask 077
vm 'sudo everydeskctl endpoints add --id privado --backend krdp --mode private-existing --port 3389 --owner-uid 1000 2>&1' \
    | python3 -I -c '
import sys
secret = sys.argv[1]
for line in sys.stdin:
    if line.startswith("Senha de transporte NLA"):
        with open(secret, "w") as f:
            f.write(line.split(": ", 1)[1].strip())
        print("Senha de transporte NLA: gravada em arquivo 0600 do laboratório")
    else:
        sys.stdout.write(line)
' "$SECRET"
[[ -s $SECRET ]] || { echo "sem senha de transporte no provisionamento"; exit 1; }
printf 'senha de transporte: %s caracteres\n' "$(wc -c < "$SECRET")"
vm 'grep -E "^(Users|SystemUserEnabled|ExclusiveMode|ListenPort)=" ~/.config/krdpserverrc; \
    secret-tool search --all user lab server KRDP type plaintext 2>&1 | grep -cE "^label = KRDP" | sed "s/^/itens KRDP no chaveiro: /"; \
    systemctl --user is-active app-org.kde.krdpserver.service'
state 0-antes

echo "== conexão NLA pelo everydesk-cli (FreeRDP)"
python3 -I "$LAB_SRC/rdp-cert.py" 127.0.0.1 "$RDP_PORT" > "$OUT/cert.txt"
FP=$(sed -n 's/^sha256=//p' "$OUT/cert.txt")
ed() { "$CLI" --no-vault --config-dir "$CFG" "$@"; }
ed profile add kde 127.0.0.1 --port "$RDP_PORT" --user lab >/dev/null
ed cert pin kde "$FP" >/dev/null && echo "certificado fixado (conferido por canal independente)"
# A sonda TLS é outra conexão TCP: dois transportes simultâneos tornam a inferência ambígua (e recusada).
sleep 2
timeout --signal=INT 40 "$CLI" --no-vault --config-dir "$CFG" connect kde --engine freerdp \
    --password-stdin --json --timeout 30 < "$SECRET" > "$OUT/cliente.jsonl" 2> "$OUT/cliente.err" &
CLIENT=$!
T0=$(vm 'date +%H:%M:%S')
for t in 3 6 9 12 15 20 25 30; do
    sleep $(( t - ${prev:-0} )); prev=$t
    state "durante-${t}s"
    [[ $t == 9 ]] && vm 'systemd-inhibit --list --no-pager 2>/dev/null | grep -E "^EveryDesk" | sed -E "s/ +/ /g"' | sed 's/^/inibidor: /'
done
wait $CLIENT
echo "cliente terminou (status $?): $(grep -oE '"stage":"[A-Za-z]+"' "$OUT/cliente.jsonl" | sort -u | cut -d'"' -f4 | paste -sd,)"
grep -oE 'ED-[A-Z]+-[0-9]+' "$OUT/cliente.jsonl" "$OUT/cliente.err" | sort -u | head -3
sleep 4
state depois-4s
sleep 4
state depois-8s
vm "sudo everydeskctl audit --all --limit 12 2>/dev/null | awk '\$1 >= \"$(date -u +%Y-%m-%d)T$T0\"' | awk '{print \$3\"/\"\$4, \$5}' | paste -sd' '" > "$OUT/auditoria.txt" 2>&1
sed 's/^/auditoria: /' "$OUT/auditoria.txt"
# ausearch lê da entrada padrão quando ela não é terminal: --input-logs força a leitura dos logs.
vm "sudo ausearch --input-logs -m AVC,USER_AVC -ts $T0 2>/dev/null | grep -c everydesk_t" | sed 's/^/AVC everydesk_t: /'
vm "sudo journalctl -u everydesk-agentd --since $T0 -o json --no-pager | grep -c 'falhou\|consultar o logind'" | sed 's/^/falhas de ação ou logind no agentd: /'
echo "resultados em $OUT"
