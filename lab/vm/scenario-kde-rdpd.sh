#!/usr/bin/env bash
# Servidor RDP próprio no modo privado (T-185, T-186), de ponta a ponta em VM com Plasma Login:
#   1. instala o pacote everydesk de dist/ (SELinux enforcing) e aplica a política de exemplo do perfil
#      POLICY (personal, o padrão, ou corporate: os dois liberam os mesmos modos);
#   2. liga o acesso não assistido para a rede do QEMU (sem ele o modo privado nega e o firewall fecha a
#      porta), cria o endpoint everydesk no modo privado e confirma a senha da conta (hash NT pelo PAM);
#   3. conecta do host com `everydesk-cli --engine freerdp`, com NLA e a senha da conta;
#   4. durante a conexão: tela física na tela de login com a faixa do aviso (screendump e unit do greeter)
#      e sessão desbloqueada;
#   5. depois: sessão bloqueada, nenhum AVC e a senha conferida pelo `unix_chkpwd` (a unit do servidor não
#      pode anular o setuid dele).
# A senha da conta vem do arquivo 0600 do laboratório e só passa pela entrada padrão.
# Pré-requisito: o "lab" entrou com senha pela tela de login (sessão do serviço plasmalogin).
# Uso: scenario-kde-rdpd.sh <vm> [diretório-dos-rpms] [cli]
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"
set +e
REPO=$(cd "$LAB_SRC/../.." && pwd)
VERSION=$(sed -n 's/^Version: *//p' "$REPO/packaging/rpm/everydesk.spec")
RPMS=${2:-$REPO/dist/$VERSION/fedora-44}
CLI=${3:-$REPO/target/wp-lab/release/everydesk-cli}
OUT=$LAB_DIR/results/kde-rdpd
CFG=$LAB_DIR/cli-config-kde-rdpd
PASSWORD=$VM_DIR/password
[[ -s $PASSWORD ]] || die "sem a senha do lab em $PASSWORD"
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

echo "== pacote"
"$LAB_SRC/ssh.sh" "$VM_NAME" 'rm -rf ~/rpms && mkdir -p ~/rpms'
"$LAB_SRC/scp.sh" "$VM_NAME" rpms/ "$RPMS"/everydesk-"$VERSION"-*.x86_64.rpm
vm 'sudo dnf -y -q install ~/rpms/*.rpm >/dev/null 2>&1 || sudo dnf -y -q reinstall ~/rpms/*.rpm >/dev/null 2>&1; \
    rpm -q everydesk; getenforce; ls -Z /usr/libexec/everydesk/everydesk-rdpd | cut -d" " -f1; \
    ls /etc/pam.d/everydesk-rdp /usr/share/applications/org.everydesk.Rdpd.desktop; \
    systemctl --user daemon-reload; systemctl --user restart everydesk-session-agent; sleep 3; \
    systemctl is-active everydesk-agentd; systemctl --user is-active everydesk-session-agent'
"$LAB_SRC/policy.sh" "$VM_NAME" "${POLICY:-personal}"

echo "== endpoint do servidor próprio no modo privado"
vm 'sudo everydeskctl endpoints remove privado >/dev/null 2>&1; true'
# O host chega à VM pelo gateway do QEMU (10.0.2.2).
vm 'sudo everydeskctl unattended enable --uid 1000 --network 10.0.2.0/24 --yes 2>&1 | tail -1'
vm 'sudo everydeskctl endpoints add --id privado --backend everydesk --mode private-existing --port 3389 --owner-uid 1000 2>&1' \
    | tee "$OUT/endpoint.txt"
"$LAB_SRC/ssh.sh" "$VM_NAME" "$user_env; everydeskctl account-password confirm --stdin" < "$PASSWORD"
vm 'everydeskctl account-password status; sleep 2; systemctl --user is-active app-org.everydesk.Rdpd.service; \
    sudo firewall-cmd --list-rich-rules | grep 3389'
state 0-antes

echo "== conexão NLA com a senha da conta pelo everydesk-cli (FreeRDP)"
python3 -I "$LAB_SRC/rdp-cert.py" 127.0.0.1 "$RDP_PORT" > "$OUT/cert.txt"
FP=$(sed -n 's/^sha256=//p' "$OUT/cert.txt")
[[ -n $FP ]] || die "o servidor não apresentou certificado"
# Canal independente: a impressão anunciada na criação do endpoint tem de ser a que o servidor apresenta.
if grep -qiF "$FP" "$OUT/endpoint.txt"; then
    echo "impressão do certificado confere com a da criação do endpoint"
else
    die "impressão do certificado difere da anunciada na criação do endpoint"
fi
ed() { "$CLI" --no-vault --config-dir "$CFG" "$@"; }
ed profile add kde 127.0.0.1 --port "$RDP_PORT" --user lab >/dev/null
ed cert pin kde "$FP" >/dev/null
sleep 2
T0=$(vm 'date +%H:%M:%S')
timeout --signal=INT 45 "$CLI" --no-vault --config-dir "$CFG" connect kde --engine freerdp \
    --password-stdin --json --timeout 30 < "$PASSWORD" > "$OUT/cliente.jsonl" 2> "$OUT/cliente.err" &
CLIENT=$!
for t in 3 6 9 12 15 20 25 30; do
    sleep $(( t - ${prev:-0} )); prev=$t
    state "durante-${t}s"
    if [[ $t == 12 ]]; then
        "$LAB_SRC/screendump.sh" "$VM_NAME" "$OUT/tela-fisica.png" >/dev/null \
            && echo "tela física: $OUT/tela-fisica.png"
        # A faixa é uma unit de usuário da conta do greeter (plasmalogin), não do titular.
        vm 'printf "aviso: arquivo %s, faixa %s, reinícios %s\n" \
            "$(test -s /run/everydesk/login-notice && echo presente || echo ausente)" \
            "$(sudo systemctl --user -M plasmalogin@ is-active everydesk-login-notice.service)" \
            "$(sudo systemctl --user -M plasmalogin@ show -p NRestarts --value everydesk-login-notice.service)"'
    fi
done
wait $CLIENT
echo "cliente terminou (status $?): $(grep -oE '"stage":"[A-Za-z]+"' "$OUT/cliente.jsonl" | sort -u | cut -d'"' -f4 | paste -sd,)"
grep -oE 'ED-[A-Z]+-[0-9]+' "$OUT/cliente.jsonl" "$OUT/cliente.err" | sort -u | head -3
sleep 4
state depois-4s
sleep 4
state depois-8s

echo "== registros"
vm "journalctl --user -u app-org.everydesk.Rdpd.service --since $T0 -o cat --no-pager" > "$OUT/rdpd.log" 2>&1
for marca in "conferida pelo PAM" "modo privado autorizado" "seat0 na tela de login" "quadros liberados" "sessão do portal iniciada"; do
    printf '%-28s %s\n' "$marca" "$(grep -c "$marca" "$OUT/rdpd.log")"
done
vm "sudo everydeskctl audit --all --limit 12 2>/dev/null | awk '\$1 >= \"$(date -u +%Y-%m-%d)T$T0\"' | awk '{print \$3\"/\"\$4, \$5}' | paste -sd' '" > "$OUT/auditoria.txt" 2>&1
sed 's/^/auditoria: /' "$OUT/auditoria.txt"
# ausearch lê da entrada padrão quando ela não é terminal: --input-logs força a leitura dos logs.
vm "sudo ausearch --input-logs -m AVC,USER_AVC -ts $T0 2>/dev/null | grep -c 'avc:'" | sed 's/^/AVC no ciclo: /'
vm "sudo ausearch --input-logs -m USER_AUTH -ts $T0 2>/dev/null | grep -c 'op=PAM:unix_chkpwd.*res=success'" \
    | sed 's/^/unix_chkpwd com sucesso no ciclo: /'
echo "resultados em $OUT"
