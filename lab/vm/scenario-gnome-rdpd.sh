#!/usr/bin/env bash
# Servidor RDP próprio no GNOME, modo compartilhado (T-192), de ponta a ponta em VM (gnome-setup.sh):
#   1. instala o pacote everydesk de dist/ (SELinux enforcing) e aplica a política pessoal;
#   2. cria o endpoint everydesk compartilhado e confirma a senha da conta;
#   3. o servidor sobe sem token e pede a liberação na console: o roteiro mostra a tela e espera os
#      cliques, dados por QMP com os pares em ALLOW_AT="x y [x y ...]", na ordem: no GNOME 50, a chave
#      "Permitir interação remota" (desligada por padrão) e depois "Compartilhar";
#   4. conecta duas vezes do host com `everydesk-cli --engine freerdp`: a segunda sem diálogo nenhum,
#      só com o token renovado pela primeira;
#   5. remove o endpoint: token e liberação no PermissionStore saem com ele.
# A senha da conta vem do arquivo 0600 do laboratório e só passa pela entrada padrão.
# Uso: scenario-gnome-rdpd.sh <vm> [diretório-dos-rpms] [cli]
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"
set +e
REPO=$(cd "$LAB_SRC/../.." && pwd)
VERSION=$(sed -n 's/^Version: *//p' "$REPO/packaging/rpm/everydesk.spec")
RPMS=${2:-$REPO/dist/$VERSION/fedora-44}
CLI=${3:-$REPO/target/wp-lab/release/everydesk-cli}
OUT=$LAB_DIR/results/gnome-rdpd
CFG=$LAB_DIR/cli-config-gnome-rdpd
PASSWORD=$VM_DIR/password
TOKEN='~/.local/share/everydesk/rdpd/portal.token'
[[ -s $PASSWORD ]] || die "sem a senha do lab em $PASSWORD"
rm -rf "$OUT" "$CFG"
mkdir -p "$OUT" "$CFG"
user_env='export XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus'
vm() { "$LAB_SRC/ssh.sh" "$VM_NAME" "$user_env; $*"; }
qmp() { python3 -I "$LAB_SRC/qmp.py" "$VM_DIR/qmp.sock" "$@"; }
restore_entries() {
    vm 'busctl --user call org.freedesktop.impl.portal.PermissionStore /org/freedesktop/impl/portal/PermissionStore \
        org.freedesktop.impl.portal.PermissionStore List s remote-desktop 2>/dev/null'
}

echo "== pacote"
"$LAB_SRC/ssh.sh" "$VM_NAME" 'rm -rf ~/rpms && mkdir -p ~/rpms'
"$LAB_SRC/scp.sh" "$VM_NAME" rpms/ "$RPMS"/everydesk-"$VERSION"-*.x86_64.rpm
vm 'sudo dnf -y -q install ~/rpms/*.rpm >/dev/null 2>&1 || sudo dnf -y -q reinstall ~/rpms/*.rpm >/dev/null 2>&1; \
    rpm -q everydesk; getenforce; echo "desktop: $(systemctl --user show-environment | sed -n s/^XDG_CURRENT_DESKTOP=//p)"; \
    systemctl --user daemon-reload; systemctl --user restart everydesk-session-agent; sleep 3; \
    systemctl is-active everydesk-agentd; systemctl --user is-active everydesk-session-agent'
"$LAB_SRC/policy.sh" "$VM_NAME" personal > /dev/null

echo "== endpoint do servidor próprio no modo compartilhado"
vm 'sudo everydeskctl endpoints remove compartilhado >/dev/null 2>&1; rm -f '"$TOKEN"'; true'
vm 'sudo everydeskctl unattended enable --uid 1000 --network 10.0.2.0/24 --yes 2>&1 | tail -1'
T0=$(vm 'date +%H:%M:%S')
vm 'sudo everydeskctl endpoints add --id compartilhado --backend everydesk --mode shared-assistance --port 3389 \
    --owner-uid 1000 --opt-in 2>&1' | tee "$OUT/endpoint.txt"
"$LAB_SRC/ssh.sh" "$VM_NAME" "$user_env; everydeskctl account-password confirm --stdin" < "$PASSWORD"
vm 'everydeskctl account-password status; sleep 2; systemctl --user is-active app-org.everydesk.Rdpd.service'

echo "== liberação na console"
sleep 5
"$LAB_SRC/screendump.sh" "$VM_NAME" "$OUT/1-dialogo.png" >/dev/null && echo "tela: $OUT/1-dialogo.png"
if [[ -n ${ALLOW_AT:-} ]]; then
    read -ra points <<< "$ALLOW_AT"
    for ((i = 0; i + 1 < ${#points[@]}; i += 2)); do
        qmp click "${points[i]}" "${points[i+1]}" "${SCREEN_W:-1280}" "${SCREEN_H:-800}"
        sleep 1
    done
    sleep 2
    "$LAB_SRC/screendump.sh" "$VM_NAME" "$OUT/2-depois.png" >/dev/null
else
    echo "sem ALLOW_AT: ligue a interação remota, clique em Compartilhar na tela da VM e tecle Enter aqui"
    read -r
fi
for _ in $(seq 20); do vm "test -s $TOKEN" && break; sleep 1; done
vm "stat -c '%a %U' $TOKEN" | sed 's/^/token: /'
restore_entries | sed 's/^/PermissionStore remote-desktop: /'

echo "== duas conexões NLA com a senha da conta pelo everydesk-cli (FreeRDP)"
python3 -I "$LAB_SRC/rdp-cert.py" 127.0.0.1 "$RDP_PORT" > "$OUT/cert.txt"
FP=$(sed -n 's/^sha256=//p' "$OUT/cert.txt")
[[ -n $FP ]] || die "o servidor não apresentou certificado"
grep -qiF "$FP" "$OUT/endpoint.txt" && echo "impressão do certificado confere com a da criação do endpoint" \
    || die "impressão do certificado difere da anunciada na criação do endpoint"
ed() { "$CLI" --no-vault --config-dir "$CFG" "$@"; }
ed profile add gnome 127.0.0.1 --port "$RDP_PORT" --user lab >/dev/null
ed cert pin gnome "$FP" >/dev/null
for n in 1 2; do
    before=$(vm "cat $TOKEN")
    # Tela parada manda um quadro só: pedir mais faria o cliente esperar até o prazo.
    ed connect gnome --engine freerdp --password-stdin --json --timeout 40 --frames 1 \
        --screenshot "$OUT/sessao-$n.png" < "$PASSWORD" > "$OUT/cliente-$n.jsonl" 2> "$OUT/cliente-$n.err"
    echo "conexão $n: saída $?, $(grep -c '"frame' "$OUT/cliente-$n.jsonl") eventos de quadro, token $( \
        [[ $(vm "cat $TOKEN") != "$before" ]] && echo renovado || echo IGUAL)"
    "$LAB_SRC/screendump.sh" "$VM_NAME" "$OUT/tela-fisica-$n.png" >/dev/null
    sleep 3
done

echo "== registros"
vm "journalctl --user -u app-org.everydesk.Rdpd.service --since $T0 -o cat --no-pager" > "$OUT/rdpd.log" 2>&1
for marca in "pedindo na console" "liberado na console" "conferida pelo PAM" "sessão do portal iniciada" \
    "não liberou a tela"; do
    printf '%-28s %s\n' "$marca" "$(grep -c "$marca" "$OUT/rdpd.log")"
done
vm "sudo ausearch --input-logs -m AVC,USER_AVC -ts $T0 2>/dev/null | grep -c 'avc:'" | sed 's/^/AVC no ciclo: /'

echo "== remoção do endpoint"
vm 'sudo everydeskctl endpoints remove compartilhado 2>&1 | tail -1'
sleep 2
vm "test -e $TOKEN && echo 'token: AINDA EXISTE' || echo 'token: removido'"
restore_entries | sed 's/^/PermissionStore remote-desktop depois: /'
echo "resultados em $OUT"
