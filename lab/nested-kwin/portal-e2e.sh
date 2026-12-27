#!/usr/bin/env bash
# Servidor próprio com tela, entrada (T-183), área de transferência (T-189) e vários monitores (T-190)
# reais: KWin aninhado sem tela (--virtual), portal do KDE com a pré-autorização do app
# org.everydesk.Rdpd, janela de prova com teclado ABNT2, wl-copy e wl-paste na sessão aninhada e o motor
# FreeRDP do cliente contra o everydesk-rdpd compilado com a captura (packaging/local-build/rdpd.sh).
#
# Nada toca a sessão gráfica nem a configuração do usuário: barramento de sessão, configuração, dados e
# PermissionStore ficam num diretório temporário. O PipeWire é o do usuário, que o portal exige; por
# isso o agente falso dos testes nega som e microfone, e o servidor não grava o som da máquina nem cria
# nela a fonte virtual. Os testes rodam um de cada vez, cada um com a sua sessão do portal. O teste
# roda num escopo transitório do systemd do usuário, app-org.everydesk.Rdpd-*.scope, de onde o portal
# tira o app id, como tira da unit app-org.everydesk.Rdpd.service em produção; e, como lá, só com o
# org.everydesk.Rdpd.desktop instalado (aqui, nos dados isolados). Duas rodadas, cada uma no seu KWin:
# uma saída para os testes de sempre, e duas para o modo compartilhado com vários monitores, com a
# janela de prova principal na primeira saída.
# Uso: lab/nested-kwin/portal-e2e.sh
#      EVERYDESK_RDPD=<binário> lab/nested-kwin/portal-e2e.sh   (o servidor de um pacote, sem compilar)
set -euo pipefail

REPO=$(cd "$(dirname "$0")/../.." && pwd)
LAB=$REPO/lab/nested-kwin
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}

if [[ -n ${EVERYDESK_RDPD:-} ]]; then
    RDPD=$(realpath "$EVERYDESK_RDPD")
else
    "$REPO/packaging/local-build/rdpd.sh" build
    RDPD=${EVERYDESK_BUILD_WORK:-$HOME/.cache/everydesk-build}/rdpd/target/debug/everydesk-rdpd
fi
[[ -x $RDPD ]] || { echo "everydesk-rdpd não encontrado: $RDPD" >&2; exit 1; }

# O teste compila fora do KWin aninhado; lá dentro só roda.
TEST_BIN=$(cd "$REPO" && cargo test -p everydesk-rdp --features freerdp --test rdpd_portal --no-run \
    --message-format=json 2>/dev/null | python3 -c '
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("executable") and m["target"]["name"] == "rdpd_portal":
        print(m["executable"])
' | tail -1)
[[ -x $TEST_BIN ]] || { echo "binário do teste rdpd_portal não encontrado" >&2; exit 1; }

# O teste que pede duas saídas no KWin; os outros contam com uma.
MULTI=shared_mode_shows_every_physical_monitor

# Uma rodada: KWin aninhado com $1 saídas, a janela de prova principal no conector $2 (vazio: onde o
# KWin a puser) e o binário do teste com os argumentos que seguem.
round() {
    local outputs=$1 probe_on=$2
    shift 2
    local work rc pids
    work=$(mktemp -d "${TMPDIR:-/tmp}/everydesk-kwin.XXXXXX")
    mkdir -p "$work"/{config,data/applications,cache,state}
    # O GLib ignora o .desktop cujo Exec não existe; aqui o binário é o compilado.
    sed "s|^Exec=.*|Exec=$RDPD|" "$REPO/packaging/desktop/org.everydesk.Rdpd.desktop" \
        > "$work/data/applications/org.everydesk.Rdpd.desktop"
    cat > "$work/config/kxkbrc" <<'EOF'
[Layout]
LayoutList=br
Model=abnt2
Use=true
EOF
    printf '%s\n' "$@" > "$work/test-args"

    cat > "$work/inside.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
QT_LOGGING_RULES="xdp-kde-*.debug=true" /usr/libexec/xdg-desktop-portal-kde > "$WORK/portal-kde.log" 2>&1 &
# A pré-autorização que o agente grava ao criar o endpoint: sem ela o portal abriria o diálogo.
busctl --user call org.freedesktop.impl.portal.PermissionStore /org/freedesktop/impl/portal/PermissionStore \
    org.freedesktop.impl.portal.PermissionStore SetPermission sbssas \
    kde-authorized true remote-desktop org.everydesk.Rdpd 1 yes
python3 "$LAB/probe.py" "$WORK/probe.log" ${PROBE_ON:+"$PROBE_ON"} > "$WORK/probe.err" 2>&1 &
for _ in $(seq 100); do
    grep -q '^ready' "$WORK/probe.log" 2>/dev/null && break
    sleep 0.1
done
grep -q '^ready' "$WORK/probe.log" 2>/dev/null || { echo "janela de prova não abriu" >&2; exit 1; }
mapfile -t ARGS < "$WORK/test-args"
rc=0
systemd-run --user --scope --quiet --unit="app-org.everydesk.Rdpd-e2e$$" -- \
    env EVERYDESK_RDPD="$RDPD" EVERYDESK_PROBE_LOG="$WORK/probe.log" EVERYDESK_TEST_SLOW=4 \
    "$TEST_BIN" --ignored --nocapture --test-threads=1 "${ARGS[@]}" || rc=$?
echo "$rc" > "$WORK/status"
EOF
    chmod +x "$work/inside.sh"

    env -u DBUS_SESSION_BUS_ADDRESS -u WAYLAND_DISPLAY -u DISPLAY \
        WORK="$work" LAB="$LAB" RDPD="$RDPD" TEST_BIN="$TEST_BIN" PROBE_ON="$probe_on" \
        XDG_CONFIG_HOME="$work/config" XDG_DATA_HOME="$work/data" XDG_CACHE_HOME="$work/cache" \
        XDG_STATE_HOME="$work/state" XDG_CURRENT_DESKTOP=KDE XDG_SESSION_TYPE=wayland \
        QT_QPA_PLATFORM=wayland GDK_BACKEND=wayland \
        dbus-run-session -- kwin_wayland --virtual --no-lockscreen --socket="wayland-everydesk-$$-$outputs" \
        --width=1280 --height=800 --output-count="$outputs" --exit-with-session="$work/inside.sh" \
        > "$work/kwin.log" 2>&1 || true

    # Serviços ativados no barramento aninhado ficam vivos depois que ele fecha (o ksecretd nunca sai) e
    # gravariam em $work depois de apagado. Só eles têm este XDG_DATA_HOME.
    for _ in $(seq 25); do
        pids=$(grep -lszFx "XDG_DATA_HOME=$work/data" /proc/[0-9]*/environ | cut -d/ -f3) || true
        [[ -z $pids ]] && break
        kill $pids 2>/dev/null || true
        sleep 0.2
    done

    rc=$(cat "$work/status" 2>/dev/null || echo 1)
    grep -E '^test ' "$work/kwin.log" || true
    # O filtro por nome que não acha teste nenhum passaria em silêncio.
    if [[ $rc == 0 ]] && ! grep -qE '^test result: ok\. [1-9]' "$work/kwin.log"; then
        echo "nenhum teste rodou com $outputs saída(s)" >&2
        rc=1
    fi
    if [[ $rc == 0 ]]; then
        rm -rf "$work"
    else
        echo "falhou com $outputs saída(s) (status $rc); logs em $work (kwin.log traz a saída do teste)" >&2
    fi
    return "$rc"
}

round 1 "" --skip "$MULTI"
round 2 =Virtual-0 --exact "$MULTI"
