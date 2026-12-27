#!/usr/bin/env bash
# Gera o MSI do agente com o WiX 5 dentro da VM Windows do laboratório (o WiX só roda no Windows) e,
# na mesma VM, instala, confere serviço, conta virtual, ACL, heartbeat e diagnóstico, e desinstala
# (windows/msi-build-test.ps1). A VM não tem SSH nem guest agent: o teclado vai por QMP (layout ABNT2)
# e os arquivos por HTTP, com o servidor só em 127.0.0.1 no host (10.0.2.2 na rede user do QEMU).
# Uso: windows-msi.sh <vm> <dir com everydesk-agent-win.exe e everydesk-update.exe>
# O MSI e o relatório voltam para <dir> e $LAB_DIR/results/windows-msi.
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"
OUT=$(realpath "${2:?diretório com os .exe}")
REPO=$(cd "$LAB_SRC/../.." && pwd)
VERSION=$(sed -n 's/^Version: *//p' "$REPO/packaging/rpm/everydesk.spec")
RESULTS=$LAB_DIR/results/windows-msi
CACHE=$LAB_DIR/cache/wix
STAGE=$(mktemp -d "$LAB_DIR/msi-stage.XXXXXX")
SERVER_PID=

cleanup() {
    [[ -n $SERVER_PID ]] && kill "$SERVER_PID" 2>/dev/null
    rm -rf "$STAGE"
    # VM que morreu deixa o swtpm e os arquivos de pid para trás; ligada, fica para inspeção.
    vm_running || "$LAB_SRC/stop.sh" "$VM_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

qmp() { python3 -I "$LAB_SRC/qmp.py" "$VM_DIR/qmp.sock" "$@"; }
shot() { qmp screendump "$RESULTS/$1.png"; }

# WiX 5.0.2 do nuget.org (mesma versão do release.yml), conferido pelo SHA-512 publicado no catálogo.
declare -A WIX_SHA512=(
    [wixtoolset.sdk]=V6RzTWKEi35XdXySYygQ6YSuai9eaF3dPN+ADLN6+dORyqOdJ2uGOA0R/velRLtbiRHdOp+cYwHtKt2zM0396w==
    [wixtoolset.util.wixext]=ykiHMz3z9Uly1KuipvHQhm4cNtbM6JgA353IayqrdTTLnHEgO6Uai9w2T/1IaXdgxjrQ6PjfEaiQ4kYMedN43w==
)
mkdir -p "$CACHE" "$RESULTS"
rm -f "$RESULTS"/*
for pkg in "${!WIX_SHA512[@]}"; do
    file=$CACHE/$pkg.5.0.2.nupkg
    [[ -f $file ]] || curl -fsSL -o "$file" "https://api.nuget.org/v3-flatcontainer/$pkg/5.0.2/$pkg.5.0.2.nupkg"
    [[ $(openssl dgst -sha512 -binary "$file" | base64 -w0) == "${WIX_SHA512[$pkg]}" ]] \
        || { rm -f "$file"; die "SHA-512 divergente em $pkg"; }
    cp "$file" "$STAGE/"
done

cp "$OUT/everydesk-agent-win.exe" "$OUT/everydesk-update.exe" \
    "$REPO/packaging/msi/everydesk-agent.wxs" "$REPO/packaging/msi/everydesk.ico" "$STAGE/"
(cd "$STAGE" && sha256sum -- * > SHA256SUMS)
PORT=$(free_port 18471)
BASE=http://10.0.2.2:$PORT
sed -e "s|__BASE__|$BASE|" -e "s|__VERSION__|$VERSION|" "$LAB_SRC/windows/msi-build-test.ps1" > "$STAGE/run.ps1"
python3 -I "$LAB_SRC/http-exchange.py" "$PORT" "$STAGE" "$RESULTS" 2> "$RESULTS/http.log" &
SERVER_PID=$!

if ! vm_running; then
    "$LAB_SRC/start.sh" "$VM_NAME"
    echo "aguardando o Windows iniciar"
    sleep 90
fi

# A console da VM de laboratório fica na OOBE ("Quem usará este dispositivo?"): as contas vêm do
# setup-lab.ps1 e o RDP já funciona. Shift+F10 na OOBE abre um cmd de administrador (ou mantém o que já
# estiver aberto); o clique leva o foco a ele, senão o texto cai no campo de nome da OOBE, e o Ctrl+C
# descarta o que houver na linha de comando. Se a OOBE ainda não carregou, nada acontece e repete.
launch() {
    qmp keys shift f10
    sleep 5
    qmp click 600 400
    sleep 1
    qmp keys ctrl c
    sleep 1
    qmp type-abnt2 "powershell -NoProfile -ExecutionPolicy Bypass -Command \"irm $BASE/run.ps1 | iex\""
    qmp keys ret
}
for attempt in 1 2 3 4; do
    shot "1-console-$attempt"
    launch
    for _ in $(seq 20); do
        grep -q '^GET /run.ps1' "$RESULTS/http.log" && break 2
        sleep 3
    done
done
grep -q '^GET /run.ps1' "$RESULTS/http.log" || die "a VM não buscou o roteiro; veja $RESULTS"
sleep 10
shot 2-roteiro

echo "aguardando o roteiro na VM (até 20 min)"
for _ in $(seq 400); do
    [[ -f $RESULTS/done.txt ]] && break
    # QEMU morto (ex.: falta de memória no host) não volta sozinho: falha já, sem esperar o prazo.
    vm_running || die "a VM parou durante o roteiro; resultados parciais em $RESULTS"
    sleep 3
done
shot 4-fim
[[ -f $RESULTS/done.txt ]] || die "o roteiro não terminou; veja $RESULTS"
"$LAB_SRC/stop.sh" "$VM_NAME"

python3 -I - "$RESULTS/summary.json" <<'PY'
import json, sys
checks = json.loads(open(sys.argv[1], encoding="utf-8-sig").read())
failed = [name for name, c in checks.items() if not c["ok"]]
for name, c in checks.items():
    print(f"[{'ok' if c['ok'] else 'FALHA'}] {name} {c['detail']}")
sys.exit(1 if failed else 0)
PY
cp "$RESULTS/EveryDesk-Agent-$VERSION-x64.msi" "$OUT/"
echo "MSI: $OUT/EveryDesk-Agent-$VERSION-x64.msi (relatório em $RESULTS)"
