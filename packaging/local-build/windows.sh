#!/usr/bin/env bash
# Agente Windows para piloto: everydesk-agent-win.exe e everydesk-update.exe por compilação cruzada
# x86_64-pc-windows-gnu (mingw) num contêiner fedora:44 descartável, e o MSI pelo WiX 5 dentro da VM
# Windows do laboratório, que também instala, confere e desinstala o pacote (lab/vm/windows-msi.sh).
# O release oficial compila com o alvo MSVC e assina com Authenticode no runner Windows (release.yml);
# aqui não há Visual Studio nem chave de assinatura.
# Uso: packaging/local-build/windows.sh [--no-msi] [vm=win11]
source "$(dirname "$0")/common.sh"

BUILD_MSI=1
if [[ ${1:-} == --no-msi ]]; then
    BUILD_MSI=0
    shift
fi
VM=${1:-win11}
OUT=$DIST/windows
TARGET_DIR=$WORK/target-windows-gnu
mkdir -p "$OUT" "$TARGET_DIR"
require_rust_toolchain
VENDOR=$(vendor_tarball)
PUBKEY=$(sed -n 2p "$REPO/packaging/config/matrix-keys.d/everydesk-release.pub")

step "compilação cruzada (mingw, fedora:44)"
podman run --rm --pull=missing --security-opt label=disable \
    -v "$REPO:/src:ro" -v "$VENDOR:/vendor.tar.gz:ro" -v "$RUST_TOOLCHAIN_DIR:/opt/rust:ro" \
    -v "$TARGET_DIR:/target" -v "$OUT:/out" \
    -e CARGO_BUILD_JOBS="$JOBS" \
    -e EVERYDESK_RELEASE_PUBKEY="$PUBKEY" -e EVERYDESK_MATRIX_PUBKEY="$PUBKEY" \
    registry.fedoraproject.org/fedora:44 bash -euc '
        dnf -y -q install --setopt=install_weak_deps=False gcc mingw64-gcc mingw64-winpthreads-static >/dev/null
        tar -C /tmp -xzf /vendor.tar.gz
        export PATH=/opt/rust/bin:$PATH CARGO_HOME=/tmp/cargo-home CARGO_TARGET_DIR=/target
        # O gcc nativo liga os build scripts, que rodam no contêiner. CRT estático: o executável não
        # depende de libgcc/libwinpthread do mingw na máquina de destino.
        export RUSTFLAGS="-C target-feature=+crt-static --remap-path-prefix=/src=/build --remap-path-prefix=/tmp/vendor=/cargo"
        cd /src
        cargo build --release --locked --offline --target x86_64-pc-windows-gnu \
            --config "source.crates-io.replace-with=\"vendored-sources\"" \
            --config "source.vendored-sources.directory=\"/tmp/vendor\"" \
            -p everydesk-agent-win -p everydesk-update
        for exe in everydesk-agent-win everydesk-update; do
            install -m 0644 "/target/x86_64-pc-windows-gnu/release/$exe.exe" /out/
        done
        # Só DLLs do sistema: uma dependência do mingw aqui quebraria a instalação em máquina limpa.
        x86_64-w64-mingw32-objdump -p /out/everydesk-agent-win.exe /out/everydesk-update.exe \
            | sed -n "s/^\tDLL Name: //p" | sort -u | tr "\n" " "
        echo
    '

if [[ $BUILD_MSI -eq 1 ]]; then
    step "MSI (WiX 5 na VM $VM), instalação e desinstalação de teste"
    "$REPO/lab/vm/windows-msi.sh" "$VM" "$OUT"
fi
write_checksums "$OUT"
ls -la "$OUT"
