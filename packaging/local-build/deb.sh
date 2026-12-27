#!/usr/bin/env bash
# DEBs para KDE Neon (base Ubuntu 24.04): o pacote everydesk (app, agente, AppArmor e PAM) e a API na
# LAN. Tudo é compilado num Ubuntu 24.04 descartável para casar glibc e libstdc++ com o destino.
# O app sai com o motor IronRDP: o Ubuntu 24.04 traz o FreeRDP 3.32, e o motor FreeRDP depende do
# layout das structs das séries 3.33 e 3.34.
# Uso: packaging/local-build/deb.sh        → dist/<versão>/ubuntu-24.04/ (com validação no fim)
#      EVERYDESK_SKIP_CHECK=1 deb.sh       → só o build
source "$(dirname "$0")/common.sh"

IMAGE=docker.io/library/ubuntu:24.04
OUT=$DIST/ubuntu-24.04
STAGE=$WORK/deb
SRC_NAME=everydesk-$VERSION

require_rust_toolchain
[[ -x $FLUTTER_SDK/bin/flutter ]] || die "Flutter ausente em $FLUTTER_SDK (defina FLUTTER_SDK)"
PUB_CACHE_SRC=${PUB_CACHE:-$HOME/.pub-cache}
[[ -d $PUB_CACHE_SRC/hosted ]] || die "cache do pub vazio: rode 'flutter pub get' em apps/client"
warn_unsigned_matrix

step "fontes, vendor e debian/"
rm -rf "$STAGE/src"
mkdir -p "$STAGE/src" "$STAGE/target" "$OUT"
snapshot_sources "$STAGE/src.tar.gz" "$SRC_NAME"
tar -C "$STAGE/src" -xzf "$STAGE/src.tar.gz"
tar -C "$STAGE/src/$SRC_NAME" -xzf "$(vendor_tarball)"
cp -r "$REPO/packaging/deb/debian" "$STAGE/src/$SRC_NAME/debian"

# Cópias (CoW no btrfs) do SDK e do cache do pub: o contêiner grava em bin/cache sem tocar no SDK do
# usuário, e o pub resolve offline com os pacotes que o host já baixou.
step "Flutter e cache do pub"
rm -rf "$STAGE/pub-cache"
cp -a --reflink=auto "$PUB_CACHE_SRC" "$STAGE/pub-cache"
if [[ ! -x $STAGE/flutter/bin/flutter ]]; then
    rm -rf "$STAGE/flutter"
    cp -a --reflink=auto "$FLUTTER_SDK" "$STAGE/flutter"
fi

cat > "$STAGE/build-in-container.sh" <<'EOF'
set -euo pipefail
export PATH=/opt/rust/bin:/opt/flutter/bin:$PATH
apt-get update -qq
# Empacotamento + toolchain C/C++ do runner Flutter + bibliotecas nativas do núcleo Rust
# (keyring → libdbus-sys, libz-sys).
apt-get install -y -qq --no-install-recommends \
    build-essential debhelper dh-apparmor dpkg-dev pkgconf libpam0g clang libclang-dev cmake ninja-build \
    libgtk-3-dev libpipewire-0.3-dev libxkbcommon0 xkb-data liblzma-dev libdbus-1-dev zlib1g-dev git xz-utils unzip \
    ca-certificates file >/dev/null
cd "/build/$SRC_NAME"
VENDOR=(--offline --config 'source.crates-io.replace-with="vendored-sources"'
        --config 'source.vendored-sources.directory="vendor"')

flutter --disable-analytics >/dev/null
dart --disable-analytics >/dev/null
cargo build --release --locked "${VENDOR[@]}" -p everydesk-ffi --features ironrdp
FFI=$PWD/target/release/libeverydesk_ffi.so
(cd apps/client && flutter pub get --offline && EVERYDESK_FFI_LIB=$FFI flutter build linux --release)
mkdir -p debian/bundles
tar -C apps/client/build/linux/x64/release -czf debian/bundles/everydesk-app-linux-x64.tar.gz bundle

# A suíte já roda no workspace (CI e testes locais); aqui só se gera o pacote.
DEB_BUILD_PROFILES=pkg.everydesk.flutter DEB_BUILD_OPTIONS=nocheck dpkg-buildpackage -b -us -uc
EOF

step "build no Ubuntu 24.04"
podman run --rm --pull=missing --security-opt label=disable \
    -v "$RUST_TOOLCHAIN_DIR:/opt/rust:ro" \
    -v "$STAGE/flutter:/opt/flutter" \
    -v "$STAGE/pub-cache:/opt/pub-cache" \
    -v "$STAGE/src:/build" \
    -v "$STAGE/target:/build/$SRC_NAME/target" \
    -v "$STAGE/build-in-container.sh:/build-in-container.sh:ro" \
    -e PUB_CACHE=/opt/pub-cache -e CARGO_BUILD_JOBS="$JOBS" -e SRC_NAME="$SRC_NAME" \
    -e DEBIAN_FRONTEND=noninteractive -e CMAKE_BUILD_PARALLEL_LEVEL="$JOBS" \
    "$IMAGE" bash /build-in-container.sh

rm -f "$OUT"/*.deb "$OUT/SHA256SUMS"
cp "$STAGE"/src/*.deb "$OUT/"
write_checksums "$OUT"

if [[ ${EVERYDESK_SKIP_CHECK:-0} != 1 ]]; then
    step "validação num Ubuntu 24.04 limpo"
    "$(dirname "$0")/deb-check.sh" "$OUT"
fi
ls -la "$OUT"
