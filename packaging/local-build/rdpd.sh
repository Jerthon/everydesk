#!/usr/bin/env bash
# everydesk-rdpd com a captura (feature capture) num fedora:44 com pipewire-devel e clang, que o host
# de desenvolvimento não tem, e o openh264 da Cisco, que os testes do H.264 usam. Usa o toolchain Rust e
# o registro do cargo do host; o alvo fica em $WORK/rdpd/target, fora do repositório. A libxkbcommon e o
# xkeyboard-config são dos testes do keymap (T-258). Só crates/ e o manifesto da raiz (herança do
# everydesk-pam-client) entram no contêiner, e só para leitura.
# Uso: packaging/local-build/rdpd.sh [subcomando do cargo e argumentos]   (padrão: build)
#   packaging/local-build/rdpd.sh clippy --all-targets -- -D warnings
#   packaging/local-build/rdpd.sh test
# Binário: $WORK/rdpd/target/debug/everydesk-rdpd (ou release/ com --release).
source "$(dirname "$0")/common.sh"

require_rust_toolchain
IMAGE=localhost/everydesk-rdpd-build:44-h264-xkb
STAGE=$WORK/rdpd
REGISTRY=${CARGO_HOME:-$HOME/.cargo}/registry
mkdir -p "$STAGE/target" "$STAGE/cargo-home" "$REGISTRY"

if ! podman image exists "$IMAGE"; then
    step "imagem de build $IMAGE"
    podman build --pull=missing -t "$IMAGE" -f - <<'EOF'
FROM registry.fedoraproject.org/fedora:44
RUN dnf -y -q install --setopt=install_weak_deps=False --enablerepo=fedora-cisco-openh264 gcc clang \
    pkgconf-pkg-config pipewire-devel openh264 libxkbcommon xkeyboard-config \
    && dnf clean all
EOF
fi

(( $# )) || set -- build
step "cargo $* (everydesk-rdpd, fedora:44)"
podman run --rm --security-opt label=disable \
    -v "$RUST_TOOLCHAIN_DIR:/opt/rust:ro" -v "$REPO/Cargo.toml:/src/Cargo.toml:ro" -v "$REPO/crates:/src/crates:ro" \
    -v "$STAGE/target:/cargo-target" -v "$STAGE/cargo-home:/cargo-home" -v "$REGISTRY:/cargo-home/registry" \
    -e CARGO_BUILD_JOBS="$JOBS" -e CARGO_TARGET_DIR=/cargo-target -e CARGO_HOME=/cargo-home \
    -e PATH=/opt/rust/bin:/usr/bin -w /src/crates/everydesk-rdpd \
    "$IMAGE" cargo "$1" --locked "${@:2}"
