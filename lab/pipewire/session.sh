#!/usr/bin/env bash
# Som e câmera do servidor próprio num PipeWire e num WirePlumber de laboratório, no contêiner de build do
# everydesk-rdpd. Som (T-188): o sink virtual do modo privado achado pelo nome, a gravação do sink padrão e
# do sink virtual, o silêncio que não vai, e o volume e o mudo da sessão. Do microfone: a fonte virtual
# achada pelo nome, a gravação de um aplicativo que liga e desliga o pedido do microfone, o tom que chega e
# o mudo da sessão. Câmera (T-243): a câmera virtual achada pela classe e pelo papel, um programa do
# GStreamer que a liga, recebe o padrão de teste convertido e, ao sair, a desliga. O daemon nasce e morre
# no contêiner, sem dispositivo de som nem de vídeo: nada toca o PipeWire da sessão de quem roda, nem as
# câmeras dela.
# Uso: lab/pipewire/session.sh [filtro dos testes...]   (padrão: sink:: camera::)
set -euo pipefail

source "$(dirname "$0")/../../packaging/local-build/common.sh"
require_rust_toolchain
BASE=localhost/everydesk-rdpd-build:44-h264
IMAGE=localhost/everydesk-rdpd-pwlab:44-gst
STAGE=$WORK/rdpd
REGISTRY=${CARGO_HOME:-$HOME/.cargo}/registry

podman image exists "$BASE" || "$REPO/packaging/local-build/rdpd.sh" build
if ! podman image exists "$IMAGE"; then
    step "imagem $IMAGE"
    podman build -t "$IMAGE" -f - <<EOF
FROM $BASE
RUN dnf -y -q install --setopt=install_weak_deps=False pipewire pipewire-utils wireplumber dbus-daemon \
    gstreamer1 pipewire-gstreamer && dnf clean all
EOF
fi

(( $# )) || set -- sink:: camera::
step "som e câmera no PipeWire de laboratório"
podman run --rm --security-opt label=disable \
    -v "$RUST_TOOLCHAIN_DIR:/opt/rust:ro" -v "$REPO/Cargo.toml:/src/Cargo.toml:ro" -v "$REPO/crates:/src/crates:ro" \
    -v "$STAGE/target:/cargo-target" -v "$STAGE/cargo-home:/cargo-home" -v "$REGISTRY:/cargo-home/registry" \
    -e CARGO_BUILD_JOBS="$JOBS" -e CARGO_TARGET_DIR=/cargo-target -e CARGO_HOME=/cargo-home \
    -e PATH=/opt/rust/bin:/usr/bin -e XDG_RUNTIME_DIR=/tmp/xdg -e EVERYDESK_PIPEWIRE_LAB=1 \
    -w /src/crates/everydesk-rdpd "$IMAGE" bash -euc 'mkdir -m 0700 "$XDG_RUNTIME_DIR"
        exec dbus-run-session -- "$@"' - bash -euc '
        pipewire &> /tmp/pipewire.log &
        until [[ -S $XDG_RUNTIME_DIR/pipewire-0 ]]; do sleep 0.1; done
        wireplumber &> /tmp/wireplumber.log &
        for _ in $(seq 100); do wpctl status &> /dev/null && break; sleep 0.1; done
        cargo test --locked --bin everydesk-rdpd -- --ignored --test-threads=1 "$@" || {
            tail -n 30 /tmp/pipewire.log /tmp/wireplumber.log
            exit 1
        }
    ' - "$@"
