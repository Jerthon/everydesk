#!/usr/bin/env bash
# Gera os instaladores com saída em dist/<versão>/<alvo>/: RPM, DEB e imagem do Control Plane. O alvo
# Windows só entra com --windows, porque o MSI é montado na VM win11 do laboratório e os binários do
# agente Windows não dependem da matriz (assinar a matriz não exige refazê-los).
# Uso: packaging/local-build/all.sh [--windows]
source "$(dirname "$0")/common.sh"

TARGETS=(rpm deb cp-image)
[[ ${1:-} == --windows ]] && TARGETS+=(windows)
warn_unsigned_matrix
for target in "${TARGETS[@]}"; do
    step "alvo: $target"
    "$REPO/packaging/local-build/$target.sh"
done
step "instaladores em $DIST"
find "$DIST" -mindepth 2 -maxdepth 2 -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort
