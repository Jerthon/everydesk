#!/usr/bin/env bash
# Base dos builds de instaladores, os mesmos na máquina de desenvolvimento e no .github/workflows/release.yml,
# em contêineres descartáveis, com saída em dist/<versão>/<alvo>/. GPG, Authenticode e cosign ficam só no
# pipeline: o que sai daqui não é assinado, salvo a matriz de compatibilidade, que você assina com a sua
# chave antes do build, e o APK, quando a chave está no ambiente.
set -euo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
VERSION=$(sed -n 's/^Version: *//p' "$REPO/packaging/rpm/everydesk.spec")
DIST=${EVERYDESK_DIST:-$REPO/dist/$VERSION}
# Cache fora do repositório (vendor, alvos do cargo por contêiner, bundles): não entra em snapshot nem backup.
WORK=${EVERYDESK_BUILD_WORK:-$HOME/.cache/everydesk-build}
JOBS=${CARGO_BUILD_JOBS:-4}
RUST_TOOLCHAIN=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$REPO/rust-toolchain.toml")
RUST_TOOLCHAIN_DIR=$HOME/.rustup/toolchains/$RUST_TOOLCHAIN-x86_64-unknown-linux-gnu
FLUTTER_SDK=${FLUTTER_SDK:-$HOME/development/flutter}

mkdir -p "$WORK" "$DIST"

die() { echo "erro: $*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }

# Snapshot dos fontes sem artefatos de build. Não é git archive para o build local pegar o que ainda não
# entrou em commit.
# tar devolve 1 para "arquivo mudou durante a leitura" (outros builds gravando), o que não afeta os fontes.
snapshot_sources() { # <saída .tar.gz> <diretório-prefixo>
    tar -C "$REPO" --exclude=./.git --exclude=./docs/.temp --exclude=./target --exclude=./lab/target --exclude='./crates/*/target' \
        --exclude=./dist --exclude=./vendor \
        --exclude=./debian --exclude='./apps/*/build' --exclude='./apps/*/.dart_tool' \
        --exclude='./apps/packages/*/build' --exclude='./apps/packages/*/.dart_tool' \
        --exclude='./apps/*/linux/flutter/ephemeral' --exclude='./apps/*/windows/flutter/ephemeral' \
        --exclude=./fuzz/target --exclude=./fuzz/corpus --exclude=./fuzz/artifacts \
        --exclude=./fuzz/coverage --exclude='*/node_modules' --exclude='*/__pycache__' \
        --exclude='./packaging/oci/kit/instance*' --exclude=./packaging/oci/kit/.env \
        --warning=no-file-changed --transform "s,^\.,$2," -czf "$1" . || [[ $? -eq 1 ]]
}

# Dependências dos dois Cargo.lock (workspace principal e servidor RDP próprio) para build offline (como no
# koji/mock), num vendor só, reaproveitado enquanto os locks não mudam.
vendor_tarball() { # imprime o caminho do .tar.gz que contém vendor/
    local out tmp
    out=$WORK/vendor-$(cat "$REPO/Cargo.lock" "$REPO/crates/everydesk-rdpd/Cargo.lock" | sha256sum | cut -c1-16).tar.gz
    if [[ ! -f $out ]]; then
        tmp=$(mktemp -d "$WORK/vendor.XXXXXX")
        (cd "$REPO" && cargo vendor --locked --quiet --sync crates/everydesk-rdpd/Cargo.toml "$tmp/vendor" >/dev/null)
        tar -C "$tmp" -czf "$out.part" vendor
        mv "$out.part" "$out"
        rm -rf "$tmp"
    fi
    echo "$out"
}

# Toolchain fixado em rust-toolchain.toml, para montar só-leitura em /opt/rust nos contêineres (os
# binários oficiais do Rust rodam em qualquer glibc ≥ 2.17). Contêineres que montam diretórios do
# usuário usam --security-opt label=disable em vez de reetiquetar arquivos do host com :z.
require_rust_toolchain() {
    [[ -x $RUST_TOOLCHAIN_DIR/bin/cargo ]] \
        || die "toolchain $RUST_TOOLCHAIN ausente: rustup toolchain install $RUST_TOOLCHAIN"
}

matrix_signed() {
    [[ -f $REPO/homologation/matrix/matrix.toml.minisig ]]
}

warn_unsigned_matrix() {
    matrix_signed && return 0
    cat >&2 <<'EOF'
AVISO: homologation/matrix/matrix.toml.minisig não existe. Os pacotes saem com a matriz sem assinatura:
o agente a ignora (ED-MTX-001 no diagnóstico) e valem só as sondas de cada backend, sem as limitações
conhecidas que ela registra. Para aplicá-las, assine antes:
  minisign -S -s ~/.minisign/everydesk-release.key -t "serial=1" -m homologation/matrix/matrix.toml
EOF
}

write_checksums() { # <diretório>
    (cd "$1" && find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort \
        | xargs -r -d '\n' sha256sum > SHA256SUMS)
}
