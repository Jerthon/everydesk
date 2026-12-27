#!/usr/bin/env bash
# RPMs do Fedora 44: o pacote everydesk (app com motor FreeRDP 3.34, agente, SELinux e PAM), a API na LAN
# e o Control Plane, seguindo os jobs flutter-apps (ci.yml) e rpm (release.yml), sem assinatura GPG.
# Saída em dist/<versão>/fedora-44/.
# Uso: packaging/local-build/rpm.sh [--sem-apps]
source "$(dirname "$0")/common.sh"

APPS=1
[[ ${1:-} == --sem-apps ]] && APPS=0
FEDORA_IMAGE=registry.fedoraproject.org/fedora:44
OUT=$DIST/fedora-44
STAGE=$WORK/fedora-44
SRC=$STAGE/src/everydesk-$VERSION

warn_unsigned_matrix
rm -rf "$STAGE/rpmbuild" "$STAGE/src"
mkdir -p "$STAGE/rpmbuild/SOURCES" "$STAGE/src" "$STAGE/cargo-target" "$STAGE/cargo-home" "$OUT"

step "fontes e vendor"
snapshot_sources "$STAGE/rpmbuild/SOURCES/everydesk-$VERSION.tar.gz" "everydesk-$VERSION"
cp "$(vendor_tarball)" "$STAGE/rpmbuild/SOURCES/everydesk-$VERSION-vendor.tar.gz"
cp "$REPO/packaging/rpm/everydesk.spec" "$STAGE/rpmbuild/"

WITH=()
if (( APPS )); then
    step "app Flutter (bundle Linux)"
    require_rust_toolchain
    [[ -x $FLUTTER_SDK/bin/flutter ]] || die "Flutter não encontrado em $FLUTTER_SDK (defina FLUTTER_SDK)"
    tar -C "$STAGE/src" -xzf "$STAGE/rpmbuild/SOURCES/everydesk-$VERSION.tar.gz"
    tar -C "$SRC" -xzf "$STAGE/rpmbuild/SOURCES/everydesk-$VERSION-vendor.tar.gz"
    mkdir -p "$SRC/.cargo" "$HOME/.pub-cache"
    printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "vendor"\n' \
        > "$SRC/.cargo/config.toml"
    podman run --rm --pull=missing --security-opt label=disable \
        -v "$RUST_TOOLCHAIN_DIR:/opt/rust:ro" -v "$FLUTTER_SDK:/opt/flutter" \
        -v "$HOME/.pub-cache:/root/.pub-cache" -v "$SRC:/src" \
        -v "$STAGE/cargo-target:/cargo-target" -v "$STAGE/cargo-home:/cargo-home" \
        -v "$STAGE/rpmbuild/SOURCES:/out" \
        -e CARGO_BUILD_JOBS="$JOBS" -e CARGO_TARGET_DIR=/cargo-target -e CARGO_HOME=/cargo-home \
        "$FEDORA_IMAGE" bash -euc '
            dnf -y -q install --setopt=install_weak_deps=False git xz tar which findutils gcc gcc-c++ \
                clang clang-devel cmake ninja-build pkgconf-pkg-config gtk3-devel freerdp-devel \
                dbus-devel >/dev/null
            export PATH=/opt/rust/bin:/opt/flutter/bin:$PATH
            git config --global --add safe.directory /opt/flutter
            cd /src/apps/client
            flutter --suppress-analytics pub get --offline
            flutter --suppress-analytics build linux --release
            tar -C build/linux/x64/release -czf /out/everydesk-app-linux-x64.tar.gz bundle
        '
    WITH=(--with flutter_bundles)
fi

step "rpmbuild (fedora:44, sem rede no build)"
rm -f "$OUT"/*.rpm
# O %build do spec chama o cargo sem -j: sem CARGO_BUILD_JOBS, ele abre um rustc por núcleo e esgota a
# memória de uma máquina com VMs ligadas.
podman run --rm --pull=missing --security-opt label=disable \
    -v "$STAGE/rpmbuild:/build" -v "$OUT:/out" -e WITH="${WITH[*]}" -e JOBS="$JOBS" \
    -e CARGO_BUILD_JOBS="$JOBS" \
    "$FEDORA_IMAGE" bash -euc '
        # builddep lê os BuildRequires do próprio spec: pega dependência de build esquecida.
        dnf -y -q install rpm-build dnf5-plugins >/dev/null
        dnf -y -q builddep /build/everydesk.spec >/dev/null
        # shellcheck disable=SC2086
        rpmbuild -bb --without check $WITH --define "_topdir /build" \
            --define "_smp_mflags -j$JOBS" /build/everydesk.spec
        cp /build/RPMS/*/*.rpm /out/
    '
write_checksums "$OUT"
ls -la "$OUT"
