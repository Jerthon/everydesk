#!/usr/bin/env bash
# App do celular para Android: a libeverydesk_ffi.so com o IronRDP (arm64-v8a e x86_64) pelo cargo-ndk e o
# APK de release pelo Flutter, em dist/<versão>/android/. Roda no host, com o SDK e o NDK do Android.
# A chave de assinatura vem de EVERYDESK_ANDROID_KEYSTORE, EVERYDESK_ANDROID_KEYSTORE_PASSWORD,
# EVERYDESK_ANDROID_KEY_ALIAS e EVERYDESK_ANDROID_KEY_PASSWORD e nunca fica no repositório; sem elas, o APK
# sai com a chave de depuração, que só serve para teste.
# Uso: packaging/local-build/android.sh
source "$(dirname "$0")/common.sh"

ANDROID_HOME=${ANDROID_HOME:-$HOME/Android/Sdk}
ANDROID_NDK_HOME=${ANDROID_NDK_HOME:-$(find "$ANDROID_HOME/ndk" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -V | tail -1)}
RELEASE=$(sed -n 's/^Release: *\([0-9]*\).*/\1/p' "$REPO/packaging/rpm/everydesk.spec")
# O Android só atualiza para um código maior: 1.2.3, release 4 → 1020304.
IFS=. read -r MAJOR MINOR PATCH <<< "$VERSION"
VERSION_CODE=$((MAJOR * 1000000 + MINOR * 10000 + PATCH * 100 + RELEASE))
OUT=$DIST/android

[[ -d $ANDROID_HOME/platform-tools ]] || die "SDK do Android ausente em $ANDROID_HOME (ANDROID_HOME)"
[[ -n $ANDROID_NDK_HOME && -d $ANDROID_NDK_HOME ]] || die "NDK do Android ausente (ANDROID_NDK_HOME)"
command -v cargo-ndk >/dev/null || die "cargo-ndk ausente: cargo install cargo-ndk"
require_rust_toolchain
for target in aarch64-linux-android x86_64-linux-android; do
    [[ -d $RUST_TOOLCHAIN_DIR/lib/rustlib/$target ]] \
        || die "alvo $target ausente: rustup target add --toolchain $RUST_TOOLCHAIN $target"
done
export ANDROID_HOME ANDROID_NDK_HOME CARGO_TARGET_DIR=$WORK/target-android CARGO_BUILD_JOBS=$JOBS
export PATH=$FLUTTER_SDK/bin:$PATH
mkdir -p "$OUT"

step "libeverydesk_ffi.so (cargo-ndk, API 29)"
(cd "$REPO" && cargo ndk -t arm64-v8a -t x86_64 --platform 29 -o apps/client/android/app/src/main/jniLibs \
    build --release --locked -p everydesk-ffi --features ironrdp)

step "APK $VERSION ($VERSION_CODE)"
[[ -n ${EVERYDESK_ANDROID_KEYSTORE:-} ]] \
    || echo "AVISO: sem EVERYDESK_ANDROID_KEYSTORE o APK sai com a chave de depuração; serve só para teste." >&2
(cd "$REPO/apps/client" && flutter build apk --release --target-platform android-arm64,android-x64 \
    --build-name="$VERSION" --build-number="$VERSION_CODE")

rm -f "$OUT"/*.apk "$OUT/SHA256SUMS"
cp "$REPO/apps/client/build/app/outputs/flutter-apk/app-release.apk" "$OUT/everydesk-$VERSION.apk"
write_checksums "$OUT"
step "pronto: $OUT"
ls -l "$OUT"
