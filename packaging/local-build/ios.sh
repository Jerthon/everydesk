#!/usr/bin/env bash
# App do celular para iOS e iPadOS: a libeverydesk_ffi.a com o IronRDP, para o aparelho e o simulador dos Macs
# com Apple Silicon, e o app pelo Flutter. Só roda num Mac com Xcode, Flutter e rustup.
# Com EVERYDESK_IOS_TEAM (time da conta de desenvolvedor da Apple) e EVERYDESK_IOS_EXPORT_OPTIONS (caminho do
# ExportOptions.plist), sai o .ipa assinado em dist/<versão>/ios/. Sem elas, só o build sem assinatura, que
# confere a compilação mas não instala em aparelho.
# Uso: packaging/local-build/ios.sh
source "$(dirname "$0")/common.sh"

[[ $(uname -s) == Darwin ]] || die "o build do iOS exige macOS com Xcode"
command -v xcodebuild >/dev/null || die "Xcode ausente"
export PATH=$FLUTTER_SDK/bin:$PATH
command -v flutter >/dev/null || die "Flutter ausente (FLUTTER_SDK)"
for target in aarch64-apple-ios aarch64-apple-ios-sim; do
    rustup target list --installed --toolchain "$RUST_TOOLCHAIN" | grep -qx "$target" \
        || die "alvo $target ausente: rustup target add --toolchain $RUST_TOOLCHAIN $target"
done
RELEASE=$(sed -n 's/^Release: *\([0-9]*\).*/\1/p' "$REPO/packaging/rpm/everydesk.spec")
OUT=$DIST/ios
LIBS=$REPO/apps/client/ios/rust
# O mínimo do Runner.xcodeproj: sem ele os objetos do Rust saem para o iOS do Xcode e o ligador reclama.
export IPHONEOS_DEPLOYMENT_TARGET=17.0 CARGO_TARGET_DIR=$WORK/target-ios CARGO_BUILD_JOBS=$JOBS

for pair in aarch64-apple-ios:iphoneos aarch64-apple-ios-sim:iphonesimulator; do
    target=${pair%%:*}
    sdk=${pair##*:}
    step "libeverydesk_ffi.a ($target)"
    # Estática: o iOS só carrega biblioteca dinâmica de dentro de um framework assinado. O Flutter/EveryDesk.xcconfig
    # a liga ao executável do app, com as bibliotecas do sistema que ela pede.
    log=$WORK/ios-$target.log
    (cd "$REPO" && cargo rustc --release --locked -p everydesk-ffi --lib --features ironrdp --target "$target" \
        --crate-type staticlib -- --print native-static-libs) 2>&1 | tee "$log"
    for flag in $(sed -n 's/.*native-static-libs: //p' "$log"); do
        case $flag in -lSystem | -lc | -lm) continue ;; esac # o clang já liga
        grep -q -- "$flag" "$REPO/apps/client/ios/Flutter/EveryDesk.xcconfig" \
            || die "o núcleo agora pede $flag: acrescente ao OTHER_LDFLAGS de apps/client/ios/Flutter/EveryDesk.xcconfig"
    done
    mkdir -p "$LIBS/$sdk"
    cp "$CARGO_TARGET_DIR/$target/release/libeverydesk_ffi.a" "$LIBS/$sdk/"
done

cd "$REPO/apps/client"
if [[ -z ${EVERYDESK_IOS_TEAM:-} || -z ${EVERYDESK_IOS_EXPORT_OPTIONS:-} ]]; then
    step "app $VERSION ($RELEASE), sem assinatura"
    echo "AVISO: sem EVERYDESK_IOS_TEAM e EVERYDESK_IOS_EXPORT_OPTIONS o app não é assinado e não instala em aparelho." >&2
    flutter build ios --release --no-codesign --build-name="$VERSION" --build-number="$RELEASE"
    step "pronto: $REPO/apps/client/build/ios/iphoneos/Runner.app"
    exit 0
fi

step "app $VERSION ($RELEASE)"
# O time vai ao xcodebuild pelas variáveis FLUTTER_XCODE_*, sem ficar gravado no projeto. O número do build
# segue o release dos pacotes: a App Store só aceita um número maior.
FLUTTER_XCODE_DEVELOPMENT_TEAM=$EVERYDESK_IOS_TEAM FLUTTER_XCODE_CODE_SIGN_STYLE=Automatic \
    flutter build ipa --release --build-name="$VERSION" --build-number="$RELEASE" \
    --export-options-plist="$EVERYDESK_IOS_EXPORT_OPTIONS"

mkdir -p "$OUT"
rm -f "$OUT"/*.ipa "$OUT/SHA256SUMS"
cp build/ios/ipa/*.ipa "$OUT/everydesk-$VERSION-$RELEASE.ipa"
# O sha256sum do write_checksums é do GNU; o macOS tem o shasum, com a mesma saída.
(cd "$OUT" && shasum -a 256 -- *.ipa > SHA256SUMS)
step "pronto: $OUT"
ls -l "$OUT"
