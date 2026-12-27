#!/usr/bin/env bash
# Imagem OCI do Control Plane + kit de servidor (PostgreSQL 17, Keycloak 26.4 e CP num pod do podman).
# Saída em $DIST/control-plane/: everydesk-cp-<versão>.oci.tar, everydesk-cp-kit-<versão>.tar.gz e SHA256SUMS.
# Uso: packaging/local-build/cp-image.sh
#   CP_IMAGE_WITH_DEPS=1  inclui as imagens do Postgres e do Keycloak (servidor sem acesso aos registros)
source "$(dirname "$0")/common.sh"

IMAGE=localhost/everydesk-cp:$VERSION
OUT=$DIST/control-plane
CTX=$WORK/cp-image
rm -rf "$CTX"
mkdir -p "$CTX" "$OUT"

step "fontes e vendor (build offline)"
snapshot_sources "$CTX/everydesk-src.tar.gz" "everydesk-$VERSION"
vendor=$(vendor_tarball)
ln -f "$vendor" "$CTX/vendor.tar.gz" 2>/dev/null || cp "$vendor" "$CTX/vendor.tar.gz"

step "imagem $IMAGE"
podman build --pull=missing --layers -f "$REPO/packaging/oci/Containerfile" \
    --build-arg "VERSION=$VERSION" --build-arg "CARGO_BUILD_JOBS=$JOBS" -t "$IMAGE" "$CTX"
podman run --rm "$IMAGE" --version

step "arquivos em $OUT"
rm -f "$OUT"/everydesk-cp-*.oci.tar "$OUT"/everydesk-cp-kit-*.tar.gz "$OUT"/deps-*.oci.tar
podman save --format oci-archive -o "$OUT/everydesk-cp-$VERSION.oci.tar" "$IMAGE"

KIT=$CTX/everydesk-cp-kit-$VERSION
# Sem a instância local de teste nem o .env dela: segredos não entram no kit.
mkdir -p "$KIT"
tar -C "$REPO/packaging/oci/kit" --exclude='./instance*' --exclude=./.env -cf - . | tar -C "$KIT" -xf -
sed -i "s|^CP_IMAGE=.*|CP_IMAGE=$IMAGE|" "$KIT/images.env"
sed -i "s|EVERYDESK_CP_IMAGE:-[^}]*}|EVERYDESK_CP_IMAGE:-$IMAGE}|" "$KIT/compose.yaml"
# O compose.yaml repete as imagens como padrão (o .env não as carrega entre versões do kit).
(
    # shellcheck source=/dev/null
    source "$KIT/images.env"
    for ref in "$POSTGRES_IMAGE" "$KEYCLOAK_IMAGE" "$CP_IMAGE"; do
        grep -qF ":-$ref}" "$KIT/compose.yaml" || die "compose.yaml e images.env divergem: $ref"
    done
)
tar -C "$CTX" --owner=0 --group=0 --numeric-owner -czf "$OUT/everydesk-cp-kit-$VERSION.tar.gz" \
    "everydesk-cp-kit-$VERSION"

if [[ ${CP_IMAGE_WITH_DEPS:-0} == 1 ]]; then
    # shellcheck source=/dev/null
    source "$KIT/images.env"
    for ref in "$POSTGRES_IMAGE" "$KEYCLOAK_IMAGE"; do
        podman pull -q "$ref" >/dev/null
        name=${ref%%@*}
        podman save --format oci-archive -o "$OUT/deps-${name##*/}.oci.tar" "$ref"
    done
fi
write_checksums "$OUT"
rm -rf "$CTX"
ls -la "$OUT"
