#!/usr/bin/env bash
# Teste ponta a ponta do Control Plane com Keycloak real (T-402).
# Sobe a imagem oficial em loopback com senha de admin aleatória, roda o teste ignorado
# `keycloak` e remove o contêiner ao sair, mesmo em caso de falha.
#
# Requer podman, curl e DATABASE_URL apontando para um Postgres de teste com permissão de
# CREATE DATABASE (o #[sqlx::test] cria um banco por teste).
set -euo pipefail

: "${DATABASE_URL:?defina DATABASE_URL para o Postgres de teste}"
image="${EVERYDESK_KC_IMAGE:-quay.io/keycloak/keycloak:26.4}"
port="${EVERYDESK_KC_PORT:-18080}"
name="everydesk-kc-e2e-$$"
workdir="$(mktemp -d)"

cleanup() {
    podman rm -f "$name" >/dev/null 2>&1 || true
    rm -rf "$workdir"
}
trap cleanup EXIT

# A senha vai por arquivo de ambiente (0600) para não aparecer na linha de comando do podman.
EVERYDESK_KC_ADMIN_PASSWORD="$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)"
umask 077
printf 'KC_BOOTSTRAP_ADMIN_USERNAME=admin\nKC_BOOTSTRAP_ADMIN_PASSWORD=%s\n' \
    "$EVERYDESK_KC_ADMIN_PASSWORD" >"$workdir/kc.env"
export EVERYDESK_KC_ADMIN_PASSWORD EVERYDESK_KC_URL="http://127.0.0.1:${port}"

podman run -d --name "$name" -p "127.0.0.1:${port}:8080" --env-file "$workdir/kc.env" \
    "$image" start-dev >/dev/null

for _ in $(seq 1 120); do
    if curl -fsS -o /dev/null "$EVERYDESK_KC_URL/realms/master" 2>/dev/null; then
        break
    fi
    sleep 1
done

cargo test -p everydesk-cp --test keycloak -- --ignored --nocapture
