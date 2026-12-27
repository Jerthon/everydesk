#!/usr/bin/env bash
# Confere uma instância do kit a partir do próprio servidor: saúde do CP (banco incluso), descoberta OIDC
# para os apps, OpenAPI, chave pública, redirecionamento do console ao Keycloak e device code habilitado.
# Uso: ./check.sh <dir da instância>   (EVERYDESK_CP_ADDR=IP conecta nesse endereço, ex. o IP do Service)
set -uo pipefail

DIR=${1:?uso: check.sh <dir da instância>}
# shellcheck source=/dev/null
source "$DIR/instance.env"
addr=${EVERYDESK_CP_ADDR:-$BIND}
case $addr in
    0.0.0.0) addr=127.0.0.1 ;;
    ::) addr=::1 ;;
esac
[[ $addr == *:* ]] && addr="[$addr]"
CURL=(curl -sS --max-time 15 --resolve "$NAME:$CP_PORT:$addr" --resolve "$NAME:$SSO_PORT:$addr")
[[ -f $DIR/ca-everydesk.pem ]] && CURL+=(--cacert "$DIR/ca-everydesk.pem")

failures=0
result() { # <ok?> <descrição>
    if [[ $1 == 0 ]]; then echo "ok     $2"; else echo "FALHA  $2"; failures=$((failures + 1)); fi
}
contains() { [[ $2 == *"$1"* ]]; }

body=$("${CURL[@]}" "$CP_URL/healthz" 2>&1)
[[ $body == ok ]]; result $? "CP responde e alcança o Postgres ($CP_URL/healthz)"

body=$("${CURL[@]}" "$CP_URL/v1/cp/oidc" 2>&1)
contains "\"issuer\":\"$ISSUER\"" "$body" && contains '"client_id":"everydesk-app"' "$body"
result $? "descoberta OIDC dos apps (/v1/cp/oidc)"

body=$("${CURL[@]}" "$CP_URL/v1/openapi.json" 2>&1)
contains '"openapi":"3.1' "$body"; result $? "contrato OpenAPI (/v1/openapi.json)"

body=$("${CURL[@]}" "$CP_URL/v1/cp/public-key" 2>&1)
contains '"algorithm":"Ed25519"' "$body"; result $? "chave pública do CP (/v1/cp/public-key)"

line=$("${CURL[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' "$CP_URL/console/login" 2>&1)
code=${line%% *} target=${line#* }
[[ $code =~ ^30[1237]$ && $target == "$ISSUER/protocol/openid-connect/auth?"* \
    && $target == *client_id=everydesk-console* && $target == *code_challenge_method=S256* ]]
result $? "console redireciona ao Keycloak com PKCE (/console/login)"

body=$("${CURL[@]}" "$ISSUER/.well-known/openid-configuration" 2>&1)
contains '"device_authorization_endpoint"' "$body"; result $? "Keycloak publica o device code (RFC 8628)"

if (( failures )); then
    echo "$failures verificação(ões) falharam; veja '${LOGS_HINT:-podman pod logs everydesk-cp}'."
    exit 1
fi
echo "Instância ok."
