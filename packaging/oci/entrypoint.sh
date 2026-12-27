#!/bin/bash
# Entrada da imagem do Control Plane: `serve` (padrão), `migrate` ou qualquer subcomando do everydesk-cp.
# Segredos chegam como arquivos montados em $EVERYDESK_CP_SECRETS, nunca no ambiente do contêiner (que
# aparece em `podman inspect`), e viram variáveis só deste processo.
set -euo pipefail

secrets=${EVERYDESK_CP_SECRETS:-/run/secrets/everydesk-cp}
config=${EVERYDESK_CP_CONFIG:-/etc/everydesk-cp/cp.toml}

secret() {
    [[ -r $secrets/$1 ]] && tr -d '\r\n' < "$secrets/$1"
}

case ${1:-serve} in
serve)
    DATABASE_URL=$(secret database-url) || { echo "segredo database-url ausente em $secrets" >&2; exit 1; }
    export DATABASE_URL
    if url=$(secret database-retention-url); then
        export DATABASE_RETENTION_URL=$url
    fi
    exec everydesk-cp serve --config "$config"
    ;;
migrate)
    # Papel dono do schema, montado só no contêiner de migração: o CP em execução não tem DDL.
    DATABASE_URL=$(secret database-owner-url) || { echo "segredo database-owner-url ausente em $secrets" >&2; exit 1; }
    export DATABASE_URL
    # O cp.toml aponta o segredo do cliente OIDC, que a migração não usa e este contêiner não recebe.
    export EVERYDESK_OIDC_CLIENT_SECRET=nao-usado-pela-migracao
    # O Postgres do mesmo pod pode ainda estar inicializando.
    for _ in $(seq 1 60); do
        everydesk-cp migrate --config "$config" && exit 0
        sleep 2
    done
    echo "migrações não aplicadas: Postgres indisponível ou papel sem permissão" >&2
    exit 1
    ;;
*)
    exec everydesk-cp "$@"
    ;;
esac
