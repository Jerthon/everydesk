#!/bin/bash
# Primeira inicialização do Postgres do kit (só roda com o volume vazio). Papéis do CP
# — dono do schema (migrações), aplicação (sem UPDATE/DELETE em events) e retenção — e o banco do
# Keycloak. Os papéis existem antes da primeira migração, que é quando ela distribui os privilégios.
# As senhas vêm de arquivos montados e entram pelo \set do psql, fora de qualquer linha de comando.
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<'SQL'
\set owner_pw `tr -d '\r\n' < /run/secrets/postgres-init/everydesk-owner`
\set app_pw `tr -d '\r\n' < /run/secrets/postgres-init/everydesk-app`
\set retention_pw `tr -d '\r\n' < /run/secrets/postgres-init/everydesk-retention`
\set keycloak_pw `tr -d '\r\n' < /run/secrets/postgres-init/keycloak`
CREATE ROLE everydesk_owner LOGIN PASSWORD :'owner_pw';
CREATE ROLE everydesk_app LOGIN PASSWORD :'app_pw';
CREATE ROLE everydesk_retention LOGIN PASSWORD :'retention_pw';
CREATE ROLE keycloak LOGIN PASSWORD :'keycloak_pw';
CREATE DATABASE everydesk OWNER everydesk_owner;
CREATE DATABASE keycloak OWNER keycloak;
REVOKE ALL ON DATABASE everydesk FROM PUBLIC;
REVOKE ALL ON DATABASE keycloak FROM PUBLIC;
GRANT CONNECT ON DATABASE everydesk TO everydesk_app, everydesk_retention;
SQL
