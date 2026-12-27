#!/usr/bin/env bash
# Teste ponta a ponta de uma instância do kit do CP (packaging/oci/kit) com o everydesk-cli de verdade:
# usuários de teste no Keycloak, token de administrador por device code (senha + OTP), token de
# enrollment pela API, `cp enroll`, `cp login` (device code), `cp hosts` e revogação, conferidos no banco.
# Remove os usuários de teste ao terminar. Exige o administrador temporário do Keycloak (kc-bootstrap).
#
# Uso: packaging/oci/e2e/run.sh <dir da instância> <caminho do everydesk-cli>
# O cofre do cli é um gnome-keyring descartável num D-Bus privado: o chaveiro do usuário não é tocado.
set -euo pipefail

INSTANCE=$1 CLI=$2
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
# Sockets Unix têm limite de 108 bytes no caminho: o runtime do D-Bus privado fica num nome curto.
RUN=$(mktemp -d /tmp/edkr.XXXXXX)
trap 'rm -rf "$W" "$RUN"' EXIT
mkdir -p "$W/data" "$W/config" "$W/cli"
# O podman (consultas ao banco) continua usando o ambiente real do usuário.
export E2E_PODMAN_RUNTIME=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
export E2E_PODMAN_DBUS=${DBUS_SESSION_BUS_ADDRESS:-unix:path=$E2E_PODMAN_RUNTIME/bus}
export XDG_DATA_HOME=$W/data XDG_CONFIG_HOME=$W/config XDG_RUNTIME_DIR=$RUN
unset DBUS_SESSION_BUS_ADDRESS GNOME_KEYRING_CONTROL SSH_AUTH_SOCK
# O gnome-keyring sobe por ativação D-Bus; a coleção "session" (em memória) vira a padrão do cofre.
dbus-run-session -- bash -euc '
    dbus-send --session --print-reply --dest=org.freedesktop.secrets /org/freedesktop/secrets \
        org.freedesktop.Secret.Service.SetAlias string:default \
        objpath:/org/freedesktop/secrets/collection/session >/dev/null
    python3 -I "$1/e2e.py" "$2" "$3" "$4"
' _ "$HERE" "$INSTANCE" "$CLI" "$W"
