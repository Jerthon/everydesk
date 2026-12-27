#!/usr/bin/env bash
# Cliente FreeRDP do host sem abrir janela na sessão do usuário: SDL com driver de vídeo "offscreen".
# Uso: freerdp-headless.sh <porta> <usuário> <arquivo-senha> <segundos> [opções extras do FreeRDP]
# Todos os argumentos vão pela entrada padrão (/args-from:stdin): a senha nunca aparece em `ps`.
set -euo pipefail
PORT=${1:?porta}
USER_NAME=${2:?usuário}
SECRET=${3:?arquivo com a senha}
SECS=${4:?segundos conectado}
shift 4
# Configuração e certificados conhecidos do FreeRDP ficam no laboratório, não no ~/.config do usuário.
# Um diretório por porta: o TOFU do FreeRDP não mistura VMs diferentes atrás do mesmo 127.0.0.1.
export XDG_CONFIG_HOME=${EVERYDESK_LAB_DIR:-$HOME/.local/share/everydesk-lab}/freerdp-config/$PORT
mkdir -p "$XDG_CONFIG_HOME"
export SDL_VIDEODRIVER=offscreen SDL_AUDIODRIVER=dummy
{
    printf '%s\n' "/v:127.0.0.1:$PORT" "/u:$USER_NAME" "/cert:tofu" "/log-level:INFO" "-clipboard"
    printf '/p:%s\n' "$(cat "$SECRET")"
    for extra in "$@"; do printf '%s\n' "$extra"; done
} | timeout --signal=INT "$SECS" sdl-freerdp /args-from:stdin 2>&1 || true
