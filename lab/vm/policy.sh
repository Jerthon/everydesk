#!/usr/bin/env bash
# Aplica uma das políticas de exemplo NUMA VM DE TESTE e reinicia o agente. Os dois perfis liberam os
# mesmos modos; o pessoal liga a área de transferência e a confiança no primeiro acesso.
# Uso: policy.sh <vm> [personal|corporate]   (padrão: personal)
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"
PROFILE=${2:-personal}
[[ $PROFILE == personal || $PROFILE == corporate ]] || die "perfil desconhecido: $PROFILE"
"$LAB_SRC/ssh.sh" "$VM_NAME" "sudo bash -euc '
    cp /usr/share/everydesk/examples/policy-$PROFILE.toml /etc/everydesk/policy.toml
    chown root:everydesk /etc/everydesk/policy.toml
    chmod 0640 /etc/everydesk/policy.toml
    restorecon /etc/everydesk/policy.toml
    systemctl restart everydesk-agentd
    sleep 3
    grep ^profile /etc/everydesk/policy.toml
    systemctl is-active everydesk-agentd
'"
