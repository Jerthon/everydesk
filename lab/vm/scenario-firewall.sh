#!/usr/bin/env bash
# Cenário do firewall dinâmico em VM com firewalld real: endpoint xrdp provisionado
# pelo agente, acesso não assistido com rede explícita, regra rica criada só para a origem, remoção ao
# desligar e reaplicação depois de `firewall-cmd --reload`. Uso: scenario-firewall.sh <vm>
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"

"$LAB_SRC/ssh.sh" "$VM_NAME" 'bash -s' <<'REMOTE'
set -u
step() { printf '\n== %s\n' "$*"; }
rules() { sudo firewall-cmd --zone="$(sudo firewall-cmd --get-default-zone)" --list-rich-rules; }
step "xrdp + endpoint REMOTE_LOGIN provisionado pelo agente"
rpm -q xrdp >/dev/null 2>&1 || sudo dnf -y -q install xrdp xorgxrdp >/dev/null 2>&1
sudo everydeskctl endpoints add --id remoto --backend xrdp --mode remote-login --port 3389 --opt-in 2>&1 | tail -3
sudo everydeskctl endpoints list 2>&1 | tail -3
step "acesso não assistido com rede explícita 198.51.100.0/24"
sudo everydeskctl unattended enable --uid 1000 --network 198.51.100.0/24 --yes 2>&1 | tail -2
sleep 3
rules
step "reload do firewalld descarta regras de runtime; o agente reaplica"
sudo firewall-cmd --reload >/dev/null
sleep 5
rules
step "sem rede explícita, zona pública não recebe as faixas privadas padrão"
sudo everydeskctl unattended enable --uid 1000 --yes 2>&1 | tail -1
sleep 3
echo "regras: $(rules | grep -c rule)"
sudo everydeskctl diagnose --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print("notas:", d["firewall"].get("notes"))'
step "desligar o acesso não assistido remove tudo"
sudo everydeskctl unattended disable 2>&1 | tail -1
sleep 3
echo "regras: $(rules | grep -c rule)"
step "AVC do everydesk"
sudo ausearch --input-logs -m AVC,USER_AVC -ts boot 2>/dev/null | grep everydesk | tail -5
echo "negações: $(sudo ausearch --input-logs -m AVC,USER_AVC -ts boot 2>/dev/null | grep -c everydesk)"
REMOTE
