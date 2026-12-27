#!/usr/bin/env bash
# Cenário T-150..T-153 em VM: instala o pacote everydesk gerado por rpm-build.sh numa VM Fedora 44 com
# SELinux enforcing e firewalld, e verifica unit (que já sobe na instalação), domínio SELinux, D-Bus,
# polkit, socket de retomada, pam_everydesk nas pilhas do greeter e ausência de AVC.
# Uso: scenario-install.sh <vm>
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"
RPMS=$LAB_DIR/rpms
ls "$RPMS"/everydesk-0*.rpm >/dev/null 2>&1 || die "rode rpm-build.sh antes"

"$LAB_SRC/ssh.sh" "$VM_NAME" 'rm -rf ~/rpms && mkdir -p ~/rpms'
"$LAB_SRC/scp.sh" "$VM_NAME" rpms/ "$RPMS"/everydesk-0*.rpm
"$LAB_SRC/ssh.sh" "$VM_NAME" 'bash -s' <<'REMOTE'
set -u
step() { printf '\n== %s\n' "$*"; }
step "instalação"
sudo dnf -y -q install ~/rpms/*.rpm >/dev/null 2>&1 && echo ok || { echo FALHOU; sudo dnf -y install ~/rpms/*.rpm 2>&1 | tail -5; }
rpm -q everydesk
step "SELinux"
getenforce
sudo semodule -l | grep -w everydesk
ls -Z /usr/libexec/everydesk/everydesk-agentd | awk '{print $1}'
step "unit (sobe na instalação)"
sleep 3
systemctl is-enabled everydesk-agentd
systemctl is-active everydesk-agentd
ps -eZ | grep everydesk-agen | awk '{print $1, $NF}'
id everydesk
step "D-Bus e CLI"
busctl --system --no-pager introspect org.everydesk.Agent1 /org/everydesk/Agent1 2>&1 | grep -c "method" | sed 's/^/métodos: /'
sudo everydeskctl status 2>&1 | head -5
sudo everydeskctl diagnose --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print("firewall:", d.get("firewall")); print("remediações:", [r.get("code") for r in d.get("remediation",[])])'
step "socket de retomada"
ls -lZ /run/everydesk/reclaim.sock 2>&1 | awk '{print $1, $5, $NF}'
python3 - <<'PY'
import socket
s = socket.socket(socket.AF_UNIX)
s.settimeout(5)
s.connect("/run/everydesk/reclaim.sock")
s.sendall(b"reclaim lab login -\n")
print("resposta:", s.recv(16).decode().strip())
PY
step "gancho nas pilhas do greeter e da tela de bloqueio"
grep -H pam_everydesk /etc/pam.d/plasmalogin /etc/pam.d/sddm /etc/pam.d/kde /etc/pam.d/passwd 2>/dev/null
grep -l pam_everydesk /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/sudo 2>/dev/null \
    && echo "FALHA: gancho fora do greeter" || echo "pilhas comuns intactas"
step "pam_everydesk (serviço de teste isolado)"
ls -lZ /usr/lib64/security/pam_everydesk.so | awk '{print $1, $NF}'
printf 'auth required pam_permit.so\nauth optional pam_everydesk.so\naccount required pam_permit.so\n' | sudo tee /etc/pam.d/everydesk-lab-test >/dev/null
sudo pamtester -v everydesk-lab-test lab authenticate setcred 2>&1 | tail -3
sudo rm -f /etc/pam.d/everydesk-lab-test
step "AVC do everydesk"
sudo ausearch --input-logs -m AVC,USER_AVC -ts boot 2>/dev/null | grep -c everydesk | sed 's/^/negações: /'
REMOTE
