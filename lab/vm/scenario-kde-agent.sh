#!/usr/bin/env bash
# PRIVATE_EXISTING de ponta a ponta em VM KDE 6.8: RPMs reais, política pessoal, endpoint KRdp
# provisionado pelo agente, conexão do host e observação da tela física (QMP), do áudio físico (WAV),
# do logind e do estado publicado pelo agente. Uso: scenario-kde-agent.sh <vm>
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"
set +e
OUT=$LAB_DIR/results/kde-agent
rm -rf "$OUT"
mkdir -p "$OUT"
shot() { python3 -I "$LAB_SRC/qmp.py" "$VM_DIR/qmp.sock" screendump "$OUT/$1.png"; echo "captura $1"; }
user_env='export XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus'
vm() { "$LAB_SRC/ssh.sh" "$VM_NAME" "$user_env; $*"; }
status() { vm 'sudo everydeskctl status --json 2>&1; loginctl list-sessions --no-legend' > "$OUT/$1.status.txt" 2>&1; echo "status $1:"; grep -oE '"(handoff|privacy)":"[A-Za-z_]+"' "$OUT/$1.status.txt" | sort -u | paste -sd' '; }

echo "== instalação"
vm 'rm -rf ~/rpms; mkdir -p ~/rpms'
"$LAB_SRC/scp.sh" "$VM_NAME" rpms/ "$LAB_DIR"/rpms/everydesk-0*.rpm
vm 'sudo dnf -y -q install ~/rpms/*.rpm >/dev/null 2>&1 || sudo dnf -y -q reinstall ~/rpms/*.rpm >/dev/null 2>&1; rpm -q everydesk'
"$LAB_SRC/policy.sh" "$VM_NAME" personal
vm 'systemctl --user daemon-reload; systemctl --user enable --now everydesk-session-agent.service 2>&1 | tail -1; sleep 2; systemctl --user is-active everydesk-session-agent.service'

echo "== endpoint PRIVATE_EXISTING pelo agente"
vm 'sudo everydeskctl endpoints add --id privado --backend krdp --mode private-existing --port 3389 --owner-uid 1000 2>&1 | tail -4'
vm 'sudo everydeskctl unattended enable --uid 1000 --network 10.0.2.0/24 --yes 2>&1 | tail -1; sleep 3; sudo firewall-cmd --list-rich-rules'
vm 'cat ~/.config/krdpserverrc 2>/dev/null; systemctl --user is-active app-org.kde.krdpserver.service'
python3 -I "$LAB_SRC/rdp-cert.py" 127.0.0.1 "$RDP_PORT" | tee "$OUT/cert.txt"
shot 0-antes
status 0-antes

WAV_START=$(stat -c %s "$VM_DIR/audio.wav")
"$LAB_SRC/freerdp-headless.sh" "$RDP_PORT" lab "$VM_DIR/password" 50 /sec:tls > "$OUT/cliente.log" 2>&1 &
CLIENT=$!
sleep 15
shot 1-remoto-15s
status 1-remoto
vm 'paplay /usr/share/sounds/freedesktop/stereo/complete.oga; paplay /usr/share/sounds/freedesktop/stereo/bell.oga' 2>/dev/null
sleep 10
shot 2-remoto-25s
wait $CLIENT
sleep 8
shot 3-depois
status 3-depois
python3 -I "$LAB_SRC/wav-level.py" "$VM_DIR/audio.wav" --from-byte "$WAV_START" | tee "$OUT/audio-fisico.json"
vm 'sudo journalctl -u everydesk-agentd --since "-4min" --no-pager | tail -40' > "$OUT/agentd.log" 2>&1
vm 'journalctl --user -u everydesk-session-agent -u app-org.kde.krdpserver.service --since "-4min" --no-pager | grep -v log_build_warn | tail -40' > "$OUT/sessao.log" 2>&1
vm 'echo "AVC everydesk: $(sudo ausearch --input-logs -m AVC,USER_AVC -ts boot 2>/dev/null | grep -c everydesk)"'
echo "resultados em $OUT"
