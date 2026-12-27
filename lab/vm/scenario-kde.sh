#!/usr/bin/env bash
# PoC de privacidade do KRdp 6.8 em VM (T-014..T-016 virtual), sem o agente: registra o que o
# ExclusiveMode faz de fato com a "tela física" (QMP screendump), o "alto-falante físico" (WAV) e o
# estado de bloqueio no logind. Pré-requisito: kde-setup.sh e reinício com autologin do "lab".
# Uso: scenario-kde.sh <vm> [exclusive=true]
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"
# Falha de um passo de observação não pode interromper a coleta dos demais.
set +e
EXCLUSIVE=${2:-true}
OUT=$LAB_DIR/results/kde-exclusive-$EXCLUSIVE
rm -rf "$OUT"
mkdir -p "$OUT"
CANARY=$LAB_SRC/../../target/wp-lab-lab/release/ed-canary-visual
shot() { python3 -I "$LAB_SRC/qmp.py" "$VM_DIR/qmp.sock" screendump "$OUT/$1.png"; echo "captura $1"; }
user_env='export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus WAYLAND_DISPLAY=wayland-0'
vm() { "$LAB_SRC/ssh.sh" "$VM_NAME" "$user_env; $*"; }
state() { vm 'loginctl list-sessions --no-legend; for s in $(loginctl list-sessions --no-legend | awk "{print \$1}"); do loginctl show-session $s -p Id -p Name -p Seat -p Class -p Active -p State -p LockedHint -p Type | paste -sd" "; done' > "$OUT/$1.logind.txt" 2>&1; echo "logind $1: $(grep -c Active=yes "$OUT/$1.logind.txt") ativas"; }

"$LAB_SRC/scp.sh" "$VM_NAME" /home/lab/ "$CANARY"
vm 'wpctl set-mute @DEFAULT_AUDIO_SINK@ 0; wpctl set-volume @DEFAULT_AUDIO_SINK@ 0.8' || true
# Controle positivo: som tocado com a sessão local precisa aparecer no WAV, senão o teste de silêncio não vale.
CTRL=$(stat -c %s "$VM_DIR/audio.wav" 2>/dev/null || echo 44)
vm 'paplay /usr/share/sounds/freedesktop/stereo/complete.oga; paplay /usr/share/sounds/freedesktop/stereo/bell.oga' || true
sleep 2
python3 -I "$LAB_SRC/wav-level.py" "$VM_DIR/audio.wav" --from-byte "$CTRL" | tee "$OUT/audio-controle-local.json"
shot 0-desktop
state 0-desktop
vm 'systemd-run --user --quiet --unit=ed-canary --collect /home/lab/ed-canary-visual' || true
sleep 4
shot 1-canary
WAV_START=$(stat -c %s "$VM_DIR/audio.wav" 2>/dev/null || echo 44)

# Sem o agente, o certificado é responsabilidade de quem configura (o KCM gera um; aqui, openssl).
vm 'mkdir -p ~/.local/share/krdpserver && openssl req -nodes -new -x509 -days 1 -batch -subj /CN=fed-kde \
    -keyout ~/.local/share/krdpserver/krdp.key -out ~/.local/share/krdpserver/krdp.crt 2>/dev/null
    kwriteconfig6 --file krdpserverrc --group General --key Certificate ~/.local/share/krdpserver/krdp.crt
    kwriteconfig6 --file krdpserverrc --group General --key CertificateKey ~/.local/share/krdpserver/krdp.key'
vm "kwriteconfig6 --file krdpserverrc --group General --key SystemUserEnabled true
    kwriteconfig6 --file krdpserverrc --group General --key ExclusiveMode $EXCLUSIVE
    kwriteconfig6 --file krdpserverrc --group General --key ListenPort 3389
    command -v flatpak >/dev/null && flatpak permission-set kde-authorized remote-desktop org.kde.krdpserver yes
    systemctl --user restart app-org.kde.krdpserver.service; sleep 3
    systemctl --user is-active app-org.kde.krdpserver.service"
"$LAB_SRC/ssh.sh" "$VM_NAME" 'sudo firewall-cmd --add-port=3389/tcp >/dev/null 2>&1 || true'

# Com SystemUserEnabled (PAM) o KRdp 6.8 só oferece TLS: a credencial vai no Client Info e o KRdp a
# valida no PAM. Com NLA a negociação falha (observado na VM).
"$LAB_SRC/freerdp-headless.sh" "$RDP_PORT" lab "$VM_DIR/password" 45 /sec:tls > "$OUT/cliente.log" 2>&1 &
CLIENT=$!
sleep 12
shot 2-remoto-12s
state 2-remoto
vm 'paplay /usr/share/sounds/freedesktop/stereo/complete.oga 2>/dev/null; paplay /usr/share/sounds/freedesktop/stereo/bell.oga 2>/dev/null' || true
sleep 10
shot 3-remoto-22s
vm 'kscreen-doctor -o 2>/dev/null | sed "s/\x1b\[[0-9;]*m//g" | head -20' > "$OUT/3-kscreen.txt" 2>&1
wait $CLIENT || true
sleep 6
shot 4-depois
state 4-depois
python3 -I "$LAB_SRC/wav-level.py" "$VM_DIR/audio.wav" --from-byte "$WAV_START" | tee "$OUT/audio-fisico.json"
vm 'journalctl --user -u app-org.kde.krdpserver.service --since "-3min" --no-pager | tail -40' > "$OUT/krdp.log" 2>&1
grep -iE "connected|authenticat|error|gfx|h264|disconnect" "$OUT/cliente.log" | grep -v cliprdr_file | head -8
echo "resultados em $OUT"
