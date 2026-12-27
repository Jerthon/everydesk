#!/usr/bin/env bash
# Transforma uma VM Fedora 44 em host GNOME (GDM, Mutter, portal do GNOME) para o servidor próprio no
# GNOME (T-192). Login automático do usuário "lab" SÓ nesta VM de teste: é o cenário de sessão existente
# na console; em produção o produto nunca configura login automático.
# Uso: gnome-setup.sh <vm>
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"

"$LAB_SRC/ssh.sh" "$VM_NAME" 'sudo bash -euc "
    dnf -y -q upgrade --refresh >/dev/null
    # kernel-modules traz o driver da placa HDA (a imagem Cloud só tem kernel-modules-core).
    dnf -y -q install @gnome-desktop gdm xdg-desktop-portal-gnome pipewire wireplumber \
        pipewire-pulseaudio pulseaudio-utils mesa-dri-drivers kernel-modules >/dev/null
    printf \"[daemon]\nAutomaticLoginEnable=True\nAutomaticLogin=lab\nInitialSetupEnable=False\n\" > /etc/gdm/custom.conf
    install -d -o lab -g lab ~lab/.config
    install -o lab -g lab -m 0644 /dev/null ~lab/.config/gnome-initial-setup-done
    # Sem descanso de tela, bloqueio por inatividade nem boas-vindas: o teste olha a tela física por QMP.
    mkdir -p /etc/dconf/db/local.d /etc/dconf/profile
    test -f /etc/dconf/profile/user || printf \"user-db:user\nsystem-db:local\n\" > /etc/dconf/profile/user
    printf \"[org/gnome/desktop/session]\nidle-delay=uint32 0\n\n[org/gnome/desktop/screensaver]\nlock-enabled=false\n\n[org/gnome/shell]\nwelcome-dialog-last-shown-version=\047999\047\n\" \
        > /etc/dconf/db/local.d/00-everydesk-lab
    dconf update
    systemctl set-default graphical.target
    systemctl enable gdm
    rpm -q gnome-shell mutter gdm xdg-desktop-portal-gnome
"'
echo "Reinicie a VM (stop.sh/start.sh) para entrar na sessão GNOME com login automático."
