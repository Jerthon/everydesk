#!/usr/bin/env bash
# Transforma uma VM Fedora 44 em host KDE Plasma 6.8 com KRdp 6.8 (updates do F44) para a PoC de
# privacidade (T-014..T-016 em VM). Autologin do usuário "lab" SÓ nesta VM de teste: é o cenário de
# sessão existente na console; em produção o produto nunca configura autologin.
# Uso: kde-setup.sh <vm>
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"

"$LAB_SRC/ssh.sh" "$VM_NAME" 'sudo bash -euc "
    dnf -y -q upgrade --refresh >/dev/null
    # kernel-modules traz o driver da placa HDA: a imagem Cloud só tem kernel-modules-core, sem som, e o
    # \"alto-falante físico\" (WAV do QEMU) ficaria mudo por falta de driver, não por privacidade.
    dnf -y -q install @kde-desktop-environment krdp pipewire wireplumber pipewire-pulseaudio \
        pulseaudio-utils mesa-dri-drivers kernel-modules >/dev/null
    # Fedora 44 KDE usa o Plasma Login Manager (derivado do SDDM), não o SDDM.
    mkdir -p /etc/plasmalogin.conf.d
    printf \"[Autologin]\nUser=lab\nSession=plasma\nRelogin=false\n\" > /etc/plasmalogin.conf.d/90-everydesk-lab.conf
    # O assistente de primeiro uso (plasma-setup) roda antes do login até existir /etc/plasma-setup-done;
    # a conta \"lab\" já vem do cloud-init.
    touch /etc/plasma-setup-done
    systemctl set-default graphical.target
    systemctl enable plasmalogin
    rpm -q krdp plasma-workspace kwin
"'
echo "Reinicie a VM (stop.sh/start.sh) para entrar na sessão Plasma com autologin."
