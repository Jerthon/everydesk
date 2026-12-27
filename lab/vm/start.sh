#!/usr/bin/env bash
# Liga uma VM do laboratório em segundo plano.
# Uso: start.sh <nome>   (LAB_MEM=<MB> liga com menos memória que a do vm.conf; LAB_SNAPSHOT=1 descarta
# ao desligar tudo o que foi escrito nos discos e no NVRAM, para testes que mudam o estado da VM; LAB_TPM=1
# põe um TPM 2.0 do swtpm na VM Fedora, com o estado em <vm>/tpm; LAB_UEFI=1 a liga pelo OVMF, sem Secure
# Boot. O systemd-creds só soma o TPM sozinho com o firmware medindo o boot, então a selagem pede os dois)
# Saída de vídeo virtual = "monitor físico" (capturado por QMP screendump); placa de som HDA ligada a um
# WAV = "alto-falante físico". Assim as invariantes de tela e áudio são observáveis de fora da VM.
source "$(dirname "$0")/lib.sh"

load_vm "${1:?nome da VM}"
vm_running && die "VM $VM_NAME já está ligada"

FWD="hostfwd=tcp:127.0.0.1:$SSH_PORT-:22,hostfwd=tcp:127.0.0.1:$RDP_PORT-:3389"
for pair in ${EXTRA_FWD:-}; do
    FWD="$FWD,hostfwd=tcp:127.0.0.1:${pair#*:}-:${pair%%:*}"
done
COMMON=(
    -name "$VM_NAME" -machine q35,accel=kvm -cpu host -smp "$CPUS" -m "${LAB_MEM:-$MEM}"
    -qmp "unix:$VM_DIR/qmp.sock,server=on,wait=off"
    -serial "file:$VM_DIR/serial.log"
    -audiodev "wav,id=snd0,path=$VM_DIR/audio.wav"
    -device ich9-intel-hda -device "hda-output,audiodev=snd0"
    -display none -daemonize -pidfile "$VM_DIR/qemu.pid"
    ${LAB_SNAPSHOT:+-snapshot}
)

start_swtpm() {
    swtpm socket --tpm2 --tpmstate "dir=$VM_DIR/tpm" \
        --ctrl "type=unixio,path=$VM_DIR/swtpm.sock" --daemon --pid "file=$VM_DIR/swtpm.pid"
    sleep 0.5
}
TPM=(-chardev "socket,id=chrtpm,path=$VM_DIR/swtpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm)

case $KIND in
fedora)
    FEDORA_TPM=()
    if [[ -n ${LAB_TPM:-} ]]; then
        if [[ ! -d $VM_DIR/tpm ]]; then
            mkdir -p "$VM_DIR/tpm"
            chmod 700 "$VM_DIR/tpm"
            swtpm_setup --tpm2 --tpmstate "$VM_DIR/tpm" --config "$(swtpm_config)" --create-ek-cert \
                --create-platform-cert --lock-nvram --overwrite >/dev/null
        fi
        start_swtpm
        FEDORA_TPM=("${TPM[@]}" -device tpm-crb,tpmdev=tpm0)
    fi
    FEDORA_UEFI=()
    if [[ -n ${LAB_UEFI:-} ]]; then
        # A imagem do Fedora tem a partição EFI além da do BIOS.
        [[ -f $VM_DIR/OVMF_VARS.qcow2 ]] || cp /usr/share/edk2/ovmf/OVMF_VARS_4M.qcow2 "$VM_DIR/OVMF_VARS.qcow2"
        FEDORA_UEFI=(-drive "if=pflash,format=qcow2,unit=0,readonly=on,file=/usr/share/edk2/ovmf/OVMF_CODE_4M.qcow2"
                     -drive "if=pflash,format=qcow2,unit=1,file=$VM_DIR/OVMF_VARS.qcow2")
    fi
    qemu-system-x86_64 "${COMMON[@]}" "${FEDORA_TPM[@]}" "${FEDORA_UEFI[@]}" \
        -drive "if=virtio,file=$VM_DIR/disk.qcow2,format=qcow2,discard=unmap" \
        -drive "if=virtio,file=$VM_DIR/seed.iso,format=raw,readonly=on" \
        -netdev "user,id=n0,$FWD" -device virtio-net-pci,netdev=n0 \
        -device virtio-vga -device qemu-xhci -device usb-tablet
    ;;
windows)
    # TPM 2.0 por swtpm e Secure Boot com as chaves da Microsoft (OVMF secboot): Windows 11 sem burlar
    # requisito nenhum. NVMe e e1000e porque o Windows tem driver nativo para os dois.
    start_swtpm
    MEDIA=()
    if [[ -f $VM_DIR/install-media && ! -f $(cat "$VM_DIR/install-media") ]]; then
        # Disco externo da ISO desmontado: depois da instalação a VM liga do disco dela sem a mídia.
        echo "aviso: mídia de instalação ausente ($(cat "$VM_DIR/install-media")); ligando sem ela" >&2
    elif [[ -f $VM_DIR/install-media ]]; then
        # O AHCI do q35 tem um dispositivo por barramento: cada CD vai num ide.N próprio.
        MEDIA=(-drive "file=$(cat "$VM_DIR/install-media"),media=cdrom,readonly=on,if=none,id=cd0"
               -device ide-cd,drive=cd0,bus=ide.0,bootindex=1
               -drive "file=$VM_DIR/unattend.iso,media=cdrom,readonly=on,if=none,id=cd1"
               -device ide-cd,drive=cd1,bus=ide.1)
    fi
    qemu-system-x86_64 "${COMMON[@]}" \
        -global driver=cfi.pflash01,property=secure,value=on \
        -machine smm=on \
        -drive "if=pflash,format=qcow2,unit=0,readonly=on,file=/usr/share/edk2/ovmf/OVMF_CODE_4M.secboot.qcow2" \
        -drive "if=pflash,format=qcow2,unit=1,file=$VM_DIR/OVMF_VARS.qcow2" \
        "${TPM[@]}" -device tpm-tis,tpmdev=tpm0 \
        -drive "file=$VM_DIR/disk.qcow2,format=qcow2,if=none,id=d0,discard=unmap" \
        -device nvme,drive=d0,serial=everydesk0,bootindex=2 \
        "${MEDIA[@]}" \
        -netdev "user,id=n0,$FWD" -device e1000e,netdev=n0 \
        -vga std -device qemu-xhci -device usb-tablet
    ;;
*) die "tipo desconhecido: $KIND" ;;
esac
# Host com pouca RAM: se ela acabar, o kernel derruba a VM do laboratório, não um programa do usuário.
choom -n 1000 -p "$(cat "$VM_DIR/qemu.pid")" >/dev/null
echo "VM $VM_NAME ligada (pid $(cat "$VM_DIR/qemu.pid"))"
