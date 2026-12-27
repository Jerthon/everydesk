#!/usr/bin/env bash
# Baixa a imagem oficial Fedora Cloud Base 44 e só a aceita se o CHECKSUM estiver assinado pela chave
# do Fedora 44 instalada no host (/etc/pki/rpm-gpg) e o SHA-256 da imagem conferir.
# Uso: fedora-image.sh
source "$(dirname "$0")/lib.sh"

BASE=https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images
SUMS=Fedora-Cloud-44-1.7-x86_64-CHECKSUM
IMG=$(basename "$FEDORA_IMAGE")
mkdir -p "$LAB_DIR/images"
cd "$LAB_DIR/images"
curl -fsSLO "$BASE/$SUMS"
gpg --dearmor < /etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-44-primary > fedora-44.gpg
gpgv --keyring ./fedora-44.gpg "$SUMS" 2>&1 | tail -1
[[ -f $IMG ]] || curl -fsSLO "$BASE/$IMG"
grep "($IMG) =" "$SUMS" | sed 's/SHA256 (\(.*\)) = \(.*\)/\2  \1/' | sha256sum -c -
