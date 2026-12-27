#!/usr/bin/env bash
# RPMs para os cenários do laboratório: o build de packaging/local-build/rpm.sh, copiado para
# $LAB_DIR/rpms, onde os scenario-*.sh procuram os pacotes.
# Uso: rpm-build.sh [--sem-apps]
source "$(dirname "$0")/lib.sh"

REPO=$(cd "$LAB_SRC/../.." && pwd)
VERSION=$(sed -n 's/^Version: *//p' "$REPO/packaging/rpm/everydesk.spec")
"$REPO/packaging/local-build/rpm.sh" "$@"
mkdir -p "$LAB_DIR/rpms"
rm -f "$LAB_DIR"/rpms/*.rpm
cp "${EVERYDESK_DIST:-$REPO/dist/$VERSION}"/fedora-44/*.rpm "$LAB_DIR/rpms/"
ls -la "$LAB_DIR/rpms"
