#!/usr/bin/env bash
# Kerberos do servidor próprio com um KDC de verdade (T-191): KDC do MIT em contêiner (podman, sem root),
# reino EVERYDESK.TEST, o titular "laboratorio" com senha aleatória e o TERMSRV/localhost só com AES. O
# motor FreeRDP do cliente pede o ticket a esse KDC e entra no everydesk-rdpd do modo de teste, que confere
# o ticket com a keytab do serviço; o hash NT do servidor é de outra senha, e só o Kerberos entra.
#
# A senha e a keytab ficam em lab/kdc/instance/ (0600, ignorado) e nunca vão para a saída. O cliente usa o
# krb5.conf e o cache de credenciais do laboratório, sem tocar no Kerberos nem no chaveiro do usuário.
# Uso: lab/kdc/kdc.sh [porta]
set -euo pipefail

REPO=$(cd "$(dirname "$0")/../.." && pwd)
LAB=$REPO/lab/kdc
INSTANCE=$LAB/instance
PORT=${1:-18088}
IMAGE=localhost/everydesk-kdc:44
NAME=everydesk-kdc-lab
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}

podman build -q -t "$IMAGE" "$LAB" >/dev/null
rm -rf "$INSTANCE"
mkdir -m 700 "$INSTANCE"
(umask 077 && head -c 18 /dev/urandom | base64 | tr -d '/+=' > "$INSTANCE/senha")

podman rm -f "$NAME" >/dev/null 2>&1 || true
podman run -d --rm --name "$NAME" -p "127.0.0.1:$PORT:88/tcp" -v "$INSTANCE:/lab:Z" "$IMAGE" >/dev/null
trap 'podman stop -t 2 "$NAME" >/dev/null 2>&1 || true' EXIT

for _ in $(seq 1 50); do
    [ -s "$INSTANCE/termsrv.keytab" ] && break
    sleep 0.2
done
[ -s "$INSTANCE/termsrv.keytab" ] || { echo "o KDC não exportou a keytab" >&2; podman logs "$NAME" >&2; exit 1; }

# $2: linha a mais em [libdefaults].
write_conf() {
    cat > "$1" <<CONF
[libdefaults]
 default_realm = EVERYDESK.TEST
 dns_lookup_kdc = false
 dns_lookup_realm = false
 dns_canonicalize_hostname = false
 # Sem isso, o "localhost" vira "localhost.<domínio de busca>" no nome do serviço.
 qualify_shortname = ""
 rdns = false
 udp_preference_limit = 1
$2
[realms]
 EVERYDESK.TEST = {
  kdc = 127.0.0.1:$PORT
 }
[domain_realm]
 localhost = EVERYDESK.TEST
CONF
}
write_conf "$INSTANCE/krb5.conf" ""
# O cliente que só aceita AES128 recebe a chave da sessão nela, e o AP-REP do servidor tem de sair nela.
write_conf "$INSTANCE/krb5-aes128.conf" " permitted_enctypes = aes128-cts-hmac-sha1-96"

cd "$REPO"
for conf in krb5.conf krb5-aes128.conf; do
    echo "== $conf"
    KRB5_CONFIG=$INSTANCE/$conf KRB5CCNAME=FILE:$INSTANCE/ccache EVERYDESK_KDC_LAB=$INSTANCE \
        cargo test -p everydesk-rdp --features freerdp,testing --test rdpd_kerberos -- --nocapture
done
