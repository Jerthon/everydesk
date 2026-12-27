#!/bin/sh
# Dentro do contêiner: cria o reino, o titular e o serviço, exporta a keytab do serviço para /lab e serve
# o KDC. A chave mestra nunca sai do contêiner, que é descartado ao parar.
set -eu
REALM=EVERYDESK.TEST

cat > /etc/krb5.conf <<CONF
[libdefaults]
 default_realm = $REALM
 dns_lookup_kdc = false
 dns_lookup_realm = false
[realms]
 $REALM = {
  kdc = 127.0.0.1
 }
CONF
cat > /var/kerberos/krb5kdc/kdc.conf <<CONF
[kdcdefaults]
 kdc_ports = 88
 kdc_tcp_ports = 88
[realms]
 $REALM = {
  master_key_type = aes256-cts-hmac-sha1-96
  supported_enctypes = aes256-cts-hmac-sha1-96:normal aes128-cts-hmac-sha1-96:normal
  max_life = 10h
 }
CONF

kdb5_util create -s -r "$REALM" -P "$(head -c 24 /dev/urandom | base64)" >/dev/null
# A senha vai pela entrada do kadmin.local, fora da linha de comando que o `ps` mostra.
kadmin.local >/dev/null <<KADMIN
addprinc -pw $(cat /lab/senha) laboratorio
addprinc -randkey TERMSRV/localhost
ktadd -k /lab/termsrv.keytab TERMSRV/localhost
KADMIN
chmod 600 /lab/termsrv.keytab
exec /usr/sbin/krb5kdc -n
