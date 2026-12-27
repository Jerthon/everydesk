#!/usr/bin/env bash
# Prepara uma instância do Control Plane do EveryDesk: PostgreSQL 17, Keycloak 26.4 e o CP, num pod do
# podman, no Docker Compose ou no Kubernetes. Gera senhas, chave de assinatura do CP, certificado TLS (CA
# própria ou o seu), realm do Keycloak e cp.toml. Cada segredo vai num arquivo 0600 com o dono do
# contêiner que o usa, e nada secreto é impresso.
#
#   ./prepare.sh --name cp.empresa.com.br [--target podman|compose|kubernetes] [opções]
#   podman:     podman kube play --replace [--network pasta] <dir>/pod.yaml   (pasta sem root; ou o Quadlet)
#   compose:    docker compose -f <kit>/compose.yaml up -d   (lê o .env gerado ao lado; ou podman compose)
#   kubernetes: kubectl apply -f <dir>/k8s/secrets.yaml -f <dir>/k8s/everydesk-cp.yaml
#   primeiro administrador, com usuário e senha digitados no terminal (nada fica em arquivo):
#     compose:    docker compose -f <kit>/compose.yaml run --rm cli create-user
#     podman:     podman exec -it everydesk-cp-cli everydesk-cp create-user
#     kubernetes: kubectl -n everydesk exec -it deploy/everydesk-cp -c cli -- everydesk-cp create-user
#   ./check.sh <dir>
#
# Opções:
#   --name NOME            nome DNS do servidor, o mesmo que clientes e navegadores vão usar (obrigatório)
#   --target ALVO          podman (padrão), compose ou kubernetes
#   --engine docker|podman motor que roda o keygen e acerta os donos (padrão: podman no alvo podman; docker,
#                          se existir, nos outros)
#   --cp-image REF         imagem do CP (padrão: a do images.env); no Kubernetes, a do registro do cluster
#   --namespace NS         namespace do Kubernetes (padrão: everydesk)
#   --service-type TIPO    Service do Kubernetes: LoadBalancer (padrão) ou NodePort (portas 30000-32767)
#   --dir DIR              instância (padrão: instance/ dentro do kit sem root, /srv/everydesk-cp como root)
#   --cp-port N            porta HTTPS do CP no host (padrão 8443)
#   --sso-port N           porta HTTPS do Keycloak, igual no host e no pod (padrão 8444, mínimo 1024)
#   --bind IP              endereço das portas publicadas (padrão 0.0.0.0; 127.0.0.1 só para teste local)
#   --alt-name NOME|IP     nome ou IP extra no certificado autoassinado (repetível)
#   --tls-cert F --tls-key F [--tls-ca F]
#                          certificado próprio (PEM, cadeia completa) no lugar da CA do kit; --tls-ca é a
#                          CA emissora quando ela não é pública (o CP precisa confiar no Keycloak)
set -euo pipefail
shopt -u patsub_replacement 2>/dev/null || true

KIT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=images.env
source "$KIT/images.env"
KIT_CP_IMAGE=$CP_IMAGE

die() { echo "erro: $*" >&2; exit 1; }

NAME="" DIR="" CP_PORT=8443 SSO_PORT=8444 BIND=0.0.0.0
TARGET=podman ENGINE="" NAMESPACE=everydesk SERVICE_TYPE=LoadBalancer
TLS_CERT="" TLS_KEY="" TLS_CA="" ALT_NAMES=()
while [[ $# -gt 0 ]]; do
    case $1 in
        --name) NAME=$2; shift 2 ;;
        --target) TARGET=$2; shift 2 ;;
        --engine) ENGINE=$2; shift 2 ;;
        --cp-image) CP_IMAGE=$2; shift 2 ;;
        --namespace) NAMESPACE=$2; shift 2 ;;
        --service-type) SERVICE_TYPE=$2; shift 2 ;;
        --dir) DIR=$2; shift 2 ;;
        --cp-port) CP_PORT=$2; shift 2 ;;
        --sso-port) SSO_PORT=$2; shift 2 ;;
        --bind) BIND=$2; shift 2 ;;
        --alt-name) ALT_NAMES+=("$2"); shift 2 ;;
        --tls-cert) TLS_CERT=$2; shift 2 ;;
        --tls-key) TLS_KEY=$2; shift 2 ;;
        --tls-ca) TLS_CA=$2; shift 2 ;;
        -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        *) die "opção desconhecida: $1 (veja --help)" ;;
    esac
done

hostname_ok() { [[ $1 =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]]; }
ip_literal() { [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || $1 =~ ^[0-9A-Fa-f:]+$ ]]; }
port_ok() { [[ $1 =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 65535 )); }

[[ -n $NAME ]] || die "--name é obrigatório (nome DNS do servidor)"
hostname_ok "$NAME" || die "--name inválido: $NAME"
port_ok "$CP_PORT" || die "--cp-port inválida"
port_ok "$SSO_PORT" && (( SSO_PORT >= 1024 )) || die "--sso-port deve estar entre 1024 e 65535"
[[ $CP_PORT != "$SSO_PORT" ]] || die "CP e Keycloak precisam de portas diferentes"
ip_literal "$BIND" || die "--bind deve ser um endereço IP"
for alt in "${ALT_NAMES[@]}"; do
    hostname_ok "$alt" || ip_literal "$alt" || die "--alt-name inválido: $alt"
done
if [[ -n $TLS_CERT || -n $TLS_KEY ]]; then
    [[ -r $TLS_CERT && -r $TLS_KEY ]] || die "--tls-cert e --tls-key precisam existir e ser legíveis"
    [[ -z $TLS_CA || -r $TLS_CA ]] || die "--tls-ca não encontrado"
fi
case $TARGET in
    podman) ENGINE=${ENGINE:-podman} ;;
    compose|kubernetes)
        if [[ -z $ENGINE ]]; then
            if command -v docker >/dev/null; then ENGINE=docker; else ENGINE=podman; fi
        fi
        ;;
    *) die "--target deve ser podman, compose ou kubernetes" ;;
esac
[[ $ENGINE == docker || $ENGINE == podman ]] || die "--engine deve ser docker ou podman"
[[ $TARGET != podman || $ENGINE == podman ]] || die "o alvo podman usa o motor podman"
[[ $NAMESPACE =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || die "--namespace inválido"
case $SERVICE_TYPE in
    LoadBalancer) ;;
    NodePort)
        (( CP_PORT >= 30000 && CP_PORT <= 32767 && SSO_PORT >= 30000 && SSO_PORT <= 32767 )) \
            || die "NodePort exige --cp-port e --sso-port entre 30000 e 32767"
        ;;
    *) die "--service-type deve ser LoadBalancer ou NodePort" ;;
esac
for tool in "$ENGINE" openssl; do
    command -v "$tool" >/dev/null || die "$tool não encontrado"
done
image_exists() {
    if [[ $ENGINE == podman ]]; then podman image exists "$1"; else docker image inspect "$1" >/dev/null 2>&1; fi
}
image_exists "$CP_IMAGE" \
    || die "imagem $CP_IMAGE ausente: $ENGINE load -i everydesk-cp-<versão>.oci.tar"

ROOT=0
[[ $(id -u) -eq 0 ]] && ROOT=1
if [[ -z $DIR ]]; then
    if (( ROOT )); then DIR=/srv/everydesk-cp; else DIR=$KIT/instance; fi
fi
[[ ! -e $DIR ]] || [[ -z $(ls -A "$DIR" 2>/dev/null) ]] \
    || die "$DIR já existe e não está vazio: os segredos de uma instância nunca são sobrescritos"
if [[ $TARGET == compose ]]; then
    # O volume sobrevive ao `down` sem -v, e as senhas novas não abririam o banco da instância anterior.
    project=${COMPOSE_PROJECT_NAME:-everydesk-cp}
    ! "$ENGINE" volume inspect "${project}_pgdata" >/dev/null 2>&1 \
        || die "o banco de uma instância anterior (volume ${project}_pgdata) ainda existe: apague com '$ENGINE compose -p $project down -v'"
fi
mkdir -p "$DIR"
DIR=$(cd "$DIR" && pwd)

url() { if [[ $2 == 443 ]]; then echo "https://$1"; else echo "https://$1:$2"; fi; }
CP_URL=$(url "$NAME" "$CP_PORT")
SSO_URL=$(url "$NAME" "$SSO_PORT")
ISSUER=$SSO_URL/realms/everydesk

umask 077
mkdir -p "$DIR"/{ca,postgres/initdb,keycloak/import,keycloak/tls} \
    "$DIR"/cp/etc/{tls,keys,trust} \
    "$DIR"/secrets/{postgres,postgres-init,keycloak,cp,migrate,cli}

secret() { openssl rand -hex 24 > "$1"; }
read_secret() { tr -d '\r\n' < "$1"; }

# Substitui @CHAVE@ pelo valor dentro do próprio bash: valores secretos nunca viram argumento de processo.
render() { # <modelo> <saída> CHAVE=valor...
    local text out=$2 kv
    text=$(<"$1")
    shift 2
    for kv in "$@"; do
        text=${text//@${kv%%=*}@/${kv#*=}}
    done
    [[ ! $text =~ @[A-Z][A-Z_]*@ ]] || die "chave sem valor ao gerar $out: ${BASH_REMATCH[0]}"
    printf '%s\n' "$text" > "$out"
}

echo "==> senhas e segredos (arquivos 0600)"
secret "$DIR/secrets/postgres/superuser-password"
for role in everydesk-owner everydesk-app everydesk-retention keycloak; do
    secret "$DIR/secrets/postgres-init/$role"
done
cp "$DIR/secrets/postgres-init/keycloak" "$DIR/secrets/keycloak/db-password"
# Conta de serviço administrativa do Keycloak, criada por ele na primeira subida: só o contêiner `cli`
# recebe a cópia. Usuários e senhas de gente são digitados no create-user, nunca gravados aqui.
secret "$DIR/secrets/keycloak/admin-client-secret"
cp "$DIR/secrets/keycloak/admin-client-secret" "$DIR/secrets/cli/keycloak-admin-client-secret"
secret "$DIR/secrets/cp/oidc-client-secret"
# No pod do podman o banco está no loopback; no Compose e no Kubernetes, atrás do nome do serviço.
case $TARGET in
    podman) DB_HOST=127.0.0.1 ;;
    compose) DB_HOST=postgres ;;
    kubernetes) DB_HOST=everydesk-cp-postgres ;;
esac
pg_url() { # <papel> <arquivo da senha>
    printf 'postgres://%s:%s@%s:5432/everydesk?sslmode=disable\n' "$1" "$(read_secret "$2")" "$DB_HOST"
}
pg_url everydesk_app "$DIR/secrets/postgres-init/everydesk-app" > "$DIR/secrets/cp/database-url"
pg_url everydesk_retention "$DIR/secrets/postgres-init/everydesk-retention" \
    > "$DIR/secrets/cp/database-retention-url"
pg_url everydesk_owner "$DIR/secrets/postgres-init/everydesk-owner" \
    > "$DIR/secrets/migrate/database-owner-url"

echo "==> certificado TLS"
if [[ -n $TLS_CERT ]]; then
    cp "$TLS_CERT" "$DIR/cp/etc/tls/fullchain.pem"
    cp "$TLS_KEY" "$DIR/cp/etc/tls/privkey.pem"
    [[ -z $TLS_CA ]] || cp "$TLS_CA" "$DIR/cp/etc/trust/ca.pem"
else
    san="DNS:$NAME"
    for alt in "${ALT_NAMES[@]}"; do
        if ip_literal "$alt"; then san+=",IP:$alt"; else san+=",DNS:$alt"; fi
    done
    openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$DIR/ca/ca.key"
    openssl req -x509 -new -key "$DIR/ca/ca.key" -sha256 -days 1825 \
        -subj "/O=EveryDesk/CN=EveryDesk CA $NAME" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$DIR/ca/ca.pem"
    openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$DIR/cp/etc/tls/privkey.pem"
    openssl req -new -key "$DIR/cp/etc/tls/privkey.pem" -subj "/CN=$NAME" -out "$DIR/ca/server.csr"
    # 397 dias: teto aceito por navegadores para certificado de servidor.
    openssl x509 -req -in "$DIR/ca/server.csr" -CA "$DIR/ca/ca.pem" -CAkey "$DIR/ca/ca.key" \
        -set_serial "0x$(openssl rand -hex 16)" -days 397 -sha256 -out "$DIR/cp/etc/tls/fullchain.pem" \
        -extfile <(printf 'subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' "$san")
    rm -f "$DIR/ca/server.csr"
    cp "$DIR/ca/ca.pem" "$DIR/cp/etc/trust/ca.pem"
    # CA pública para instalar nos clientes e navegadores (a chave privada fica em ca/ca.key).
    install -m 0644 "$DIR/ca/ca.pem" "$DIR/ca-everydesk.pem"
fi
cp "$DIR/cp/etc/tls/fullchain.pem" "$DIR/keycloak/tls/tls.crt"
cp "$DIR/cp/etc/tls/privkey.pem" "$DIR/keycloak/tls/tls.key"
chmod 0644 "$DIR/cp/etc/tls/fullchain.pem" "$DIR/keycloak/tls/tls.crt"
[[ ! -f $DIR/cp/etc/trust/ca.pem ]] || chmod 0644 "$DIR/cp/etc/trust/ca.pem"

# ConfigMaps (sem segredos) e Service do Kubernetes, acrescentados ao manifesto do modelo.
indent() { sed 's/^/    /' "$1"; }
k8s_config() {
    cat <<EOF
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: everydesk-cp-config
  namespace: $NAMESPACE
data:
  cp.toml: |
$(indent "$DIR/cp/etc/cp.toml")
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: everydesk-cp-postgres-initdb
  namespace: $NAMESPACE
data:
  10-everydesk.sh: |
$(indent "$KIT/initdb/10-everydesk.sh")
EOF
    if [[ -f $DIR/cp/etc/trust/ca.pem ]]; then
        cat <<EOF
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: everydesk-cp-trust
  namespace: $NAMESPACE
data:
  ca.pem: |
$(indent "$DIR/cp/etc/trust/ca.pem")
EOF
    fi
    local cp_node="" sso_node=""
    if [[ $SERVICE_TYPE == NodePort ]]; then
        cp_node=$'\n      nodePort: '$CP_PORT sso_node=$'\n      nodePort: '$SSO_PORT
    fi
    cat <<EOF
---
# O IP de origem do cliente vai para a liberação no firewall do host: com
# externalTrafficPolicy Local ele chega ao pod; com Cluster, o kube-proxy troca a origem pelo IP de um nó.
apiVersion: v1
kind: Service
metadata:
  name: everydesk-cp
  namespace: $NAMESPACE
spec:
  type: $SERVICE_TYPE
  externalTrafficPolicy: Local
  selector:
    app.kubernetes.io/name: everydesk-cp
  ports:
    - name: cp
      port: $CP_PORT
      targetPort: cp-https$cp_node
    - name: sso
      port: $SSO_PORT
      targetPort: sso-https$sso_node
EOF
}

# Secrets do Kubernetes. O valor passa pelo printf embutido do bash, nunca por argumento de processo.
secret_yaml() { # <nome> <tipo> <chave>=<arquivo>...
    local name=$1 type=$2 kv
    shift 2
    printf -- '---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: %s\n  namespace: %s\ntype: %s\ndata:\n' \
        "$name" "$NAMESPACE" "$type"
    for kv in "$@"; do
        printf '  %s: %s\n' "${kv%%=*}" "$(base64 -w0 < "${kv#*=}")"
    done
}
k8s_secrets() {
    local s=$DIR/secrets
    # O namespace vem primeiro: este arquivo é aplicado antes do manifesto.
    printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n  labels:\n    pod-security.kubernetes.io/enforce: restricted\n' \
        "$NAMESPACE"
    secret_yaml everydesk-cp-postgres Opaque superuser-password="$s/postgres/superuser-password"
    secret_yaml everydesk-cp-postgres-init Opaque everydesk-owner="$s/postgres-init/everydesk-owner" \
        everydesk-app="$s/postgres-init/everydesk-app" everydesk-retention="$s/postgres-init/everydesk-retention" \
        keycloak="$s/postgres-init/keycloak"
    secret_yaml everydesk-cp-keycloak Opaque db-password="$s/keycloak/db-password" \
        admin-client-secret="$s/keycloak/admin-client-secret"
    secret_yaml everydesk-cp-cli Opaque keycloak-admin-client-secret="$s/cli/keycloak-admin-client-secret"
    secret_yaml everydesk-cp-keycloak-realm Opaque \
        everydesk-realm.json="$DIR/keycloak/import/everydesk-realm.json"
    secret_yaml everydesk-cp-cp Opaque database-url="$s/cp/database-url" \
        database-retention-url="$s/cp/database-retention-url" oidc-client-secret="$s/cp/oidc-client-secret"
    secret_yaml everydesk-cp-migrate Opaque database-owner-url="$s/migrate/database-owner-url"
    secret_yaml everydesk-cp-signing-key Opaque cp_ed25519.pem="$DIR/cp/etc/keys/cp_ed25519.pem"
    secret_yaml everydesk-cp-tls kubernetes.io/tls tls.crt="$DIR/cp/etc/tls/fullchain.pem" \
        tls.key="$DIR/cp/etc/tls/privkey.pem"
}

echo "==> configuração do CP, realm do Keycloak e arquivos do alvo $TARGET"
render "$KIT/cp.toml.in" "$DIR/cp/etc/cp.toml" CP_URL="$CP_URL" ISSUER="$ISSUER"
chmod 0640 "$DIR/cp/etc/cp.toml"
render "$KIT/realm-everydesk.json.in" "$DIR/keycloak/import/everydesk-realm.json" \
    CP_URL="$CP_URL" CONSOLE_SECRET="$(read_secret "$DIR/secrets/cp/oidc-client-secret")"
install -m 0755 "$KIT/initdb/10-everydesk.sh" "$DIR/postgres/initdb/10-everydesk.sh"
chmod 0755 "$DIR/postgres" "$DIR/postgres/initdb"
umask 022
COMMON=(NAME="$NAME" BIND="$BIND" CP_PORT="$CP_PORT" SSO_PORT="$SSO_PORT" SSO_URL="$SSO_URL"
    POSTGRES_IMAGE="$POSTGRES_IMAGE" KEYCLOAK_IMAGE="$KEYCLOAK_IMAGE"
    CP_IMAGE="$CP_IMAGE")
PLAY_FLAGS=""
case $TARGET in
podman)
    # O IP de origem do cliente vai para a liberação no firewall do host. Como root, a ponte
    # do podman encaminha as portas por DNAT e preserva esse IP; sem root, a ponte troca a origem pelo
    # endereço interno do encaminhador, e só a rede pasta entrega o IP real ao CP.
    if (( ROOT )); then
        KUBE_NETWORK="# Rede padrão do podman (ponte com DNAT): o CP vê o IP real dos clientes."
    else
        PLAY_FLAGS="--network pasta " KUBE_NETWORK="Network=pasta"
    fi
    render "$KIT/pod.yaml.in" "$DIR/pod.yaml" DIR="$DIR" PLAY_FLAGS="$PLAY_FLAGS" "${COMMON[@]}"
    render "$KIT/everydesk-cp-pod.kube.in" "$DIR/everydesk-cp-pod.kube" DIR="$DIR" KUBE_NETWORK="$KUBE_NETWORK"
    UP="podman kube play --replace $PLAY_FLAGS$DIR/pod.yaml"
    LOGS="podman pod logs everydesk-cp"
    CLI="podman exec -it everydesk-cp-cli everydesk-cp"
    ;;
compose)
    # O compose.yaml é fixo e versionado no kit; o que muda por instância vai no .env ao lado dele.
    instance=$DIR
    [[ $DIR != "$KIT"/* ]] || instance=./${DIR#"$KIT"/}
    bind=$BIND
    [[ $bind != *:* ]] || bind="[$bind]"
    cat > "$KIT/.env" <<EOF
# Gerado por prepare.sh --target compose: parâmetros não secretos da instância, lidos pelo compose.yaml.
EVERYDESK_CP_INSTANCE=$instance
EVERYDESK_CP_NAME=$NAME
EVERYDESK_CP_BIND=$bind
EVERYDESK_CP_PORT=$CP_PORT
EVERYDESK_CP_SSO_PORT=$SSO_PORT
EVERYDESK_CP_SSO_URL=$SSO_URL
EOF
    # Imagens ficam no compose.yaml de cada versão do kit; só a do CP de um registro próprio vai aqui.
    [[ $CP_IMAGE == "$KIT_CP_IMAGE" ]] || echo "EVERYDESK_CP_IMAGE=$CP_IMAGE" >> "$KIT/.env"
    UP="$ENGINE compose -f $KIT/compose.yaml up -d"
    LOGS="$ENGINE compose -f $KIT/compose.yaml logs"
    CLI="$ENGINE compose -f $KIT/compose.yaml run --rm cli"
    ;;
kubernetes)
    mkdir -p "$DIR/k8s"
    render "$KIT/k8s/everydesk-cp.yaml.in" "$DIR/k8s/everydesk-cp.yaml" NAMESPACE="$NAMESPACE" "${COMMON[@]}"
    k8s_config >> "$DIR/k8s/everydesk-cp.yaml"
    UP="kubectl apply -f $DIR/k8s/secrets.yaml -f $DIR/k8s/everydesk-cp.yaml"
    LOGS="kubectl -n $NAMESPACE logs deploy/everydesk-cp --all-containers"
    CLI="kubectl -n $NAMESPACE exec -it deploy/everydesk-cp -c cli -- everydesk-cp"
    ;;
esac
cat > "$DIR/instance.env" <<EOF
# Parâmetros não secretos da instância (lidos pelo check.sh).
NAME=$NAME
CP_PORT=$CP_PORT
SSO_PORT=$SSO_PORT
BIND=$BIND
CP_URL=$CP_URL
SSO_URL=$SSO_URL
ISSUER=$ISSUER
CP_IMAGE=$CP_IMAGE
TARGET=$TARGET
ENGINE=$ENGINE
NAMESPACE=$NAMESPACE
PLAY_FLAGS="$PLAY_FLAGS"
LOGS_HINT="$LOGS"
CLI_HINT="$CLI"
EOF
umask 077

echo "==> rótulos SELinux e chave de assinatura do CP (everydesk-cp keygen)"
# O podman confere o cp.toml (montado sozinho no contêiner de migração) atravessando cp/etc.
chmod 0711 "$DIR/cp/etc"
if command -v selinuxenabled >/dev/null && selinuxenabled; then
    chcon -R -t container_file_t "$DIR/postgres" "$DIR/keycloak" "$DIR/cp" "$DIR/secrets"
fi
# Com o UID de quem prepara: a chave nasce 0600 deste usuário e só depois ganha o dono do contêiner.
userns=()
if [[ $ENGINE == podman ]] && (( ! ROOT )); then userns=(--userns=keep-id); fi
"$ENGINE" run --rm --network none "${userns[@]}" --user "$(id -u):$(id -g)" \
    -v "$DIR/cp/etc/keys:/out" "$CP_IMAGE" keygen --out /out/cp_ed25519.pem

# Sem root, os UIDs dos contêineres não são do usuário: o chown acontece no namespace do podman ou num
# contêiner do docker como root (quem usa o docker já equivale a root na máquina).
own() { # <uid:gid> <caminho>...
    local owner=$1 i=0 p
    local mounts=() paths=()
    shift
    if (( ROOT )); then chown -R "$owner" "$@"; return; fi
    if [[ $ENGINE == podman ]]; then podman unshare chown -R "$owner" "$@"; return; fi
    for p in "$@"; do
        mounts+=(-v "$p:/own/$i")
        paths+=("/own/$i")
        i=$((i + 1))
    done
    docker run --rm --network none --user 0 --entrypoint chown "${mounts[@]}" "$CP_IMAGE" -R "$owner" "${paths[@]}"
}
if [[ $TARGET == kubernetes ]]; then
    echo "==> Secrets do Kubernetes ($DIR/k8s/secrets.yaml, 0600)"
    k8s_secrets > "$DIR/k8s/secrets.yaml"
else
    echo "==> donos por contêiner"
    own 999:999 "$DIR/secrets/postgres-init"
    own 1000:0 "$DIR/keycloak/import" "$DIR/keycloak/tls" "$DIR/secrets/keycloak"
    own 10001:10001 "$DIR/cp/etc" "$DIR/secrets/cp" "$DIR/secrets/migrate" "$DIR/secrets/cli"
fi

cat <<EOF

Instância pronta em $DIR (alvo: $TARGET)
  CP:        $CP_URL   (console: $CP_URL/console/)
  Keycloak:  $SSO_URL  (realm everydesk, administração em $SSO_URL/admin/)
EOF
if [[ -z $TLS_CERT ]]; then
    echo "  CA autoassinada para instalar nos clientes: $DIR/ca-everydesk.pem"
fi
echo
echo "Próximos passos:"
echo "  Todas as máquinas, esta inclusive, precisam resolver $NAME (DNS ou '<IP do servidor> $NAME' no /etc/hosts)."
if [[ -z $TLS_CERT ]]; then
    echo "  E confiar na CA (Fedora: sudo cp $DIR/ca-everydesk.pem /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust)."
fi
echo "  $UP"
if [[ $TARGET == kubernetes ]]; then
    cat <<EOF
  kubectl -n $NAMESPACE rollout status deploy/everydesk-cp --timeout=10m
  Aponte $NAME para o IP externo do Service (kubectl -n $NAMESPACE get svc everydesk-cp).
  Sem o IP externo, deixe aberto em outro terminal para o check.sh:
    kubectl -n $NAMESPACE port-forward svc/everydesk-cp $CP_PORT:$CP_PORT $SSO_PORT:$SSO_PORT
  O cluster precisa conseguir baixar $CP_IMAGE (registro próprio; no kind, 'kind load docker-image $CP_IMAGE').
EOF
fi
cat <<EOF
  $KIT/check.sh $DIR

Primeiro administrador: o comando pergunta usuário, e-mail, nome, papel e a senha (digitada sem eco):
  $CLI create-user
No primeiro login o Keycloak pede o cadastro do OTP; depois entre em $CP_URL/console/.
EOF
if (( ! ROOT )) && [[ $TARGET == podman || ( $TARGET == compose && $ENGINE == podman ) ]]; then
    echo "Arquivos dos contêineres pertencem a subuids: remova a instância com 'podman unshare rm -rf $DIR'."
elif (( ! ROOT )) && [[ $TARGET == compose ]]; then
    echo "Para apagar tudo: '$ENGINE compose -f $KIT/compose.yaml down -v' (o banco) e 'sudo rm -rf $DIR' (os"
    echo "arquivos dos contêineres têm os UIDs deles)."
fi
