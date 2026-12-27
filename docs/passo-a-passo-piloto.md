# EveryDesk 1.0.0: passo a passo do piloto

Este guia serve para instalar e testar o EveryDesk em máquinas reais, como se já estivesse em produção.
Cada passo diz **onde** rodar, **o comando** e **por quê**. Os instaladores prontos ficam na
[página de versões](https://github.com/Jerthon/everydesk/releases) do GitHub, sem subpastas. Quem gera os
próprios pacotes (veja o §1.2) os encontra em `dist/1.0.0/`, nas pastas da tabela abaixo.

## 0. Visão geral

| Máquina | O que instalar | Onde está |
|---|---|---|
| Computador Linux Fedora 44 KDE (acessa e é acessado) | **um arquivo:** `everydesk-1.0.0-1.fc44.x86_64.rpm` | `dist/1.0.0/fedora-44/` |
| Computador Linux KDE Neon (acessa e é acessado) | **um arquivo:** `everydesk_1.0.0_amd64.deb` (para acessar, todos menos o KRdp; veja o §4) | `dist/1.0.0/ubuntu-24.04/` |
| Servidor do Control Plane (opcional, recomendado) | CP + PostgreSQL + Keycloak, no podman, no Docker Compose ou no Kubernetes | `dist/1.0.0/control-plane/` |
| Windows Pro/Enterprise, para ser acessado | nada (RDP nativo); agente de diagnóstico opcional | `dist/1.0.0/windows/` |
| Windows, para acessar | app não gerado nesta máquina; no piloto, use o mstsc | veja o §6.3 e o §6.4 |
| Celular ou tablet Android 10 ou mais novo, para acessar | `everydesk-1.0.0.apk` | `dist/1.0.0/android/` |
| iOS e macOS | ainda não gerados | veja o §7 |

**Um instalador, um app.** No Linux, o pacote `everydesk` instala o app **EveryDesk**, com duas abas:
- **Acessar:** conectar a outros computadores.
- **Este computador:** deixar este ser acessado, com endpoints, quem pode entrar, energia e auditoria.

O pacote traz também o que o lado acessado precisa: o agente, que já sobe na instalação, o
SELinux ou AppArmor e o gancho PAM. Num computador que só acessa, não há nada a configurar: sem
endpoint, o agente não abre porta nenhuma.

Os outros arquivos da pasta são opcionais:
- `everydesk-lan`: API de status na LAN.
- `everydesk-cp`: o servidor do Control Plane, só para a máquina do §2.

**Dois jeitos de testar:**
- **Sem CP:** o cliente conecta direto pela LAN ou VPN, com o certificado do host fixado. No host, você
  diz quem pode entrar e de quais redes.
- **Com CP:** acrescenta login corporativo (OIDC com MFA) e autorização por sessão. O firewall do host
  abre por 5 minutos só para o IP do cliente. Também traz revogação em tempo real e o estado de
  privacidade confirmado pelo host aparecendo no cliente.

**Assinaturas:** o APK é assinado com a chave de release. Os pacotes do Linux e do Windows só têm
assinatura GPG e Authenticode quando as chaves estão cadastradas no pipeline de release (§10). Para checar a integridade de uma cópia, rode
`sha256sum -c SHA256SUMS` dentro da pasta.

## 1. Na sua máquina de desenvolvimento (uma vez)

### 1.1 Assinar a matriz de compatibilidade

Onde: nesta máquina, na raiz do repositório.

```bash
cd ~/ProjetosLaravel/Rust/EveryDesk
minisign -S -s ~/.minisign/everydesk-release.key -t "serial=1" -m homologation/matrix/matrix.toml
```

**Por quê:** sem `matrix.toml.minisig`, o agente ignora a matriz (`ED-MTX-001` no diagnóstico) e valem
só as sondas de cada backend, sem as limitações conhecidas que ela registra (por exemplo, KRdp 6.8 com
GDM). A chave privada não sai desta máquina; a pública já está embutida nos pacotes. Toda vez que a
matriz mudar, assine de novo com um `serial` maior: o agente ignora série igual ou menor.

A matriz não libera modo nenhum: os modos saem das sondas de cada backend, e ela só fecha o que o
laboratório reprovou (§9). A do repositório já está assinada (série 1). Para conferir:
`minisign -V -p packaging/config/matrix-keys.d/everydesk-release.pub -m homologation/matrix/matrix.toml`.

### 1.2 Regerar os instaladores com a matriz assinada

```bash
packaging/local-build/all.sh
```

O script gera o RPM, o DEB e a imagem do Control Plane, com a saída em `dist/1.0.0/<alvo>/` e um
`SHA256SUMS` em cada pasta. Leva uns 30 minutos. Para refazer só um alvo, rode o script dele, por
exemplo `packaging/local-build/rpm.sh`.

O Windows não precisa ser refeito: o agente Windows não usa a matriz. Para refazê-lo mesmo assim, use
`all.sh --windows`; o MSI é montado na VM Windows do laboratório.

**Pré-requisitos já presentes aqui:** podman, Flutter em `~/development/flutter` e o Rust 1.98.

### 1.3 Levar os arquivos às máquinas

Copie a pasta do alvo (pendrive, `scp` ou compartilhamento). Em cada máquina, confira a cópia:

```bash
cd fedora-44 && sha256sum -c SHA256SUMS
```

## 2. Servidor do Control Plane

O Control Plane (CP) é opcional. Ele acrescenta login corporativo com MFA, autorização por sessão,
revogação em tempo real e auditoria central. O kit roda três serviços: PostgreSQL 17 (banco), Keycloak
26.4 (login) e o CP (API, console web e canal dos agentes).

| Para quê | Onde roda | Seção |
|---|---|---|
| Laboratório numa máquina só (o jeito mais simples de começar) | Docker Compose | §2.2 |
| Laboratório de Kubernetes | kind, na mesma máquina | §2.3 |
| Servidor Linux sem Docker | Pod do podman | §2.4 |
| Produção | Kubernetes da empresa ou Docker num servidor dedicado | §2.5 e §2.9 |

Docker Compose (Docker 29, Compose 5) e Kubernetes (kind 0.33, Kubernetes 1.37) foram testados de ponta a
ponta em 01/12; o pod do podman, sem root, com login, registro de dispositivo, hosts e revogação. Em todos,
o CP roda numa instância só: o canal que leva liberações e revogações aos agentes fica na memória do
processo. A disponibilidade vem do reinício rápido, e os agentes reconectam sozinhos.

### 2.1 Antes de começar

- **Máquina:** Linux com Docker 24+ e Compose v2, ou podman 4.4+, ou acesso a um cluster Kubernetes
  1.27+. Para o laboratório, 4 GB de RAM livres (só o Keycloak usa perto de 1 GB).
- **Imagem do CP:** fica em `dist/1.0.0/control-plane/`, gerada por `packaging/local-build/cp-image.sh`.
  Confira e carregue:
  ```bash
  cd dist/1.0.0/control-plane
  sha256sum -c SHA256SUMS
  docker load -i everydesk-cp-1.0.0.oci.tar        # ou: podman load -i everydesk-cp-1.0.0.oci.tar
  ```
- **Kit:** no repositório, `packaging/oci/kit/`; fora dele, extraia `everydesk-cp-kit-1.0.0.tar.gz`. Os
  comandos desta seção rodam dentro da pasta do kit.
- **Nome DNS:** hosts, clientes e navegadores usam o mesmo nome para chegar ao CP. No laboratório, um nome
  no `/etc/hosts` (`cp.everydesk.lab`); em produção, um nome real.
- **Certificado:** agentes e apps validam o TLS do CP pelas CAs do sistema. No laboratório, o
  `prepare.sh` cria uma CA própria (`instance/ca-everydesk.pem`), que precisa ser instalada em cada
  máquina:
  - Fedora: `sudo cp ca-everydesk.pem /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust`
  - KDE Neon:
    `sudo cp ca-everydesk.pem /usr/local/share/ca-certificates/everydesk.crt && sudo update-ca-certificates`
  - Windows, como administrador: `certutil -addstore -f Root ca-everydesk.pem`
  - Android não aceita CA instalada pelo usuário para apps. Lá, só certificado corporativo ou público.
- **Portas:** 8443 (CP: API, console e canal dos agentes) e 8444 (Keycloak, tela de login); no kind,
  30443 e 30444. Num servidor com firewalld:
  `sudo firewall-cmd --permanent --add-port=8443/tcp --add-port=8444/tcp && sudo firewall-cmd --reload`.
- **Senhas:** nenhuma senha de pessoa fica em arquivo. O `prepare.sh` gera só segredos de máquina (banco,
  cliente OIDC do console e a conta de serviço do Keycloak), em arquivos 0600, e não imprime nenhum.
  Usuários e senhas nascem no comando `create-user` (§2.6), com a senha digitada no terminal.

### 2.2 Laboratório com Docker Compose, passo a passo

Cenário: o CP roda nesta máquina (Fedora com Docker), e uma VM do VirtualBox, na rede host-only, faz o
papel de host. `192.168.56.1` é esta máquina vista pela VM; troque pelo IP da sua rede, se for outra.

1. **Prepare a instância.** O `prepare.sh` grava segredos, certificado, realm e `cp.toml` em `instance/`,
   e o `.env` ao lado do `compose.yaml`. Os dois ficam fora do git.
   ```bash
   cd packaging/oci/kit
   ./prepare.sh --target compose --name cp.everydesk.lab --alt-name 192.168.56.1
   ```
2. **Faça o nome e a CA valerem nesta máquina:**
   ```bash
   echo "192.168.56.1 cp.everydesk.lab" | sudo tee -a /etc/hosts
   sudo cp instance/ca-everydesk.pem /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust
   ```
   Não aponte o nome para `127.0.0.1`: pelo loopback, o CP recebe o endereço do Docker no lugar do IP do
   cliente, e o host libera o firewall para o endereço errado.
3. **Suba os serviços:**
   ```bash
   docker compose up -d
   docker compose ps      # postgres healthy; keycloak e cp Up; migrate Exited (0)
   ```
   Na primeira subida, o Keycloak leva cerca de um minuto para importar o realm
   (`docker compose logs -f keycloak`).
4. **Crie o primeiro administrador.** O comando pergunta usuário, e-mail, nome, papel e a senha (12
   caracteres ou mais, digitada sem eco):
   ```bash
   docker compose run --rm cli create-user
   ```
   ```text
   Usuário: ana.souza
   E-mail: ana.souza@empresa.com.br
   Nome: Ana
   Sobrenome: Souza
   Papel: admin (console completo), operator (console de operação) ou none (só conecta) [admin]:
   Senha (12 caracteres ou mais):
   Repita a senha:
   Usuário ana.souza criado no realm everydesk (papel everydesk-admin, grupo everydesk-usuarios).
   ```
   Na primeira vez, o comando também ajusta o realm para o CP reconhecer o MFA.
5. **Confira:** `./check.sh instance`. São seis verificações: CP e banco, OIDC, contrato da API, chave
   pública, console e device code.
6. **Entre no console:** feche e abra o navegador e acesse `https://cp.everydesk.lab:8443/console/`. No
   primeiro login, o Keycloak pede o cadastro do OTP num app autenticador. Se o console responder 403
   pedindo MFA, use **Entrar novamente com MFA**: o OTP só conta como MFA no login em que é digitado.
   O console segue o idioma do navegador (português ou inglês) e o tema do sistema. Para escolher outro,
   use os grupos **Tema** (Sistema, Claro ou Escuro) e **Idioma** (Auto, Português ou English), no
   rodapé da barra lateral. A escolha fica gravada neste navegador.
7. **Prepare a VM:** a mesma linha no `/etc/hosts` dela e a mesma CA (copie `instance/ca-everydesk.pem`
   para a VM). Depois, vincule o host ao CP (§2.7).

No dia a dia, sempre na pasta do kit:
- **Parar sem perder o banco:** `docker compose down`. Para voltar: `docker compose up -d`. Com o serviço
  `docker` habilitado, `restart: unless-stopped` traz tudo de volta no boot.
- **Logs:** `docker compose logs -f cp` (ou `keycloak`, `postgres`).
- **Apagar tudo:** `docker compose down -v` (apaga o banco) e `sudo rm -rf instance` (os arquivos dos
  contêineres têm os UIDs deles). Enquanto o banco antigo existir, o `prepare.sh` recusa preparar outra
  instância, porque as senhas novas não abririam aquele banco.
- **De outra pasta:** `docker compose -f <kit>/compose.yaml ...`. O `.env` é lido da pasta do arquivo.
- **Com o podman no lugar do Docker:** `--engine podman` no `prepare.sh` e `podman compose`.

O que sobe:
- `postgres`, sem porta publicada;
- `keycloak`;
- `migrate`, que aplica as migrações e termina;
- `cp`, que só sobe depois das migrações.

O `cli` (o `create-user`) só roda quando chamado. Só ele recebe o segredo da conta de serviço do Keycloak,
e nada dele fica rodando depois.

### 2.3 Laboratório com Kubernetes (kind), passo a passo

O kind roda um cluster Kubernetes dentro de um contêiner do Docker, nesta mesma máquina. O
`k8s/kind-lab.yaml` do kit publica as portas 30443 e 30444 em todas as interfaces, para a VM também
alcançar o CP. Ele pode rodar ao lado do laboratório Docker, porque as portas são outras. Use outro nome,
para não misturar as duas CAs. Requisitos: `kind` e `kubectl`.

1. **Crie o cluster e carregue a imagem do CP:**
   ```bash
   cd packaging/oci/kit
   kind create cluster --name everydesk --config k8s/kind-lab.yaml
   kind load docker-image localhost/everydesk-cp:1.0.0 --name everydesk
   ```
2. **Prepare a instância** em `instance-k8s/`. As pastas `instance*` ficam fora do git.
   ```bash
   ./prepare.sh --target kubernetes --dir instance-k8s --name cp-k8s.everydesk.lab \
       --alt-name 192.168.56.1 --service-type NodePort --cp-port 30443 --sso-port 30444
   ```
3. **Nome e CA nesta máquina** (e na VM):
   ```bash
   echo "192.168.56.1 cp-k8s.everydesk.lab" | sudo tee -a /etc/hosts
   sudo cp instance-k8s/ca-everydesk.pem /etc/pki/ca-trust/source/anchors/everydesk-k8s.pem && sudo update-ca-trust
   ```
4. **Aplique e espere:**
   ```bash
   kubectl apply -f instance-k8s/k8s/secrets.yaml -f instance-k8s/k8s/everydesk-cp.yaml
   kubectl -n everydesk rollout status statefulset/everydesk-cp-postgres --timeout=5m
   kubectl -n everydesk rollout status deploy/everydesk-cp --timeout=10m
   ```
5. **Crie o primeiro administrador:**
   ```bash
   kubectl -n everydesk exec -it deploy/everydesk-cp -c cli -- everydesk-cp create-user
   ```
6. **Confira** com `./check.sh instance-k8s` e entre em `https://cp-k8s.everydesk.lab:30443/console/`.
7. **Desmonte:** `kind delete cluster --name everydesk && rm -rf instance-k8s`.

O que é criado:
- o namespace `everydesk`, com Pod Security `restricted`;
- o Postgres, com StatefulSet, PVC de 10 GiB, Service e NetworkPolicy (só o pod do CP fala com ele). O
  StatefulSet só cria o pod substituto depois que o anterior termina; assim, dois Postgres nunca abrem o
  mesmo volume;
- o pod `everydesk-cp`, com o Keycloak, o CP e o `cli`. Antes deles, dois init containers: um copia a
  chave e o segredo do OIDC para a memória em 0600, que o CP exige; o outro aplica as migrações;
- o Service `everydesk-cp` (aqui NodePort; LoadBalancer por padrão), com `externalTrafficPolicy: Local`
  para o IP real do cliente chegar ao CP.

### 2.4 Podman (pod)

Como root, num servidor, com o certificado da empresa:

```bash
sudo ./prepare.sh --name cp.empresa.com.br --tls-cert fullchain.pem --tls-key privkey.pem
sudo podman kube play --replace /srv/everydesk-cp/pod.yaml
sudo podman exec -it everydesk-cp-cli everydesk-cp create-user
sudo ./check.sh /srv/everydesk-cp
```

Para subir no boot:

```bash
sudo cp /srv/everydesk-cp/everydesk-cp-pod.kube /etc/containers/systemd/
sudo systemctl daemon-reload && sudo systemctl start everydesk-cp-pod
```

Sem root, num computador de teste, a instância fica em `instance/`, e a rede `pasta` é obrigatória: sem
ela, o CP não vê o IP real do cliente, e o host libera o firewall para o endereço errado. Faça o nome e a
CA valerem como no §2.2 (passo 2):

```bash
./prepare.sh --name cp.everydesk.lab --alt-name 192.168.56.1
podman kube play --replace --network pasta instance/pod.yaml
podman exec -it everydesk-cp-cli everydesk-cp create-user
./check.sh instance
```

Para parar sem perder o banco: `podman kube down instance/pod.yaml` (o `--force` apaga o volume). Para
apagar a instância: `podman unshare rm -rf instance`.

### 2.5 Kubernetes da empresa

Publique a imagem num registro que o cluster alcance e use o certificado da empresa:

```bash
docker tag localhost/everydesk-cp:1.0.0 registro.empresa.com.br/everydesk/everydesk-cp:1.0.0
docker push registro.empresa.com.br/everydesk/everydesk-cp:1.0.0
./prepare.sh --target kubernetes --name cp.empresa.com.br --tls-cert fullchain.pem --tls-key privkey.pem \
    --cp-image registro.empresa.com.br/everydesk/everydesk-cp:1.0.0
kubectl apply -f instance/k8s/secrets.yaml -f instance/k8s/everydesk-cp.yaml
kubectl -n everydesk rollout status deploy/everydesk-cp --timeout=10m
kubectl -n everydesk get svc everydesk-cp      # aponte o nome DNS para o IP externo
kubectl -n everydesk exec -it deploy/everydesk-cp -c cli -- everydesk-cp create-user
EVERYDESK_CP_ADDR=<IP externo> ./check.sh instance
```

- `instance/k8s/secrets.yaml` (0600) tem todos os segredos. Aplique e guarde fora do git. Em produção,
  prefira o gerenciador de segredos do cluster (External Secrets, Sealed Secrets, Vault), com os mesmos
  nomes e chaves.
- Sem LoadBalancer (bare metal sem MetalLB): `--service-type NodePort --cp-port 30443 --sso-port 30444`.
  As URLs passam a usar essas portas, e o `EVERYDESK_CP_ADDR` é o IP de um nó.
- Sem o IP externo, o `check.sh` também roda por
  `kubectl -n everydesk port-forward svc/everydesk-cp 8443:8443 8444:8444`, aberto em outro terminal, sem
  a variável.
- Outro namespace: `--namespace`.

### 2.6 Usuários

O `create-user` cria usuários no realm `everydesk` do Keycloak e pergunta o que não vier por opção:

| Alvo | Comando |
|---|---|
| Docker Compose | `docker compose run --rm cli create-user` |
| Kubernetes | `kubectl -n everydesk exec -it deploy/everydesk-cp -c cli -- everydesk-cp create-user` |
| Podman | `podman exec -it everydesk-cp-cli everydesk-cp create-user` |

- **Papéis:**
  - `admin`: console completo;
  - `operator`: console de operação;
  - `none`: só conecta pelo app.

  Admin e operator cadastram o OTP no primeiro login, porque o CP exige MFA para eles.
- **Conta para outra pessoa:** `--temporary` deixa a senha provisória, e o Keycloak pede a troca no
  primeiro login.
- **Sem perguntas** (automação): `--username`, `--email`, `--first-name`, `--last-name`, `--role` e
  `--password-stdin`, que lê a senha de uma linha da entrada padrão. No Docker, acrescente `-T`:
  `docker compose run --rm -T cli create-user ... --password-stdin`.
- **Política de senha do realm:** 12 caracteres ou mais, diferente do usuário e do e-mail, sem repetir as
  3 últimas. Se a senha for recusada, nenhuma conta é criada.
- **Administrador do próprio Keycloak:** `create-user --keycloak-admin`. Ele fica no realm `master`, também
  com OTP. Use para o console de administração em `https://<nome>:8444/admin/`, para federação com o AD,
  políticas de senha e afins.
- **Usuários vindos do AD/LDAP** (User Federation do Keycloak) ou do Entra ID (Identity Providers): rode uma
  vez `everydesk-cp configure-keycloak` no mesmo contêiner do `create-user`, para o CP reconhecer o MFA
  deles.
- **IdP corporativo direto, sem Keycloak:**
  1. Ajuste no `cp.toml`: `issuer`, `client_id`, `native_client_id`, `audience` e, no Entra ID,
     `roles_claim = "roles"`.
  2. Registre o console como app web confidencial, com redirect `<CP>/console/callback`.
  3. Registre o app como cliente público, com device code e `offline_access`.
  4. Tire o Keycloak: o serviço `keycloak` do `compose.yaml`, ou o contêiner `keycloak` do `pod.yaml` ou do
     `k8s/everydesk-cp.yaml` (com o `hostAliases`). Os usuários passam a ser criados no próprio IdP; o
     `create-user` só serve para o Keycloak.

### 2.7 Vincular hosts e clientes ao Control Plane

Funciona assim:
1. O administrador cadastra o dispositivo no console e recebe um token, de um só uso e sem validade
   (ele pode definir um prazo, se quiser).
2. O host ou o cliente se registra com esse token e cria a própria chave, que nunca sai da máquina.
3. A partir daí, o dispositivo fica no CP até o administrador revogá-lo: a política, as autorizações e as
   revogações chegam pelo CP, e não é preciso cadastrar de novo.

**No console**, como administrador:

1. **Políticas → Nova política:** nome "piloto", perfil **Pessoal** (`personal`). Os dois perfis liberam
   todos os modos que o host suporta; o pessoal liga a área de transferência e a confiança no primeiro
   acesso, e o corporativo as desliga. Confira antes de criar: o perfil não muda depois, e host sem
   política atribuída segue a `padrão-corporate`.
2. **Dispositivos → Cadastrar dispositivo:** um do tipo **host** para cada computador que será acessado, e
   um do tipo **cliente** para cada computador que vai acessar. Dê um nome ao cadastro (como "Notebook da
   Maria") para reconhecer o dispositivo na lista. Copie o token na hora: ele aparece uma vez só e serve
   para um único dispositivo. Sem validade, ele espera o computador sem vencer; guarde-o como uma senha e,
   se vazar antes de ser usado, clique em **Revogar** na linha dele.

**No host**, o computador que será acessado (Fedora ou KDE Neon com o EveryDesk, §3 e §4):

3. Faça o nome e a CA valerem, como no §2.2 (passo 2), se não houver DNS nem certificado corporativo.
   Sem DNS, diga também ao agente por qual IP os clientes chegam a este host. Sem essa linha, o CP
   entrega aos clientes o nome do computador, e a conexão falha porque o nome não resolve:
   ```bash
   ip -br addr                      # anote o IP da rede dos clientes (na host-only: 192.168.56.x)
   IP=192.168.56.101                # troque pelo IP anotado
   sudo sed -i '/^cp_announce_address *=/d' /etc/everydesk/agent.toml
   echo "cp_announce_address = \"$IP\"" | sudo tee -a /etc/everydesk/agent.toml
   sudo systemctl restart everydesk-agentd
   ```
4. Registre pelo app ou pelo terminal:
   - **App:** EveryDesk → **Este computador → Dispositivos e Control Plane**. Informe o endereço
     (`https://cp.everydesk.lab:8443`) e o token, e clique em **Registrar**.
   - **Terminal:** o token vai pela entrada padrão, para não aparecer no histórico nem na lista de
     processos.
     ```bash
     read -rsp 'Token: ' T; echo
     printf '%s' "$T" | sudo everydeskctl enroll --url https://cp.everydesk.lab:8443
     unset T
     everydeskctl cp-status
     ```
5. Crie o endpoint do host (§3.5), se ainda não existir. Com o CP, quem pode entrar passa a ser decidido
   no console.

   A política agora vem do CP, e não mais do `/etc/everydesk/policy.toml`. Enquanto o host não recebe a
   política "piloto" (passo 6), vale a `padrão-corporate`: os modos são os mesmos, só a área de
   transferência fica desligada. Depois do passo 6, a política chega ao host em segundos. Confirme:
   ```bash
   everydeskctl cp-status                         # "Política do CP": id e versão da política em vigor
   everydeskctl capabilities                      # modo do endpoint como SUPORTADO
   ```

**De volta ao console:**

6. **Hosts:** o host aparece online em até dois minutos. Abra-o e escolha a política "piloto".
7. **Acessos concedidos** (na página do host): conceda a um usuário ou ao grupo `everydesk-usuarios`, em
   que o `create-user` coloca todo usuário. O usuário só aparece na lista depois do primeiro login pelo
   app.

**No cliente**, o computador que vai acessar:

8. Faça o nome e a CA valerem, como no host.
9. EveryDesk → **Configurações → Control Plane**: informe o endereço do CP, o token do tipo cliente e, se
   quiser, um nome para o dispositivo. Clique em **Registrar**. A chave do dispositivo nasce no cofre do
   sistema.
10. Clique em **Entrar**. O app mostra um endereço e um código. Abra o endereço no navegador e digite o
    código quando ele pedir. Essa conferência garante que você está liberando este app, e não o de outra
    pessoa. Faça o login (com OTP, se o usuário tiver), confirme **Conceder acesso** ao EveryDesk App e
    volte ao app. Com o login feito, a tela mostra **Sair do Control Plane** no lugar de **Entrar**.
    **Sair** apaga o login deste computador e encerra a sessão no provedor de identidade.
11. Em **Acessar → Computadores da empresa**, aparecem os hosts liberados para você. Clique em
    **Conectar**. Ao conectar:
    - o CP autoriza a sessão;
    - o firewall do host abre por 5 minutos, só para o IP do cliente;
    - o painel da sessão mostra o estado de privacidade confirmado pelo host.

**Para testar a revogação:** com a sessão aberta, vá ao console, em **Sessões → Revogar**. O host
encerra o transporte em segundos e confirma ao CP.

Se algo falhar:
- **Registro recusado por certificado:** a CA do kit não está instalada nessa máquina, ou o nome não
  resolve para o servidor.
- **O host não aparece online:** rode `everydeskctl cp-status` no host e `docker compose logs cp` no
  servidor.
- **O cliente não vê o host:** falta a concessão (passo 7), ou o usuário ainda não entrou pelo app.
- **O host aparece com "Nenhum acesso disponível agora":** a concessão existe, mas o host não tem endpoint
  ativo. Abra o host no console. Com modos "não suportado" e `ED-PRIV-001`, atribua a política pessoal e
  reabra o endpoint (passo 5).
- **`endpoints enable` recusa com `ED-PRIV-001` mesmo com a política pessoal:** veja em
  `everydeskctl cp-status` se a política em vigor é a atribuída (o id está no endereço da página dela no
  console). Se não for, o último erro e o horário do heartbeat ali dizem por que ela não chegou.
- **"Conectar" recusa com `ED-CLI-003`:** o CP ainda não tem a impressão do certificado do endpoint. Veja
  no console, em **Certificados**, se a linha do endpoint mostra uma impressão anunciada. O agente a anuncia
  no heartbeat. No KRdp, ela só aparece com o titular logado no KDE, porque vem do agente de sessão. Se
  nada aparecer, fixe à mão: no host, logado como o titular, rode
  `openssl x509 -in ~/.local/share/everydesk/krdp/krdp.crt -noout -fingerprint -sha256 | cut -d= -f2` e
  cole o valor em "SHA-256 a fixar". Agentes anteriores à 0.1.0-9 não anunciam a impressão.
- **"Conectar" falha com `ED-PROTO-002` num endpoint com "Entrar com a senha da conta":** esse endpoint
  aceita só TLS, e o perfil do CP recebe a opção do próprio host. O botão da tela do erro não aparece aqui.
  O CP e o app precisam ser da 0.1.0-10 ou mais novos. Com versões anteriores, o app tenta NLA e o
  servidor recusa.
- **A conexão falha sem chegar ao host:** veja no console, na página do host, o endereço dos endpoints.
  Se for o nome do computador e os clientes não o resolvem, configure `cp_announce_address` (passo 3).
- **A conexão falha depois de autorizada:** o IP que o CP viu precisa ser o do cliente (nada de
  `127.0.0.1` no `/etc/hosts`). Veja também o §12.

### 2.8 Rotina

- **Atualizar:** carregue a imagem nova e suba de novo; as migrações rodam antes do CP.
  - Docker, no repositório: `docker load -i <imagem nova>`, pegue o código novo e rode
    `docker compose up -d`.
  - Docker, com o kit empacotado: extraia o kit novo ao lado do antigo, mova para ele a pasta `instance/` e
    o `.env`, e rode `docker compose up -d` na pasta nova.
  - Podman: `sudo podman load -i <imagem nova>`, troque a tag da imagem no `pod.yaml`, se ela mudou, e rode
    `sudo podman kube play --replace /srv/everydesk-cp/pod.yaml`.
  - Kubernetes: publique a tag nova, troque a imagem em `k8s/everydesk-cp.yaml` (CP, `migrate`,
    `private-files` e `cli`) e rode `kubectl apply -f k8s/everydesk-cp.yaml`.
- **Versões:** atualize o CP junto com os hosts, sempre o CP primeiro (§2.9). O CP valida o endpoint do
  heartbeat de forma estrita, e um CP anterior recusa agentes com campo novo: a imagem de 27/11 não aceita
  os agentes 0.1.0-5 em diante.
- **Backup** (contém dados pessoais, guarde protegido): a pasta da instância e o banco.
  - Docker: `docker compose exec -T postgres pg_dumpall -U postgres > backup.sql`, na pasta do kit.
  - Podman: `sudo podman exec everydesk-cp-postgres pg_dumpall -U postgres > backup.sql`.
  - Kubernetes: `kubectl -n everydesk exec statefulset/everydesk-cp-postgres -- pg_dumpall -U postgres > backup.sql`.
- **Remover:**
  - Docker: `docker compose down -v` (apaga o banco) e `sudo rm -rf instance`, na pasta do kit.
  - Podman: `sudo podman kube down --force /srv/everydesk-cp/pod.yaml` (apaga o banco),
    `sudo rm -rf /srv/everydesk-cp` e o arquivo `.kube`.
  - Kubernetes: `kubectl delete namespace everydesk` (apaga o PVC e o banco).

### 2.9 Produção: o que fazer e o que não fazer

**Faça:**
- **Certificado** da CA corporativa ou público (`--tls-cert` e `--tls-key`), com renovação automática.
  O CP lê o certificado ao iniciar. Depois de renovar, reinicie o `cp`: `docker compose restart cp` ou
  `kubectl -n everydesk rollout restart deploy/everydesk-cp` (ou um Reloader, com cert-manager).
- **Rede:** nome DNS real e só as portas 8443 e 8444 abertas (ou a 443, atrás de um balanceador L4).
- **Login corporativo:** IdP direto (§2.6) ou um Keycloak separado, federado ao AD ou ao Entra ID, com MFA
  obrigatório e contas nominais. Poucos `admin`; no dia a dia, `operator`. No Kubernetes, o Keycloak
  Operator, com duas ou mais instâncias e banco externo. Com o Keycloak fora do pod, o CP resolve o nome
  público pelo DNS: tire o contêiner `keycloak` e o `hostAliases` do Deployment.
- **Banco:** um PostgreSQL 16+ gerenciado, ou um operador como o CloudNativePG, com backup, PITR e
  restauração testada.
  1. Crie os papéis e os bancos como em `initdb/10-everydesk.sh` (dono, aplicação, retenção e Keycloak),
     com as senhas de `secrets/postgres-init/`.
  2. Troque o host nas URLs de `secrets/cp/database-url`, `database-retention-url` e
     `secrets/migrate/database-owner-url` (no Kubernetes, nos Secrets `everydesk-cp-cp` e
     `everydesk-cp-migrate`) e no `KC_DB_URL` do Keycloak.
  3. Use `sslmode=verify-full`, com a CA do banco.
  4. Tire o Postgres do kit.
- **Segredos:** no gerenciador da empresa (Vault, External Secrets, Sealed Secrets), com rotação. A pasta
  da instância e o `k8s/secrets.yaml` ficam fora do git; o `.env` do compose não tem segredo.
- **IP real do cliente:** o CP usa esse IP para liberar o firewall do host.
  - Docker: porta publicada.
  - Kubernetes: LoadBalancer ou NodePort com `externalTrafficPolicy: Local`, como o kit gera.
  - Atrás de proxy L7 ou Ingress: liste o endereço do proxy (CIDR) em `trusted_proxies`, no `cp.toml`,
    para o CP aceitar o `X-Forwarded-For`. Configure o proxy para o stream SSE dos agentes sem buffer e
    com tempo de leitura de horas.
- **Monitoramento:**
  - `/healthz` no balanceador (ele inclui o banco).
  - Métricas Prometheus: `[metrics] listen = "127.0.0.1:9464"` no `cp.toml`. O CP recusa endereço fora
    de loopback, então a coleta roda no mesmo namespace de rede do contêiner (sidecar no pod, ou um
    coletor com `network_mode: "service:cp"` no compose).
  - Logs centralizados (o compose guarda 5 arquivos de 10 MB por serviço).
  - Recursos: `mem_limit` no compose; requests e limits no Kubernetes, já definidos no kit.
  - Depois de reiniciar o Postgres, o Keycloak responde 500 por alguns segundos, até descartar as
    conexões antigas do pool.
- **Atualizações:** primeiro o CP, depois os hosts, sempre num ambiente de teste antes. Na 0.1.0-14 a
  ordem é obrigatória: o CP anterior recusa o relatório dos agentes novos, e o host some do console. Na
  0.1.0-17 também: a política passa a vir assinada junto com o id dela, o host e o pedido, e o agente
  novo ligado a um CP anterior mantém a política em vigor, sem aplicar as mudanças do console. O
  `everydeskctl cp-status` mostra então "Último erro: resposta sem assinatura amarrada ao pedido:
  atualize o CP antes dos agentes" (§12). As imagens de terceiros ficam
  fixadas por digest no kit; troque o digest só depois de ler as notas de segurança da versão nova.
- **Retenção:** ajuste os prazos de `[retention]`, no `cp.toml`, à política da empresa.
- **Depois de criar os administradores:**
  - Crie um administrador nominal do Keycloak (`create-user --keycloak-admin`).
  - Limite quem pode usar o contêiner `cli` (no Kubernetes, RBAC para `pods/exec`): ele guarda a conta de
    serviço com poder de administrador do Keycloak.

**Não faça:**
- Não use a CA do kit, nomes `.lab` nem o `/etc/hosts` no lugar do DNS de produção.
- Não exponha o Postgres nem a porta de métricas.
- Não rode mais de uma réplica do CP. O canal dos agentes e o controle de reuso de assinaturas ficam na
  memória do processo. A disponibilidade vem do reinício, e os agentes recebem do banco as liberações e
  revogações pendentes.
- Não desligue o TLS do CP sem um proxy confiável listado em `trusted_proxies`.
- Não aponte o nome do CP para `127.0.0.1` nem acesse por `localhost`: o host liberaria o firewall para o
  endereço errado.
- Não rode `docker compose down -v` nem `kubectl delete namespace` num ambiente com dados: os dois apagam
  o banco.
- Não guarde senha em arquivo nem compartilhe conta: cada pessoa com o próprio usuário e o próprio OTP.
- Não use a política `personal` em produção corporativa.
- Não leve o laboratório para produção como está (kind, Keycloak no mesmo pod, banco no mesmo servidor sem
  backup) sem os itens acima.

## 3. Host Linux: Fedora 44 KDE

### 3.1 Pré-requisitos

| Requisito | Como conferir | Por quê |
|---|---|---|
| Fedora 44 KDE atualizado, Plasma 6.8 ou posterior | `sudo dnf upgrade --refresh`, reinicie e depois `rpm -q plasma-workspace krdp` (6.8.x) | O modo exclusivo do KRdp, que tira a sessão da tela física, só existe a partir do Plasma 6.8. |
| Plasma Login Manager (padrão do Fedora 44 KDE) ou SDDM | `systemctl status display-manager`: deve aparecer `plasmalogin` ou `sddm` | O KRdp troca a tela física para o greeter por uma interface que o GDM não implementa: com GDM, o modo privado do KRdp é recusado. O servidor próprio (backend `everydesk`) funciona também com GDM, na sessão do KDE Plasma. |
| KRdp instalado | `sudo dnf install krdp` | É o servidor RDP que o agente orquestra. |
| OpenH264 da Cisco | `rpm -q openh264`; se aparecer "não está instalado", `sudo dnf install openh264` | Sem codificação de vídeo por hardware (máquina virtual, placa NVIDIA), o KRdp só gera imagem com ele. O Fedora pode vir com o substituto vazio `noopenh264`: a conexão abre e o app fica na tela preta. O pacote do EveryDesk recomenda o OpenH264, mas o dnf não troca o `noopenh264` sozinho; o comando ao lado troca. |
| Carteira do KDE habilitada, com a mesma senha do login | Configurações do Sistema → Carteira do KDE | A senha de transporte NLA fica no chaveiro do titular. Com a mesma senha do login, a carteira abre sozinha. |
| Titular com sessão aberta na tela física | Faça login normalmente | O modo privado retoma essa sessão e não cria outra. |
| firewalld ativo | `systemctl is-active firewalld` | O agente libera a porta só para as origens permitidas e a bloqueia para o resto, mesmo na zona FedoraWorkstation, que abre as portas 1025 a 65535. |

### 3.2 Instalar

Onde: no computador, dentro da pasta `fedora-44`. Dá para clicar duas vezes no arquivo, que o
Discover instala, ou usar o terminal:

```bash
sudo dnf install ./everydesk-1.0.0-1.fc44.x86_64.rpm
```

O pacote instala:
- **App EveryDesk:** aparece no menu, com as abas Acessar e Este computador, e fica na bandeja (sobe sozinho no login, sem janela).
- **Agente:** `everydesk-agentd`, que já sobe na instalação.
- **Agente de sessão e o comando `everydeskctl`.**
- **Módulo SELinux:** confina o agente.
- **Gancho PAM de retomada presencial:** ligado sozinho ao Plasma Login e à tela de bloqueio (§3.9).

O agente de sessão também já sobe nas sessões abertas. O ícone do EveryDesk aparece na bandeja no próximo
login, ou ao abrir o app. Fechar a janela deixa o app na bandeja; o item **Encerrar o EveryDesk** do ícone
fecha o app e para o serviço (pede a senha de administrador).

Na atualização de um computador que já tem o EveryDesk, o servidor próprio em execução passa sozinho à
versão nova quando fica sem conexão (em cerca de um minuto), para não derrubar quem está conectado. Para
trocar na hora, reinicie-o pelo app (**Este computador → Status → Serviço → Reiniciar**) ou na sessão do
titular com `systemctl --user restart app-org.everydesk.Rdpd.service`. O comando só funciona com a sessão
gráfica do titular aberta, mesmo quando roda por SSH: sem ela, o systemd recusa com "Dependency failed".

**Se você instalou uma versão anterior (0.1.0-2 a 0.1.0-13)**, o mesmo comando atualiza no lugar. Endpoints, senha de transporte e
acesso não assistido continuam valendo, e o agente de sessão reinicia sozinho nas sessões abertas. Com o CP, atualize o
CP antes (§2.9).

**Se você instalou a 0.1.0-1** (pacotes separados `everydesk-agent`, `everydesk-host-ui` etc.), o
mesmo comando troca tudo pelo pacote único. A troca fecha os endpoints e desliga o acesso não
assistido: refaça o §3.5 e o §3.6.

### 3.3 Conferir

Abra o app **EveryDesk** e vá na aba **Este computador**. O Status deve mostrar "Agente em
execução" e as pendências, se houver.

Pelo terminal, rode na própria sessão gráfica (Konsole). Por SSH, use `sudo`: o polkit só libera a
leitura de estado para a sessão ativa na frente do computador.

```bash
systemctl is-active everydesk-agentd
everydeskctl diagnose
everydeskctl capabilities
everydeskctl matrix status
```

O `diagnose` lista as pendências com código `ED-*` e a correção de cada uma (tabela no §12). O
`capabilities` mostra, por backend, cada modo e recurso como `SUPORTADO`, `PARCIAL` ou `NÃO SUPORTADO`,
com o código. Com GDM no lugar do Plasma Login ou do SDDM, o modo privado do KRdp fica `NÃO SUPORTADO
(ED-PRIV-001)`; o do servidor próprio continua `SUPORTADO` e funciona na sessão do KDE Plasma.

### 3.4 Política do host (sem CP)

Os dois perfis de política liberam todos os modos que o host suporta, no piloto e em produção. Sem
`/etc/everydesk/policy.toml`, vale a política pessoal (área de transferência e confiança no primeiro
acesso ligadas). Para usar a corporativa:

```bash
sudo cp /usr/share/everydesk/examples/policy-corporate.toml /etc/everydesk/policy.toml
sudo chown root:everydesk /etc/everydesk/policy.toml
sudo chmod 0640 /etc/everydesk/policy.toml
sudo restorecon /etc/everydesk/policy.toml
sudo systemctl restart everydesk-agentd
```

Com o CP, a política vem dele (§2.7). Numa instalação anterior à 0.1.0-14 com `lab_mode = true` no
`agent.toml`, a chave passa a ser ignorada, e o log do agente avisa ("lab_mode no agent.toml não tem
mais efeito").

### 3.5 Criar o endpoint privado (KRdp)

Onde: no host, com o titular logado e a carteira do KDE aberta.

**Pelo app:**
1. Abra **EveryDesk → Este computador → Sessões → Novo endpoint**.
2. Os padrões já servem: `privado`, KRdp, sessão existente privada e porta 3389. O dono do endpoint é
   quem está logado.
3. O sistema pede a senha de administrador.
4. Se a carteira do KDE estiver fechada, ela pede a senha dela. Digite em até 25 s; passado esse
   tempo, clique de novo em **Novo endpoint**.

**Pelo terminal:** troque `<usuário>` pelo titular da sessão.

```bash
sudo everydeskctl endpoints add --id privado --backend krdp --mode private-existing \
    --port 3389 --owner-uid "$(id -u <usuário>)"
```

O resultado, no app ou no terminal, mostra:
- **Usuário NLA:** o próprio titular.
- **Senha de transporte NLA:** aparece uma única vez. Guarde num cofre de senhas. O cliente pede essa
  senha, e não a senha de login do titular.

Para fixar o certificado no cliente, anote a impressão SHA-256. O KRdp usa um certificado gerado no
`$HOME` do titular; rode como o titular:

```bash
openssl x509 -in ~/.local/share/everydesk/krdp/krdp.crt -noout -fingerprint -sha256
```

Se perder a senha, refaça: `sudo everydeskctl endpoints remove privado` e depois o `add` acima.
Se aparecer "chaveiro do titular indisponível", a carteira do KDE está bloqueada: abra-a na sessão e
repita.

**Por quê:** o agente configura o KRdp no modo exclusivo, com conta própria e NLA, e assume a vigilância
da sessão. Esses são os invariantes de privacidade: tela física no greeter, áudio físico mudo e bloqueio
ao desconectar.

**Opcional: entrar com a senha da conta.** Para o titular usar a senha que já usa no computador, marque
**Permitir entrar com a senha da conta deste computador** ao criar o endpoint (ou acrescente
`--system-login` ao `add`). No app de quem acessa, ligue **Entrar com a senha da conta do computador** no
perfil da conexão e use o usuário e a senha da conta. Custos:
- O KRdp só autentica a conta sem NLA. Com a opção, o servidor passa a aceitar só TLS, inclusive para a
  senha de transporte, que continua valendo (para suporte, por exemplo).
- A senha da conta viaja dentro da TLS, protegida pela fixação do certificado no app.
- Tentativas erradas pela rede contam no bloqueio por tentativas da conta (`pam_faillock`), se ele
  estiver ligado. A regra de firewall do acesso não assistido (§3.6) limita quem chega à porta.
- Por padrão, o mstsc não pede a senha a um servidor sem NLA e manda só o usuário. O PAM recusa e o
  Windows mostra só que a conexão foi encerrada. No journal do KRdp aparecem
  `pam_unix(login:auth): authentication failure` e `PostConnect ... failed`. Para o mstsc, use um
  endpoint sem a opção (§6.4).

Sem a opção no perfil, o app recusa a conexão com `ED-PROTO-002`: ele não abre mão do NLA sozinho. A tela do erro
oferece o botão **Entrar com a senha da conta**, que marca a opção na conexão e conecta de novo.


### 3.6 Quem pode entrar e de onde (sem CP)

**Pelo app:** **Este computador → Autorizações → Acesso não assistido**. Ao ligar a chave, o seu
usuário entra sozinho na lista de titulares (outros usuários e grupos ficam em **Usuários e grupos permitidos**, na mesma tela). Informe as
redes, clique em **Salvar** e aceite o aviso.

**Pelo terminal:**

```bash
sudo everydeskctl unattended enable --uid "$(id -u <usuário>)" --network 192.168.0.0/24
# opcional: só em horário comercial
#   --window seg,ter,qua,qui,sex:08:00-18:00
```

Sem `--network`, valem as faixas privadas de LAN e VPN:
- IPv4: 10/8, 172.16/12, 192.168/16, 100.64/10 (Headscale/Tailscale) e 169.254/16.
- IPv6: fc00::/7 e fe80::/10.

Há uma exceção: em zonas não confiáveis do firewalld (`public`, `external`, `dmz`, `block` e `drop`),
o agente não abre essas faixas sozinho. Nessas zonas, informe `--network`. Confira a zona com
`sudo firewall-cmd --get-active-zones`; o Fedora KDE costuma usar `FedoraWorkstation`.

O comando mostra um aviso e pede o seu aceite, que fica registrado na auditoria. Digite `ACEITO`, em
maiúsculas; qualquer outra resposta cancela sem alterar nada. Para conferir o que foi gravado:
`sudo cat /var/lib/everydesk/unattended.toml`. Depois, confira as regras no firewall:

```bash
sudo firewall-cmd --list-rich-rules
```

Aparecem uma regra `accept` por rede (prioridade -20) e uma `reject` da porta (prioridade -10). O
bloqueio vem depois das liberações e antes das portas da zona: quem não está nas redes é recusado
mesmo na zona FedoraWorkstation. Ele existe enquanto o endpoint existir, também com o acesso não
assistido desligado.

**Por quê:** sem acesso não assistido nem liberação do CP, o agente não abre a porta para ninguém. As
regras do firewall são de runtime: valem só para essas redes e somem quando você desliga o acesso
(`sudo everydeskctl unattended disable`).

### 3.7 Registrar o host no Control Plane (com CP)

Onde: no host, com um token do tipo host gerado no console (Dispositivos). O passo a passo
completo, do console à primeira conexão, está no §2.7. Pelo terminal:

```bash
read -rsp "Token: " T; echo
printf "%s" "$T" | sudo everydeskctl enroll --url https://<servidor-do-cp>:8443
unset T
everydeskctl cp-status
```

**Por quê:**
- O token vai pela entrada padrão, para não aparecer no histórico do shell nem na lista de processos.
- Depois do registro, a política, as autorizações e as revogações vêm do CP.
- Com a CA do kit (autoassinada), o host precisa confiar nela antes do registro (§2.1).
- Depois do registro, atribua a política "piloto" ao host no console (§2.7).

**Em vários computadores (0.1.0-18):** como o token não vence, a implantação pode só deixar o token no
host, sem rodar o comando. Como root, no computador (copie com `install`, não mova de outra pasta, para o
arquivo ganhar o contexto SELinux da pasta):

```bash
printf 'url = "https://<servidor-do-cp>:8443"\ntoken = "%s"\n' "$T" \
  | sudo install -o everydesk -g everydesk -m 0600 /dev/stdin /var/lib/everydesk/enroll.toml
```

O agente lê o arquivo em até 15 s, se cadastra quando o CP responder e apaga o arquivo. Com o CP fora do ar
ele espera e tenta a cada minuto. Se o CP recusar o token (já usado, revogado), o arquivo é descartado e o
motivo fica na auditoria (`cp_enroll_discarded`). Arquivo legível a outros usuários nunca é usado.

### 3.8 Energia

Onde: no host, como o titular (sem sudo).

```bash
everydeskctl power status
everydeskctl power fix        # mostra cada correção e pede confirmação
```

**Por quê:** um host suspenso não atende conexões. O assistente desliga a suspensão automática e liga o
Wake-on-LAN da placa, só nas configurações do próprio usuário.

### 3.9 Retomada presencial (gancho PAM)

Durante o acesso remoto, a tela de login do computador mostra uma faixa no topo: "Acesso remoto em
andamento na sessão de <nome> desde <hora>. Entrar com essa conta aqui encerra o acesso remoto." A
faixa some quando a sessão remota termina. No GNOME (GDM), o mesmo texto aparece como aviso da tela de
login, depois de escolher a conta. No KDE Neon (SDDM) ainda não há aviso.

Não há nada a fazer: o pacote liga o gancho sozinho. Ele entra só nas pilhas do Plasma Login
(`plasmalogin`), do SDDM e da tela de bloqueio do KDE (`kde`). Nunca entra nas pilhas comuns, porque
lá um `sudo` dentro da sessão remota encerraria o próprio acesso. No `passwd` entra uma linha só, da
fase `password`, que não faz retomada: ela entrega ao agente o hash da senha nova, com que ele confere
o NLA do servidor RDP próprio do EveryDesk. Para conferir:

```bash
grep -H pam_everydesk /etc/pam.d/plasmalogin /etc/pam.d/kde /etc/pam.d/passwd
```

**Como funciona:**
- No Fedora 44, a pilha do Plasma Login fica em `/usr/lib/pam.d/plasmalogin`. O pacote cria em
  `/etc/pam.d/plasmalogin` uma cópia gerenciada: o original mais duas linhas. A cópia é refeita quando
  o Plasma Login é atualizado e apagada na desinstalação.
- A da tela de bloqueio (`/etc/pam.d/kde`, do `plasma-workspace`) e qualquer arquivo seu em
  `/etc/pam.d` recebem as duas linhas no fim, uma vez só. Se o arquivo já cita `pam_everydesk.so`, ele
  não é alterado. Na desinstalação, só essas linhas saem.

**Por quê:** quando o titular digita a senha na frente do computador durante uma sessão remota, o
gancho avisa o agente. O agente encerra o remoto antes de a sessão voltar à tela física. O gancho nunca
muda o resultado do login: devolve sempre `PAM_IGNORE`.

As duas linhas são necessárias. Ao devolver a sessão já aberta, o Plasma Login passa só pela fase
`account`. Sem a linha `account`, o agente não reconhece a retomada legítima e faz fail-closed: encerra
o remoto e bloqueia a sessão, e o titular precisa digitar a senha de novo.

**Como o titular volta ao computador:** basta digitar a senha no Plasma Login. Ele devolve a mesma
sessão, desde que ela tenha sido aberta com senha. Não use login automático nos hosts: com ele, o
Plasma Login abre uma sessão nova, e o agente bloqueia a original por segurança. Uns 20 s depois, o
KRdp volta a aceitar conexões remotas.

Para conferir, faça a retomada com uma sessão remota aberta e depois rode
`sudo everydeskctl audit --all | grep -i reclaim`.

## 4. Host Linux: KDE Neon (DEB)

Os DEBs foram gerados e validados num Ubuntu 24.04 limpo, em contêiner. No primeiro desktop Neon real
(10/12/2026), o agente da 0.1.0+23 não subiu, barrado pelo AppArmor; a 0.1.0+24 corrige (T-229), a 0.1.0+25 libera duas leituras que o perfil ainda negava, a 0.1.0+26 corrige a tela preta ao redimensionar o mstsc (T-232), a 0.1.0+27 manda a tela em H.264 com o openh264 do Ubuntu (T-233), a 0.1.0+28 faz o app reaberto mostrar a configuração do acesso não assistido (T-234), e a 0.1.0+29 põe o servidor próprio na versão nova depois de cada atualização (T-235). A matriz não tem entrada para o Neon, e não precisa: os modos saem das sondas, e o servidor
próprio e o KRdp 6.8 oferecem o modo privado com o SDDM.

1. **Pré-requisitos**
   - Neon com Plasma 6.8 ou posterior: `apt policy krdp`.
   - KRdp instalado: `sudo apt install krdp`.
   - SDDM, que é o padrão do Neon e implementa a troca para o greeter.
2. **Instalar**, dentro da pasta `ubuntu-24.04`:
   ```bash
   sha256sum -c SHA256SUMS
   sudo apt install ./everydesk_1.0.0_amd64.deb
   ```
   O agente e o agente de sessão já sobem na instalação. O apt instala junto o `libopenh264-7`, recomendado
   pelo pacote, que dá o H.264 ao servidor próprio. Na atualização a partir da 0.1.0+28 ou anterior, o
   servidor próprio reinicia uma vez, e uma conexão remota aberta cai: é só reconectar. Da 0.1.0+29 em
   diante, ele passa à versão nova sozinho, quando fica sem conexão.
3. **Firewall:** o Neon vem com ufw. O agente só gerencia regras no firewalld; sem ele, a restrição de
   origem vale apenas na autorização (`ED-PORT-005`). Para trocar:
   ```bash
   sudo apt install firewalld && sudo ufw disable && sudo systemctl enable --now firewalld
   ```
   O firewalld do Neon põe as interfaces na zona `public`, que o agente trata como não confiável. Nela, o agente
   não abre as faixas privadas sozinho, e a porta do endpoint fica fechada para todos: o cliente mostra
   `ED-NET-001`, e o `everydeskctl diagnose` mostra "Firewall: endpoint …: zona 'public' não confiável" (até a 0.1.0+25, o aviso só aparecia no cartão **Firewall** do app).
   Informe as redes de origem no acesso não assistido (§3.6), por exemplo
   `sudo everydeskctl unattended enable --uid "$(id -u)" --network 192.168.56.0/24` na rede host-only do
   VirtualBox, e confira a regra `accept` com `sudo firewall-cmd --list-rich-rules`.
4. **AppArmor:** confira se o perfil do agente está carregado com
   `sudo aa-status | grep everydesk-agentd` e se o agente está de pé com `systemctl is-active everydesk-agentd`
   (`active`). `sudo journalctl -b | grep 'apparmor="DENIED".*everydesk'` não deve mostrar nada; sem o `-k`, porque as negações de D-Bus vêm do dbus-daemon, não do kernel.
5. **Endpoint, acesso não assistido e energia:** pelo app (aba Este computador) ou pelos mesmos
   comandos do §3.5 ao §3.8.
6. **Gancho PAM:** já vem ligado no SDDM e na tela de bloqueio. Para conferir, rode
   `grep -H pam_everydesk /etc/pam.d/sddm /etc/pam.d/kde`.
7. **Se o laboratório reprovar algum modo no Neon:** registre na matriz uma entrada com
   `distro = { id = "neon", version = "24.04" }`, `display_manager = { name = "sddm", version = "*" }` e
   o resultado, e assine com série maior (§9).

**Diferenças em relação ao Fedora:**
- AppArmor no lugar do SELinux; SDDM no lugar do Plasma Login; ufw no lugar do firewalld.
- O PAM fica em `/usr/lib/x86_64-linux-gnu/security`.
- Não há DEB do Control Plane: ele vem como imagem OCI ou RPM.
- **Acessar a partir do Neon:** o app do DEB usa o motor IronRDP, porque o Ubuntu 24.04 traz o
  FreeRDP 3.32 e o motor FreeRDP exige a 3.33 ou a 3.34. O IronRDP não tem o pipeline gráfico (RDPGFX/H.264)
  que o KRdp exige. Na prática, o Neon acessa Windows, xrdp e Linux com o servidor próprio do
  EveryDesk, mas não o KRdp. Para o KRdp, acesse a partir do Fedora (§5).
- **H.264 com o openh264 do Ubuntu:** da 0.1.0+27 em diante, o servidor próprio usa o `libopenh264.so.7`
  do Ubuntu 24.04 (pacote `libopenh264-7`, do universe), que o Fedora não usa: lá é o `.so.8` da Cisco
  (T-233). Até a 0.1.0+26, a tela ia sempre em RemoteFX no Neon, que gasta mais rede e fica um pouco
  menos nítido. Sem o pacote (universe desligado ou instalação com `--no-install-recommends`), a tela
  continua em RemoteFX.

## 5. Acessar outros computadores a partir do Fedora 44

### 5.1 Instalar

É o mesmo pacote do §3.2. Se o computador já tem o EveryDesk, pule este passo.

```bash
sudo dnf install ./everydesk-1.0.0-1.fc44.x86_64.rpm
```

O pacote fica preso à série 3.34 do FreeRDP do sistema, porque o motor depende do layout de structs
dessa série. Se o computador ainda tem a 3.33, o dnf atualiza o FreeRDP junto. Se o Fedora trouxer a
3.35, o dnf segura a atualização enquanto não houver um pacote novo. Se outra série chegar mesmo
assim, o app recusa a conexão em vez de rodar com layout errado. Os pacotes até a 0.1.0-18 exigem a
3.33, que saiu dos repositórios do Fedora 44 em 08/12/2026: não instalam mais num computador sem ela.

### 5.2 Conexão direta (sem CP)

1. No app **EveryDesk**, aba **Acessar**, clique em **Nova conexão** e escolha o tipo **Linux com
   EveryDesk Agent**.
2. No endereço, use o nome ou IP do host. Em **Conta do computador remoto**, use o "Usuário NLA" do
   §3.5.
3. Clique em **Conectar**. Na primeira vez, o app mostra a impressão do certificado. Compare com a
   impressão que você anotou no §3.5 (comando `openssl`) e clique em **Confiar e fixar**.
4. Quando pedir a senha, use a **senha de transporte NLA**.

**O que conferir no host durante a sessão:**
- A tela física fica no greeter, sem mostrar a sessão.
- O som não sai nas caixas do host.
- `everydeskctl status` mostra `PRIVATE_REMOTE_ACTIVE`.
- Ao desconectar, a sessão fica bloqueada.

### 5.3 Com o Control Plane

Precisa de um token do tipo cliente, gerado no console (§2.7, passo 2). Com a CA do kit,
instale-a antes nesta máquina (§2.1).

1. Abra **Configurações → Control Plane**. Informe o endereço do CP (`https://cp.empresa.com.br:8443`) e
   o token, e clique em **Registrar**. A chave do dispositivo nasce no cofre do sistema.
2. Clique em **Entrar**. O app mostra um endereço e um código: abra o endereço em qualquer navegador e
   faça o login da empresa, com MFA.
3. Em **Computadores da empresa**, aparecem os hosts que você tem autorização para acessar. Clique em
   **Conectar**. O certificado vem fixado pelo CP, e o painel da sessão mostra o estado confirmado pelo
   host.

Desde a 0.1.0-17, o perfil de cada computador da empresa fica ligado ao host e ao endpoint que o CP
atribui, e não ao nome e ao endereço, que o próprio host anuncia. Depois de atualizar o app, o primeiro
acesso a cada computador pede a conta de novo, e o perfil antigo fica na lista até você apagá-lo.

## 6. Windows

### 6.1 Host Windows sem agente

Onde: no Windows 10 ou 11 **Pro, Enterprise ou Server**. O Home não aceita conexão RDP.

1. Configurações → Sistema → Área de Trabalho Remota → **Ativar**.
2. Deixe ligada a opção de exigir **Autenticação no Nível da Rede**.

No cliente, use o tipo **Windows ou outro** e uma conta do Windows (`usuario`, `DOMINIO\usuario` ou
`usuario@dominio`). Na primeira conexão, compare a impressão do certificado com a do host. Para obter a
impressão SHA-256, no mesmo formato que o app mostra, rode no host, no PowerShell como administrador
(ou use o `diagnose` do agente opcional, §6.2):

```powershell
$t = (Get-CimInstance -Namespace root/cimv2/TerminalServices -ClassName Win32_TSGeneralSetting `
      -Filter "TerminalName='RDP-Tcp'").SSLCertificateSHA1Hash
$c = Get-ChildItem Cert:\LocalMachine -Recurse | Where-Object Thumbprint -eq $t | Select-Object -First 1
([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData) | ForEach-Object { $_.ToString('X2') }) -join ':'
```

### 6.2 Agente Windows opcional (MSI)

O agente só faz diagnóstico, em conta virtual sem privilégio. Ele não liga o RDP, não muda o firewall e
não captura a tela. O MSI foi gerado com o WiX 5 e testado numa VM Windows 11 Pro: instalação,
serviço, diagnóstico e desinstalação limpa. Ele ainda não tem assinatura Authenticode, que é passo do
pipeline de release (§10), então o Windows pode avisar que o editor é desconhecido.

No PowerShell como administrador, dentro da pasta `windows`:

```powershell
Get-FileHash .\EveryDesk-Agent-1.0.0-x64.msi -Algorithm SHA256   # compare com SHA256SUMS
Unblock-File .\EveryDesk-Agent-1.0.0-x64.msi
msiexec /i EveryDesk-Agent-1.0.0-x64.msi /qn /norestart /l*v "$env:TEMP\everydesk-agent.log"
Get-Service EveryDeskAgent
& "C:\Program Files\EveryDesk\Agent\everydesk-agent-win.exe" diagnose
& "C:\Program Files\EveryDesk\Agent\everydesk-agent-win.exe" diagnose --user DOMINIO\usuario
```

- **Logs** (só administrador): `C:\ProgramData\EveryDesk\Agent\logs\`.
- **`ED-WIN-008` no diagnóstico do serviço:** é esperado. A conta do serviço não tem permissão para ler
  os direitos de logon; rode o `diagnose` como administrador para ver esse item.
- **Acentos trocados em saída redirecionada no PowerShell 5.1:** rode antes
  `[Console]::OutputEncoding=[Text.Encoding]::UTF8`.
- **Desinstalar:** `msiexec /x EveryDesk-Agent-1.0.0-x64.msi /qn`.

**Atualização automática (opcional):**
1. Crie `C:\ProgramData\EveryDesk\update.toml` como administrador:
   ```toml
   product = "everydesk-agent-win"
   channel = "stable"
   platform = "windows-x86_64"
   kind = "msi"
   manifest_url = "https://<origem-https>/everydesk/agent-win/stable/manifest.json"
   state_dir = 'C:\ProgramData\EveryDesk\update'
   version_command = ['C:\Program Files\EveryDesk\Agent\everydesk-agent-win.exe', '--version']
   ```
2. Agende a tarefa como SYSTEM:
   `schtasks /Create /RU SYSTEM /SC DAILY /TN EveryDesk\Update /TR "\"%ProgramFiles%\EveryDesk\Agent\everydesk-update.exe\" --config %ProgramData%\EveryDesk\update.toml apply"`
3. Gere o `manifest.json` com o trecho do job `update-manifest` do `release.yml` e assine com
   `minisign -S -s ~/.minisign/everydesk-release.key -m manifest.json -t "everydesk-agent-win <versão>"`.
4. Publique em HTTPS o MSI, o `manifest.json` e o `manifest.json.minisig`. O atualizador recusa HTTP
   fora de loopback e só instala versão maior que a instalada.

### 6.3 Cliente Windows

O app Windows nunca foi compilado: ele precisa de uma máquina Windows com Visual Studio, e a licença do
Visual Studio é decisão da empresa. Na máquina Windows:

1. **Instale:**
   - Visual Studio 2022 com a carga "Desenvolvimento para desktop com C++" (MSVC v143 e SDK do
     Windows 11).
   - Git for Windows.
   - Rust via `rustup-init.exe` (toolchain MSVC), depois `rustup toolchain install 1.98.0`.
   - Flutter 3.50.1 no PATH, depois `flutter --disable-analytics` e `flutter doctor`.
2. **Compile.** No "Developer PowerShell for VS 2022", na raiz do repositório:
   ```powershell
   cargo build -p everydesk-ffi --release --features ironrdp
   $env:EVERYDESK_FFI_DIR = "$PWD\target\release"
   cd apps\client; flutter pub get; flutter build windows --release
   ```
3. **Use:** a pasta `apps\client\build\windows\x64\runner\Release\` inteira é o app (`everydesk-client.exe`
   mais DLLs e `data\`).

No Windows, o app só tem a aba Acessar. Para ser acessado, o Windows usa o próprio RDP (§6.1).

O motor fica no IronRDP, que conecta em hosts Windows. Para hosts KDE, é preciso o FreeRDP 3.33 ou 3.34
via vcpkg, que ainda não está montado.

### 6.4 Windows sem o app (só no piloto, sem CP)

A Conexão de Área de Trabalho Remota do próprio Windows (`mstsc`) suporta NLA e o pipeline gráfico do
KRdp. Por isso ela conecta em host KDE no modo sem CP (§3.6). A privacidade é garantida no host, então
a tela física fica protegida do mesmo jeito.

O que se perde em relação ao app:
- a fixação de certificado;
- o estado de privacidade no cliente;
- o login corporativo do CP.

Para conectar:
1. No mstsc, informe o host e use o "Usuário NLA" e a senha de transporte do §3.5. Num endpoint com
   **Permitir entrar com a senha da conta** (§3.5), o mstsc, por padrão, não pede a senha e a conexão cai.
2. Na primeira conexão, compare a impressão SHA-1 que o mstsc mostra (Exibir certificado → Detalhes)
   com a do host:
   `openssl x509 -in ~/.local/share/everydesk/krdp/krdp.crt -noout -fingerprint -sha1`

## 7. Android, iOS e macOS

- **Android:** baixe o `everydesk-1.0.0.apk` no aparelho, abra-o e permita a instalação por essa origem.
  O app só acessa outros computadores. Quem tem um APK de teste (0.1.0) precisa desinstalá-lo antes, porque
  ele foi assinado com outra chave; os computadores salvos nele se perdem.
  Para gerar o APK, instale o Android SDK e o NDK, defina as variáveis da chave de assinatura e rode
  `packaging/local-build/android.sh`, que explica cada uma no cabeçalho.
- **iOS e macOS:** exigem um Mac com Xcode, ou um runner macOS na CI, e uma conta Apple Developer para
  assinar e notarizar.

## 8. Roteiro de testes

Os testes automáticos rodam na CI (`.github/workflows/ci.yml`). Para conferir uma instalação, siga o que
o §3.3 e o §5.2 mandam observar no computador acessado.

## 9. Laboratório físico e matriz de compatibilidade

O laboratório físico não libera modo, porque os modos já saem das sondas. Ele confirma com hardware real
que nada vaza para a tela física e registra na matriz o que falhar.

1. Monte o laboratório físico: host com Plasma Login Manager ou SDDM, monitor, placa de
   captura HDMI, caixas de som e RP2040 para o teclado e o mouse físicos.
2. Rode as PoCs de privacidade, integridade, input e áudio (50 ciclos) e guarde as
   evidências em `homologation/evidence/`.
3. Se algo falhar, registre na entrada da combinação em `homologation/matrix/matrix.toml`
   (`PRIVATE_EXISTING = "FAIL"`, ou `"PARTIAL"` para funcionamento parcial) e assine com série maior:
   `minisign -S -s ~/.minisign/everydesk-release.key -t "serial=2" -m homologation/matrix/matrix.toml`.
   `PASS` só documenta a evidência; nunca libera o que a sonda recusa.
4. Gere os pacotes de novo (§1.2), ou publique a matriz no canal (`matrix_channel_url` no `agent.toml`
   ou `[channel]` no CP), para os hosts receberem a matriz sem reinstalar.
5. Em produção corporativa, aplique a política corporativa nos hosts.

## 10. Chaves de produção e pipeline

| Chave | Para quê | Como gerar |
|---|---|---|
| Android (obrigatória) | assinar o APK; trocar a chave impede a atualização de quem já instalou | `keytool -genkeypair -storetype PKCS12 -alias everydesk -keyalg RSA -keysize 4096 -validity 10950` |
| GPG de empacotamento | assinar RPMs e os repositórios dnf/apt | `gpg --full-generate-key` |
| Authenticode (certificado de assinatura de código) | assinar o MSI e o app Windows | emitido pela CA homologada da empresa |
| cosign | assinar artefatos e SBOMs, sem o log público | `cosign generate-key-pair` |
| Assinatura do CP | tokens de conexão e políticas | no servidor: `everydesk-cp keygen --out /etc/everydesk-cp/cp_ed25519.pem` |
| minisign de release | matriz e manifesto do atualizador | já existe (`~/.minisign/everydesk-release.key`) |

O pipeline está em `.github/workflows/release.yml`. Uma tag `v1.0.0` compila os pacotes, publica a
release e atualiza o site de downloads (`site/`, no GitHub Pages). O disparo manual, sem tag, só compila.

Antes da primeira tag, no GitHub:
1. **Settings → Secrets and variables → Actions:** cadastre `EVERYDESK_ANDROID_KEYSTORE_BASE64` (o arquivo
   da chave em base64) e `EVERYDESK_ANDROID_KEYSTORE_PASSWORD`. As outras chaves são opcionais; o cabeçalho
   do `release.yml` diz o que cada uma liga.
2. **Settings → Pages → Source:** escolha **GitHub Actions**.

## 11. Desinstalar

- **Fedora:** `sudo dnf remove 'everydesk*'`. A remoção:
  - fecha os endpoints;
  - remove as regras de firewall do produto, o módulo SELinux e as linhas do gancho PAM;
  - restaura o `krdpserverrc` original.
- **KDE Neon:** `sudo apt purge 'everydesk*'`.
- **Windows:** "Adicionar ou remover programas", ou `msiexec /x EveryDesk-Agent-1.0.0-x64.msi /qn`.
- **CP:** veja o §2.8.

## 12. Problemas comuns

| Código | O que significa | O que fazer |
|---|---|---|
| `ED-MTX-001` | A matriz não tem assinatura válida: o agente a ignora e valem só as sondas. | Assine a matriz (§1.1) e gere os pacotes de novo. |
| `ED-PRIV-001` | O modo privado não está disponível neste host: o backend não tira a sessão da tela física (KRdp com GDM ou anterior ao 6.8, GRD, ou servidor próprio com GDM num host sem o KDE Plasma). | Use o servidor próprio na sessão do KDE Plasma (com Plasma Login, SDDM ou GDM) ou o KRdp 6.8+ com Plasma Login ou SDDM. O endpoint fechado não reabre sozinho: `sudo everydeskctl endpoints enable <id>`. |
| Conexão privada ao servidor próprio recusada logo depois da senha, com a tela física intacta | A sessão do titular não é do KDE Plasma (por exemplo, GNOME): fora do KWin, a sessão para de ser desenhada quando sai da tela física. O journal do servidor próprio diz "o modo privado só funciona na sessão do KDE Plasma". | Entre na sessão do KDE Plasma ou use um endpoint compartilhado. |
| `ED-POL-003` | Só em agentes anteriores à 0.1.0-14: modo laboratório ativo. | Atualize o host; a chave `lab_mode` passa a ser ignorada. |
| `ED-POL-*` com CP | A política do CP recusou o pedido (fora da concessão ou da janela, por exemplo). | Veja o motivo na Auditoria do console e confira a concessão e a política do host. |
| Host atualizado para a 0.1.0-14 ou posterior some do console | O CP é anterior à 0.1.0-14 e recusa o relatório do agente novo. | Atualize o CP; depois, os hosts. |
| `everydeskctl cp-status` mostra "Último erro: resposta sem assinatura amarrada ao pedido: atualize o CP antes dos agentes" | O host foi para a 0.1.0-17 antes do CP. Ele mantém a política em vigor e não aplica as mudanças do console; a linha "Política do CP" pode dizer "ainda não aplicada", mas vale a última que o CP mandou. | Atualize o CP; a política nova chega no heartbeat seguinte. |
| `ED-AUTH-003` | A conta não está liberada para o acesso remoto no computador acessado. No servidor próprio, a senha da conta ainda não foi confirmada lá (endpoint recém-criado, login automático ou senha trocada pelas configurações do sistema); no Windows, a conta não tem o direito de logon pela Área de Trabalho Remota. | No computador acessado, confirme a senha em Este computador › Status, com `everydeskctl account-password confirm`, ou bloqueie e desbloqueie a tela uma vez. No Windows, inclua a conta em "Usuários da Área de Trabalho Remota". |
| `ED-PORT-001` | A porta do endpoint já está com outro programa. Com o servidor próprio, o diagnóstico diz qual: `krdpserver` é a Área de trabalho remota do KDE. | Desligue o outro servidor RDP (no KDE, Configurações do sistema › Área de trabalho remota, ou `systemctl --user disable --now app-org.kde.krdpserver.service`; GRD ou xrdp), ou deixe cada um numa porta: no KRdp, **Porta de escuta** na mesma tela; no EveryDesk, remova o endpoint e crie de novo em outra porta. |
| `ED-PORT-004` | A zona libera a porta para todos e o bloqueio do agente não entrou. | Veja o erro do firewall em `sudo everydeskctl diagnose`. Em último caso, tire a porta da zona: `sudo firewall-cmd --remove-service=rdp --permanent && sudo firewall-cmd --reload`. |
| `ED-PORT-006` | Dois endpoints no mesmo servidor: o KRdp tem uma configuração por conta, e só o último endpoint criado escuta. O outro aparece como "não escuta" e o cliente recebe `ERRCONNECT_CONNECT_FAILED`. | Remova um dos dois: `sudo everydeskctl endpoints remove <id>`. Para privado e compartilhado na mesma conta, use o servidor próprio, que escuta nas duas portas. |
| `ED-POL-004` na auditoria do host | O acesso não assistido não está habilitado: a senha é aceita, mas o agente derruba a conexão. | Faça o §3.6 e confira com `sudo cat /var/lib/everydesk/unattended.toml`. |
| `ED-BKD-001` | O KRdp não está instalado. | `sudo dnf install krdp`. |
| `ED-CERT-001` / `ED-CERT-002` | O certificado mudou, ou a cadeia não é confiável. | Compare a impressão por outro canal e refixe; para o CP, instale a CA na máquina. |
| 403 "O console exige autenticação multifator" | O login no Keycloak foi sem OTP, ou a sessão do Keycloak é de antes do cadastro do OTP. | Clique em **Entrar novamente com MFA**. |
| `ED-PRIV-014` | O agente de sessão parou de responder. | `systemctl --user restart everydesk-session-agent`. |
| Depois de atualizar o pacote, o defeito corrigido continua no acesso remoto (por exemplo, o `journalctl --user -u app-org.everydesk.Rdpd` mostra "sem H.264" citando só o `libopenh264.so.8`) | Até a 0.1.0+28 (DEB) e a 0.1.0-23 (RPM), o servidor próprio seguia no binário antigo até o fim da sessão ou a mudança do endpoint. | Instale a 0.1.0+29, que o reinicia uma vez, ou rode `systemctl --user restart app-org.everydesk.Rdpd.service` num terminal da sessão do host. Pela própria conexão remota, ela cai; reconecte. |
| O app reaberto mostra o acesso não assistido desligado, sem titulares e sem redes, e depois de salvar os clientes caem em `ED-NET-001` | Até a 0.1.0+27 (DEB) e a 0.1.0-23 (RPM), o app só lia a configuração com uma autorização de administrador recente. Reaberto, mostrava um rascunho vazio, e salvar esse rascunho apagava do agente as redes e os titulares. | Instale a 0.1.0+28 (no Fedora, o próximo RPM). Se já salvou o rascunho, informe de novo as redes e os titulares e salve, ou rode `sudo everydeskctl unattended enable --uid "$(id -u)" --network <sua rede>`. |
| `ED-NET-001` no cliente | O host não respondeu: KRdp parado, firewall fechado para a sua rede ou host desligado. Num Neon com firewalld, a zona `public` deixa a porta fechada até você informar as redes de origem. | No host: `systemctl --user is-active app-org.kde.krdpserver.service` e `sudo firewall-cmd --list-rich-rules`. Se só aparecer a regra `reject` da porta, informe a sua rede com `--network` (§3.6); a linha "Firewall:" do `everydeskctl diagnose` mostra o motivo. |
| "chaveiro do titular indisponível" | A carteira do KDE está bloqueada ou não existe. | Abra a carteira na sessão do titular e repita o comando. |
| Tela preta no app; no host, `journalctl --user -u app-org.kde.krdpserver.service` mostra "No encoder could be created" | O KRdp não tem codificador de vídeo: sem aceleração por hardware, ele precisa do OpenH264, e está instalado o substituto vazio `noopenh264`. | `sudo dnf install openh264` (troca o substituto) e conecte de novo. |
| Tela preta no app e um aviso que some rápido na tela do host (até a 0.1.0-2) | O portal do KDE pedia confirmação a cada conexão, e o pedido ficava escondido atrás da tela de login. | Atualize: desde a 0.1.0-3 o agente grava a pré-autorização sozinho. Para conferir, na sessão do titular: `flatpak permission-show org.kde.krdpserver` deve mostrar `kde-authorized remote-desktop org.kde.krdpserver yes`. |
| `ED-PROTO-002` ao conectar num host com "entrar com a senha da conta" | O endpoint aceita só TLS (sem NLA) e o perfil não tem a opção. | Na tela do erro, clique em **Entrar com a senha da conta** (marca a opção e reconecta), ou edite a conexão e ligue **Entrar com a senha da conta do computador**. Pelo Control Plane, a opção vem do host: atualize CP e app (§2.7). |
| A faixa de acesso remoto não aparece na tela de login do Plasma Login | O aviso não foi gravado ou a faixa não subiu na sessão do greeter. | No host: `cat /run/everydesk/login-notice` (deve existir durante o acesso) e `sudo journalctl _SYSTEMD_USER_UNIT=everydesk-login-notice.service -b`. |
| Imagem borrada depois de redimensionar a janela do app, conectado a um host KDE (até a 0.1.0-3) | O KRdp cria a tela remota no tamanho do início da conexão e depois só escala o vídeo. | Atualize o app para a 0.1.0-4: ao redimensionar, ele reconecta no tamanho novo ("Ajustando a resolução…") em poucos segundos. |
| Tela preta com a roda girando no acesso compartilhado com host KDE; teclado chega, mouse não (até a 0.1.0-5) | A tela física do host tem largura ou altura ímpar (comum em VM que acompanha o tamanho da janela, ex. 1413×1002) e o KRdp manda o vídeo com 1 pixel a mais do que o quadro tem; o app descartava todo quadro. | Atualize o app que acessa para a 0.1.0-6. Até lá, deixe a tela do host num tamanho par (no VirtualBox, uma resolução fixa como 1920×1080). |
| mstsc com o servidor próprio: "Falha ao reconectar-se à sessão remota" (código 0x1108) logo depois do login (até a 0.1.0-19) | A tela remota não tem altura ou largura múltipla de 16 (no privado, ela nasce no tamanho da janela do mstsc; no compartilhado, é a tela física, comum em VM que acompanha a janela), e o mstsc recusa a superfície de vídeo. No Windows, o log `Microsoft-Windows-TerminalServices-RDPClient/Operational` mostra `GfxEventDecodingCreateSurfacePduFailed`. | Atualize o host para a 0.1.0-20. Até lá, use um tamanho múltiplo de 16, como 1280×800: na aba Exibição do mstsc para o privado, ou na resolução da tela do host para o compartilhado. |
| `Dependency failed for app-org.everydesk.Rdpd.service` no `journalctl --user` | O servidor próprio só sobe com a sessão gráfica do titular aberta (`Requisite=graphical-session.target`), e o comando rodou sem ela: por SSH ou terminal de texto depois de sair da sessão, ou com a sessão encerrada. | Entre na sessão KDE na tela do host: o agente de sessão sobe o servidor sozinho. Para conferir, `systemctl --user is-active graphical-session.target` responde `active`. |
| mstsc com o servidor próprio no modo privado: tela preta, sem erro (até a 0.1.0-20) | O servidor mandava um quadro pelo caminho antigo logo depois de negociar o canal de vídeo, e o mstsc ficava nele, mesmo recebendo o vídeo. O app EveryDesk mostra a tela normalmente. | Atualize o host para a 0.1.0-21 e reinicie o servidor próprio (`systemctl --user restart app-org.everydesk.Rdpd.service`). Até lá, use o modo compartilhado ou o app EveryDesk. |
| mstsc com o servidor próprio no modo privado: depois de aumentar ou maximizar a janela, teclado e mouse param, como numa sessão só de visualização (até a 0.1.0-21) | O portal do KDE não aceita a posição do mouse além do tamanho que a tela tinha no começo da conexão, e o servidor parava toda a entrada na primeira recusa. | Atualize o host para a 0.1.0-22 e reinicie o servidor próprio (`systemctl --user restart app-org.everydesk.Rdpd.service`, com a sessão gráfica aberta). Até lá, conecte com a janela já no tamanho final (ou em tela cheia) e não a aumente durante a sessão. |
| mstsc: "Sua sessão Serviços de Área de Trabalho Remota foi encerrada" (código 0x3, estendido 0x0) sem pedir senha, num host KDE com o servidor próprio | A Área de trabalho remota do KDE (KRdp) está ligada na porta do endpoint: o mstsc cai nela, que recusa a conta sem senha, e o servidor do EveryDesk não sobe (`journalctl --user -u app-org.everydesk.Rdpd` mostra "Address already in use"). Desde a 0.1.0-23, `everydeskctl diagnose` mostra o endpoint fora do ar, com `ED-PORT-001` e o `krdpserver`. | Desligue a Área de trabalho remota do KDE (Configurações do sistema › Área de trabalho remota, ou `systemctl --user disable --now app-org.kde.krdpserver.service`): em segundos, o servidor do EveryDesk pega a porta, e o mstsc passa a pedir a senha. Para manter os dois, ponha o KRdp em outra porta na mesma tela (**Porta de escuta**, por exemplo 3390) e conecte nele com `<host>:3390`. |
| KDE Neon: o `everydesk-agentd` não sobe nem reiniciando, com "sem acesso ao systemd-logind" e "Permission denied (os error 13)" no `journalctl -u everydesk-agentd` | Até a 0.1.0+23, o perfil AppArmor do agente negava o socket do D-Bus do sistema: a unit roda isolada, e o AppArmor via o socket como caminho desconectado. | Instale a 0.1.0+25. Para liberar antes, ponha o perfil em modo de reclamação, que só registra: `sudo apparmor_parser -r -C /etc/apparmor.d/usr.libexec.everydesk.everydesk-agentd && sudo systemctl restart everydesk-agentd`. A instalação do pacote recarrega o perfil no modo normal. Na 0.1.0+24, o agente sobe, mas o journal mostra negações de `/etc/systemd/logind.conf` a cada minuto e de `cpu.max` na partida: são inofensivas, e a 0.1.0+25 as libera. |
| KDE Neon: no mstsc, a tela fica preta ao redimensionar a janela no modo privado, até a conexão cair; o app não tem o problema | Até a 0.1.0+25, sem H.264 (o caso do Neon até a 0.1.0+26), cada redimensionamento reativa a conexão, e o servidor adotava o tamanho que o mstsc confirmava, diferente do monitor virtual: a reativação se repetia sem fim (`journalctl --user -u app-org.everydesk.Rdpd` com centenas de "tela redimensionada" seguidas). | Instale a 0.1.0+26. Antes dela, deixe a janela do mstsc no tamanho em que conectou, ou escolha o tamanho na aba **Exibição** antes de conectar. |
| KDE Neon: a tela remota fica menos nítida que num host Fedora, e o `journalctl --user -u app-org.everydesk.Rdpd` mostra "sem H.264; a tela vai em RemoteFX" | Até a 0.1.0+26, o servidor próprio só usava o `libopenh264.so.8`, que o Ubuntu 24.04 não tem. Da 0.1.0+27 em diante, falta o pacote `libopenh264-7` (universe desligado ou instalação com `--no-install-recommends`). | Instale a 0.1.0+27 e, se faltar, o pacote: `sudo apt install libopenh264-7`. Não é preciso reiniciar nada: o servidor confere a biblioteca a cada conexão, e o log passa a mostrar "tela em H.264 pelo canal gráfico" com `library=libopenh264.so.7`. |
| Alerta do SELinux sobre o `everydesk-agent` com `gnome-remote-desktop-daemon`, `/proc/irq` ou `/proc/pressure` (até a 0.1.0-3) | A sonda do agente consultava o binário do GRD sem regra na política e entrava em pastas de `/proc` que não são processos. Nada deixava de funcionar. | Atualize para a 0.1.0-4. |
| GDM como gerenciador de login | O modo privado não está disponível. | Use o Plasma Login Manager (padrão do Fedora 44 KDE) ou o SDDM. |

## 13. Limitações conhecidas do piloto

- **Reinício do agente pelo watchdog:** na VM, o agente travou uma vez e o systemd o reiniciou em 15 s.
  A sessão continuou bloqueada, e o estado foi restaurado do disco. As chamadas ao logind e a
  emissão de sinais agora têm prazo, e o log diz qual chamada estourou. Se acontecer, guarde a saída de
  `sudo journalctl -u everydesk-agentd -b`.
- **Duas conexões TCP ao mesmo tempo no KRdp:** o agente não consegue saber qual delas autenticou e
  recusa as duas. A tela física volta à sessão, ou a sessão é bloqueada de novo, e o KRdp do titular
  para por uns 20 s. Uma conexão TCP aberta por qualquer máquina durante o login, ou parada na porta,
  também causa a recusa.
- **Recusa derruba o servidor KRdp por uns 20 s:** quando o agente recusa uma conexão, o KRdp inteiro é
  parado e religado. Desde a 0.1.0-17, só o do titular dono da conexão.
- **Cliente do KDE Neon:** usa o IronRDP e não conecta no KRdp (§4).
- **Windows:** o app do Windows só tem a aba Acessar, porque o Windows é acessado pelo próprio RDP
  (§6.1), e ainda não foi compilado (§6.3).
- **Não validado em VM nem em máquina real:** o app no Windows, no iOS e no macOS (§6.3 e §7), o gnome-remote-desktop e o AD com Samba.
