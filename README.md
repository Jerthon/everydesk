# EveryDesk

[![CI](https://github.com/Jerthon/everydesk/actions/workflows/ci.yml/badge.svg)](https://github.com/Jerthon/everydesk/actions/workflows/ci.yml)

Acesse seus computadores e servidores com segurança, do celular ou de outro computador. O EveryDesk abre a
tela, o terminal e os arquivos por uma conexão criptografada e direta, sem conta e sem servidor nosso no meio.

[![Um celular ligado por um cabo protegido a um notebook Linux, um computador Windows e um servidor](site/static/capa.png)](https://jerthon.github.io/everydesk/)

**[Site e downloads](https://jerthon.github.io/everydesk/)** | **[Todas as versões](https://github.com/Jerthon/everydesk/releases)** | **[Passo a passo completo](docs/passo-a-passo-piloto.md)**

## O que dá para acessar

| Aparelho acessado | O que você abre | O que ele precisa ter |
|---|---|---|
| Linux com KDE Plasma 6.8 ou mais novo | A sessão que já está aberta, com seus programas e documentos | EveryDesk instalado |
| Windows 10 e 11 Pro | A área de trabalho, com a conta do Windows | Área de Trabalho Remota ligada |
| Servidor, NAS ou outro aparelho com SSH | Terminal e arquivos por SFTP | SSH ligado |

No Linux, você escolhe o que aparece no monitor durante o acesso:
- **Sessão privada:** o monitor mostra só a tela de login. Ao desconectar, a sessão fica bloqueada.
- **Sessão compartilhada:** o monitor acompanha tudo, para ajudar alguém ou apresentar algo.

## Instalar

Baixe o arquivo na [última versão](https://github.com/Jerthon/everydesk/releases/latest):

| Sistema | Arquivo | Como instalar |
|---|---|---|
| Fedora 44 | `everydesk-<versão>-1.fc44.x86_64.rpm` | `sudo dnf install ./everydesk-*.rpm` |
| Ubuntu 24.04 e KDE Neon | `everydesk_<versão>_amd64.deb` | `sudo apt install ./everydesk_*.deb` |
| Android 10 ou mais novo | `everydesk-<versão>.apk` | Abra o arquivo no celular e permita a instalação |

O mesmo pacote do Linux serve para acessar e para ser acessado. Para conferir os arquivos baixados, ponha o
`SHA256SUMS` na mesma pasta e rode `sha256sum -c SHA256SUMS --ignore-missing`.

A versão também traz dois itens opcionais: um agente de diagnóstico para Windows (`.msi`) e o Control Plane, um
servidor que a empresa instala para ter login corporativo, autorização por computador e auditoria.

## Primeira conexão

1. **No computador Linux que será acessado:** abra **Este computador**, crie um endpoint em **Sessões** e escolha em
   **Autorizações** quem pode entrar e de quais redes.
2. **No celular ou no outro computador:** toque em **Nova conexão** e informe o endereço na rede local ou na VPN.
3. **Confira e entre:** compare a impressão digital do certificado com a do computador, confirme e entre com seu
   usuário e sua senha.

## Recursos

Dependem do aparelho **a partir do qual** você acessa:

| Recurso | Fedora | Android | Ubuntu e KDE Neon |
|---|---|---|---|
| Tela, teclado e mouse | Sim | Sim, com gestos | Sim |
| Som do computador | Sim | Sim | Ainda não |
| Seu microfone | Sim | Sim | Ainda não |
| Copiar e colar texto | Sim | Ainda não | Ainda não |
| Sua câmera | Sim | Ainda não | Ainda não |
| Terminal SSH e arquivos por SFTP | Sim | Sim | Sim |

Ainda não há app para acessar a partir do Windows, do iOS ou do macOS. As outras restrições estão em
[Limitações conhecidas](docs/passo-a-passo-piloto.md#13-limitações-conhecidas-do-piloto).

## Segurança

- **Conexão direta:** a tela vai de um aparelho ao outro pela sua rede, VPN ou RD Gateway. O app não envia
  estatísticas de uso.
- **Identidade conferida:** o app guarda o certificado ou a chave SSH de cada aparelho e recusa a conexão se eles
  mudarem.
- **Porta fechada por padrão:** o computador só aceita conexões depois que você libera, e só das redes escolhidas.
  Com o firewalld, quem está fora delas nem chega à porta.
- **Senhas no cofre do sistema:** só são guardadas se você permitir.

Encontrou uma vulnerabilidade? Não publique os detalhes numa issue: abra uma só pedindo um contato privado.

## Compilar

É preciso ter o [rustup](https://rustup.rs), que instala a versão do Rust fixada em `rust-toolchain.toml`. O
motor padrão exige o FreeRDP 3.33 ou 3.34, que o Fedora 44 já traz:

```bash
sudo dnf install gcc gcc-c++ clang clang-devel pkgconf-pkg-config freerdp-devel dbus-devel sqlite-devel dbus-daemon
cargo test --workspace --locked
```

O servidor RDP próprio é um workspace separado, em `crates/everydesk-rdpd`, e precisa também do `pipewire-devel`.
Para o app, instale o Flutter na versão indicada em [ci.yml](.github/workflows/ci.yml), o `cmake`, o `ninja-build` e
o `gtk3-devel`:

```bash
cd apps/client
flutter pub get
flutter run -d linux
```

Os pacotes saem em `dist/<versão>/` e são compilados em contêineres com o podman; o APK usa o SDK e o NDK do
Android instalados na sua máquina:

```bash
packaging/local-build/rpm.sh
packaging/local-build/deb.sh
packaging/local-build/android.sh
```

## Onde fica cada coisa

| Pasta | Conteúdo |
|---|---|
| `apps/client` | App em Flutter: as abas Acessar e Este computador |
| `crates/everydesk-client-core`, `everydesk-rdp`, `everydesk-ssh` | Núcleo do cliente: conexões, RDP, SSH e SFTP |
| `crates/everydesk-agentd`, `everydesk-session-agent`, `everydesk-rdpd` | Lado acessado no Linux: agentes e servidor RDP próprio |
| `crates/everydesk-cp` | Control Plane |
| `packaging` | Pacotes, SELinux, AppArmor, PAM e imagem do servidor |
| `lab`, `homologation` | Testes de laboratório e matriz de compatibilidade |
| `site` | Página do GitHub Pages |
| `docs` | Passo a passo e decisões de arquitetura |

## Contribuir

Relate problemas e sugestões nas [issues](https://github.com/Jerthon/everydesk/issues), com a versão do EveryDesk, os
dois sistemas envolvidos e o código do erro (`ED-…`), se houver. Tire da mensagem senhas, endereços e nomes de
usuário. Antes de abrir um pull request, rode `cargo fmt --all --check`, `cargo clippy --workspace --all-targets` e
os testes.

## Licença

[Apache 2.0](LICENSE). As cópias de bibliotecas em `third_party/` e `crates/everydesk-rdpd/third_party/` seguem as
licenças de cada pasta. A versão 1.0.0 foi publicada sob a licença MIT.
