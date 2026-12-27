//! Cliente EveryDesk sem interface gráfica: perfis, cofre, fixação de certificado e conexão com
//! captura de tela, para a suíte de interoperabilidade do laboratório (T-160).

use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, bail};
use async_trait::async_trait;
use clap::{Args, Parser, Subcommand, ValueEnum};
use everydesk_client_core::everydesk_rdp::{self, CertTarget};
use everydesk_client_core::{
    ClientEvent, ConnectOptions, ConnectionManager, CredentialRequest, CredentialVault,
    KeyringVault, MemoryVault, MicPermission, Namespace, PinRequest, ProfileRepository,
    PromptedCredential, RouteReason, StageStatus, UserPrompt, VaultKey, encode_png,
};
use everydesk_core::ReasonCode;
use everydesk_core::cert::{CertPolicy, normalize_fingerprint};
use everydesk_core::policy::PolicyProfile;
use everydesk_core::profile::{
    AudioOutput, ConnectionProfile, GatewayConfig, GatewayTransport, NetworkProfile,
    RoutePreference,
};
use everydesk_core::{Identity, SessionMode};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

const EXIT_CONNECT_FAILED: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_TIMEOUT: u8 = 3;

#[derive(Debug, Parser)]
#[command(
    name = "everydesk-cli",
    version,
    about = "Cliente EveryDesk sem interface gráfica"
)]
struct Cli {
    /// Diretório de perfis e ajustes (padrão: diretório de configuração do usuário).
    #[arg(long, global = true, env = "EVERYDESK_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Não toca no cofre do sistema: credenciais só em memória, via prompt ou stdin.
    #[arg(long, global = true)]
    no_vault: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Cadastro de perfis de conexão.
    #[command(subcommand)]
    Profile(ProfileCommand),
    /// Fixação explícita de certificado.
    #[command(subcommand)]
    Cert(CertCommand),
    /// Credenciais no cofre do sistema (host e gateway separados).
    #[command(subcommand)]
    Credentials(CredentialsCommand),
    /// Ajustes do cliente (política, redes internas).
    #[command(subcommand)]
    Settings(SettingsCommand),
    /// Conecta a um perfil.
    Connect(ConnectArgs),
    /// Control Plane corporativo: registro, login e conexão autorizada.
    #[command(subcommand)]
    Cp(CpCommand),
    /// Status do host direto pela LAN, sem CP (T-507; o host precisa do everydesk-lan pareado).
    #[command(subcommand)]
    Lan(LanCommand),
}

#[derive(Debug, Subcommand)]
enum LanCommand {
    /// Impressão do certificado deste cliente, para o administrador colar em `paired` no host.
    Identity,
    /// Estado de privacidade dos endpoints do host.
    Status {
        /// Endereço `host:porta` da API LAN.
        #[arg(long)]
        host: String,
        /// Impressão do certificado do host (`everydesk-lan fingerprint`).
        #[arg(long)]
        pin: String,
    },
    /// Pede ao titular, pelo painel, para exibir a sessão na tela física.
    Share {
        #[arg(long)]
        host: String,
        #[arg(long)]
        pin: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long, default_value = "view_only")]
        scope: String,
        #[arg(long, default_value_t = 15)]
        minutes: u32,
    },
}

#[derive(Debug, Subcommand)]
enum CpCommand {
    /// Registra este dispositivo; o token de uso único vem da entrada padrão.
    Enroll {
        #[arg(long)]
        url: String,
        /// Nome do dispositivo exibido no console.
        #[arg(long)]
        name: Option<String>,
    },
    /// Login no provedor de identidade por código de dispositivo (abra o endereço e digite o código).
    Login,
    /// Esquece o login deste dispositivo.
    Logout,
    /// Hosts e endpoints liberados para você.
    Hosts,
    /// Pede autorização ao CP e conecta com o certificado pré-fixado por ele.
    Connect {
        /// Nome do host (como em `cp hosts`) ou id do dispositivo.
        host: String,
        /// Endpoint pelo id local; padrão: o primeiro do host.
        #[arg(long)]
        endpoint: Option<String>,
        /// Modo entre os do endpoint; padrão: o padrão dele.
        #[arg(long)]
        mode: Option<SessionMode>,
        #[arg(long)]
        engine: Option<String>,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        save_credentials: bool,
        #[arg(long, default_value_t = 60)]
        timeout: u64,
    },
    /// Estado de privacidade de uma sessão.
    Status { session: uuid::Uuid },
    /// Pede para exibir a sessão na tela física; a confirmação final é do titular, no host.
    Share {
        session: uuid::Uuid,
        #[arg(long, default_value = "view_only")]
        scope: String,
        #[arg(long, default_value_t = 15)]
        minutes: u32,
    },
    /// Encerra o compartilhamento.
    Unshare { session: uuid::Uuid },
}

#[derive(Debug, Subcommand)]
enum ProfileCommand {
    Add(AddArgs),
    List {
        #[arg(long)]
        json: bool,
    },
    /// Exporta o perfil em JSON (sem segredos).
    Show {
        profile: String,
    },
    /// Remove o perfil e suas credenciais do cofre.
    Rm {
        profile: String,
    },
}

#[derive(Debug, Args)]
struct AddArgs {
    name: String,
    host: String,
    #[arg(long, default_value_t = ConnectionProfile::DEFAULT_RDP_PORT)]
    port: u16,
    /// Conta no computador remoto, como digitada (usuario, DOMINIO\usuario, usuario@dominio).
    #[arg(long)]
    user: Option<String>,
    /// Repetido, os modos que o endpoint oferece: o app pergunta qual ao conectar. O padrão é o primeiro na
    /// ordem PRIVATE_EXISTING, SHARED_ASSISTANCE, ...
    #[arg(long = "mode", default_value = "AUTO")]
    modes: Vec<SessionMode>,
    /// RD Gateway como host[:porta].
    #[arg(long)]
    gateway: Option<String>,
    /// Conta do gateway, separada da conta do host.
    #[arg(long)]
    gateway_user: Option<String>,
    #[arg(long, value_enum, default_value_t = TransportArg::Auto)]
    gateway_transport: TransportArg,
    /// Usa a credencial do host também no gateway (desligado por padrão).
    #[arg(long)]
    gateway_reuse_host_credentials: bool,
    /// Padrão: gateway-always com gateway configurado, never sem.
    #[arg(long, value_enum)]
    route: Option<RouteArg>,
    #[arg(long, value_enum, default_value_t = NetworkArg::Auto)]
    network: NetworkArg,
    #[arg(long)]
    width: Option<u32>,
    #[arg(long)]
    height: Option<u32>,
    #[arg(long, default_value_t = 100)]
    scale: u16,
    /// Host que autentica pela senha da conta (endpoint KRdp com `--system-login`): aceita TLS sem NLA.
    #[arg(long)]
    system_login: bool,
    #[arg(long, value_enum, default_value_t = AudioArg::Local)]
    audio: AudioArg,
    #[arg(long)]
    mic: bool,
    #[arg(long)]
    no_clipboard: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TransportArg {
    Auto,
    Http,
    Websocket,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RouteArg {
    GatewayAlways,
    ExternalOnly,
    Never,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum NetworkArg {
    Auto,
    CrispText,
    DataSaver,
    SmoothVideo,
    LowLatency,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum AudioArg {
    Local,
    Remote,
    Off,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PolicyArg {
    Personal,
    Corporate,
}

#[derive(Debug, Subcommand)]
enum CertCommand {
    /// Fixa a impressão SHA-256 conferida fora de banda (ex.: `everydeskctl cert show` no host).
    Pin {
        profile: String,
        sha256: String,
        #[arg(long)]
        gateway: bool,
        /// Troca uma fixação existente diferente (certificado trocado e conferido fora de banda).
        #[arg(long)]
        replace: bool,
    },
}

#[derive(Debug, Subcommand)]
enum CredentialsCommand {
    /// Grava a senha no cofre; lida do terminal sem eco ou da primeira linha da entrada padrão.
    Set {
        profile: String,
        #[arg(long)]
        gateway: bool,
        #[arg(long)]
        password_stdin: bool,
    },
    Rm {
        profile: String,
        #[arg(long)]
        gateway: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SettingsCommand {
    Show,
    Set(SettingsArgs),
}

#[derive(Debug, Args)]
struct SettingsArgs {
    #[arg(long, value_enum)]
    policy: Option<PolicyArg>,
    /// Rede interna (CIDR) para a rota external-only; pode repetir.
    #[arg(long)]
    internal_net: Vec<ipnet::IpNet>,
    #[arg(long)]
    clear_internal_nets: bool,
    /// Prefixo de interface VPN; pode repetir e substitui a lista atual.
    #[arg(long)]
    vpn_prefix: Vec<String>,
    #[arg(long)]
    auto_reconnect: Option<bool>,
    #[arg(long)]
    client_name: Option<String>,
}

#[derive(Debug, Args)]
struct ConnectArgs {
    profile: String,
    /// Grava a tela em PNG depois de `--frames` quadros e desconecta.
    #[arg(long)]
    screenshot: Option<PathBuf>,
    /// Quadros a esperar antes da captura (ou de desconectar, sem `--screenshot`).
    #[arg(long)]
    frames: Option<u64>,
    /// Limite para conectar e receber os quadros, em segundos.
    #[arg(long, default_value_t = 60)]
    timeout: u64,
    /// Senha do host na primeira linha da entrada padrão.
    #[arg(long)]
    password_stdin: bool,
    /// Senha do gateway na linha seguinte da entrada padrão.
    #[arg(long)]
    gateway_password_stdin: bool,
    /// Grava no cofre as senhas digitadas.
    #[arg(long)]
    save_credentials: bool,
    /// Eventos em JSON (uma linha por evento) na saída padrão.
    #[arg(long)]
    json: bool,
    /// Motor RDP (`freerdp` ou `ironrdp`); padrão: o preferido entre os compilados.
    #[arg(long)]
    engine: Option<String>,
    /// Tamanhos de janela (LxA) aplicados em sequência depois do 1º quadro, 6 s entre eles, como o app faz ao
    /// redimensionar; `--frames` passa a contar a partir do último.
    #[arg(long, value_delimiter = ',')]
    resize: Vec<String>,
    /// Modo entre os do perfil; padrão: o padrão dele.
    #[arg(long)]
    mode: Option<SessionMode>,
}

#[tokio::main]
async fn main() -> ExitCode {
    init_logging();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("erro: {error:#}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Dependências de protocolo registram PDUs em debug/trace, inclusive o nome da conta e o som; por
/// isso nunca passam de `warn`, qualquer que seja `EVERYDESK_LOG`.
fn init_logging() {
    use tracing_subscriber::EnvFilter;
    let base = EnvFilter::try_from_env("EVERYDESK_LOG").unwrap_or_else(|_| EnvFilter::new("warn"));
    let filter = [
        "ironrdp_connector",
        "ironrdp_session",
        "ironrdp_async",
        "ironrdp_tokio",
        "ironrdp_pdu",
        "ironrdp_acceptor",
        "ironrdp_rdpsnd",
        "ironrdp_rdpeai",
        "sspi",
    ]
    .into_iter()
    .fold(base, |filter, target| {
        match format!("{target}=warn").parse() {
            Ok(directive) => filter.add_directive(directive),
            Err(_) => filter,
        }
    });
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

async fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    let repo = Arc::new(match &cli.config_dir {
        Some(dir) => ProfileRepository::open(dir),
        None => ProfileRepository::open_default(),
    }?);
    let vault: Arc<dyn CredentialVault> = if cli.no_vault {
        Arc::new(MemoryVault::new())
    } else {
        Arc::new(KeyringVault)
    };
    match cli.command {
        Command::Profile(command) => profile_command(&repo, vault.as_ref(), cli.no_vault, command),
        Command::Cert(CertCommand::Pin {
            profile,
            sha256,
            gateway,
            replace,
        }) => pin_certificate(&repo, &profile, &sha256, gateway, replace),
        Command::Credentials(command) => {
            credentials_command(&repo, vault.as_ref(), cli.no_vault, command)
        }
        Command::Settings(command) => settings_command(&repo, command),
        Command::Connect(args) => connect(repo, vault, args).await,
        Command::Cp(command) => cp_command(repo, vault, command).await,
        Command::Lan(command) => lan_command(&repo, vault.as_ref(), command).await,
    }
}

async fn lan_command(
    repo: &ProfileRepository,
    vault: &dyn CredentialVault,
    command: LanCommand,
) -> anyhow::Result<ExitCode> {
    use everydesk_client_core::lan::{LanClient, LanIdentity};
    let identity = LanIdentity::load_or_create(repo.root(), vault)?;
    match command {
        LanCommand::Identity => println!("{}", identity.fingerprint()?),
        LanCommand::Status { host, pin } => {
            for ep in LanClient::new(&identity, &host, &pin)?.status().await? {
                println!("{}: {} ({})", ep.endpoint, ep.privacy_state, ep.handoff);
            }
        }
        LanCommand::Share {
            host,
            pin,
            endpoint,
            scope,
            minutes,
        } => {
            LanClient::new(&identity, &host, &pin)?
                .request_share(&endpoint, &scope, minutes)
                .await?;
            println!("Aviso enviado; o titular confirma com a senha na sessão remota.");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cp_client(
    repo: &ProfileRepository,
    vault: Arc<dyn CredentialVault>,
) -> anyhow::Result<everydesk_client_core::cp::CpClient> {
    everydesk_client_core::cp::CpClient::load(repo.root(), vault)?.ok_or_else(|| {
        anyhow::anyhow!("dispositivo não registrado: rode `everydesk-cli cp enroll --url <CP>`")
    })
}

async fn cp_command(
    repo: Arc<ProfileRepository>,
    vault: Arc<dyn CredentialVault>,
    command: CpCommand,
) -> anyhow::Result<ExitCode> {
    use everydesk_client_core::cp::{CpClient, profile_from};
    match command {
        CpCommand::Enroll { url, name } => {
            // Lido direto num buffer que é zerado ao sair: o token é de uso único, mas vale até o uso.
            let mut token = Zeroizing::new(String::new());
            std::io::stdin().read_line(&mut token)?;
            let client =
                CpClient::enroll(repo.root(), vault, &url, token.trim(), name.as_deref()).await?;
            println!("Dispositivo registrado: {}", client.device_id());
        }
        CpCommand::Login => {
            let client = cp_client(&repo, vault)?;
            let login = client.start_login().await?;
            println!(
                "Abra {} e digite o código {}",
                login.verification_uri, login.user_code
            );
            client.finish_login(&login).await?;
            println!("Login concluído.");
        }
        CpCommand::Logout => {
            cp_client(&repo, vault)?.logout().await?;
            println!("Login encerrado neste dispositivo.");
        }
        CpCommand::Hosts => {
            for host in cp_client(&repo, vault)?.hosts().await? {
                println!(
                    "{} ({}) {}",
                    host.hostname.as_deref().unwrap_or("sem nome"),
                    host.host_device_id,
                    if host.online { "online" } else { "offline" }
                );
                for ep in &host.endpoints {
                    println!(
                        "  {} {}:{} {}",
                        ep.local_id,
                        ep.address,
                        ep.port,
                        ep.allowed_modes.join(",")
                    );
                }
            }
        }
        CpCommand::Status { session } => {
            let view = cp_client(&repo, vault)?.session(session).await?;
            println!(
                "{} — {}",
                view.result,
                view.privacy_state.as_deref().unwrap_or("sem estado")
            );
        }
        CpCommand::Share {
            session,
            scope,
            minutes,
        } => {
            let resp = cp_client(&repo, vault)?
                .share(session, &scope, minutes)
                .await?;
            println!(
                "Pedido enviado ({}); confirme com sua senha na sessão remota.",
                resp.status
            );
        }
        CpCommand::Unshare { session } => {
            cp_client(&repo, vault)?.stop_share(session).await?;
            println!("Compartilhamento encerrado.");
        }
        CpCommand::Connect {
            host,
            endpoint,
            mode,
            engine,
            password_stdin,
            save_credentials,
            timeout,
        } => {
            let client = Arc::new(cp_client(&repo, vault.clone())?);
            let hosts = client.hosts().await?;
            let target = hosts
                .iter()
                .find(|h| {
                    h.hostname.as_deref() == Some(host.as_str())
                        || h.host_device_id.to_string() == host
                })
                .ok_or_else(|| anyhow::anyhow!("host não liberado para você: {host}"))?;
            let ep = match &endpoint {
                Some(id) => target.endpoints.iter().find(|e| &e.local_id == id),
                None => target.endpoints.first(),
            }
            .ok_or_else(|| anyhow::anyhow!("endpoint inexistente"))?;
            let auth = client.authorize(target.host_device_id, ep.id, mode).await?;
            let name = format!(
                "cp/{}/{}",
                target.hostname.as_deref().unwrap_or("host"),
                ep.local_id
            );
            let (mut profile, gateway_pin) = profile_from(&auth, &name)?;
            // Reaproveita o perfil anterior (conta do host) e só renova alvo, pin e gateway do CP.
            // O destino é o par do CP: hostname e id do endpoint são anunciados pelo próprio host.
            if let Some(existing) = repo.cp_profile(target.host_device_id, ep.id)? {
                profile.id = existing.id;
                profile.host_account = existing.host_account;
                if let (Some(gw), Some(old)) = (profile.gateway.as_mut(), existing.gateway) {
                    gw.account = old.account;
                }
            }
            repo.save(&profile)?;
            repo.set_cp_profile(target.host_device_id, ep.id, profile.id)?;
            if let Some(pin) = gateway_pin {
                repo.set_gateway_pin(profile.id, &pin)?;
            }
            eprintln!("Sessão autorizada pelo CP: {}", auth.session_id);
            let watcher = {
                let client = client.clone();
                let session = auth.session_id;
                tokio::spawn(async move {
                    let mut last = None;
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        if let Ok(view) = client.session(session).await
                            && view.privacy_state != last
                        {
                            eprintln!(
                                "Privacidade: {}",
                                view.privacy_state.as_deref().unwrap_or("desconhecida")
                            );
                            last = view.privacy_state;
                        }
                    }
                })
            };
            let result = connect(
                repo,
                vault,
                ConnectArgs {
                    profile: profile.id.to_string(),
                    screenshot: None,
                    frames: None,
                    timeout,
                    password_stdin,
                    gateway_password_stdin: false,
                    save_credentials,
                    json: false,
                    engine,
                    resize: Vec::new(),
                    mode,
                },
            )
            .await;
            watcher.abort();
            return result;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn profile_command(
    repo: &ProfileRepository,
    vault: &dyn CredentialVault,
    no_vault: bool,
    command: ProfileCommand,
) -> anyhow::Result<ExitCode> {
    match command {
        ProfileCommand::Add(args) => {
            let profile = build_profile(args)?;
            repo.save(&profile)?;
            println!("{}", profile.id);
        }
        ProfileCommand::List { json } => {
            let profiles = repo.list()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&profiles)?);
            } else {
                for p in profiles {
                    let gateway = p
                        .gateway
                        .as_ref()
                        .map_or_else(String::new, |g| format!("  via {}:{}", g.host, g.port));
                    println!(
                        "{}  {}  {}:{}  {:?}{gateway}",
                        p.id, p.name, p.target.host, p.target.port, p.route
                    );
                }
            }
        }
        ProfileCommand::Show { profile } => {
            let id = repo.find(&profile)?.id;
            println!("{}", repo.export_json(id)?);
        }
        ProfileCommand::Rm { profile } => {
            let id = repo.find(&profile)?.id;
            repo.remove(id)?;
            if !no_vault {
                for key in [VaultKey::host(id), VaultKey::gateway(id)] {
                    if let Err(e) = vault.delete(key) {
                        eprintln!("aviso: credencial {key} não removida do cofre: {e}");
                    }
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn build_profile(args: AddArgs) -> anyhow::Result<ConnectionProfile> {
    let mut profile = ConnectionProfile::new(args.name, args.host);
    profile.target.port = args.port;
    let mut modes = args.modes;
    modes.sort();
    modes.dedup();
    profile.target.extra_modes = modes.split_off(1);
    profile.target.mode = modes[0];
    profile.host_account = args
        .user
        .as_deref()
        .map(Identity::parse)
        .transpose()
        .context("conta do host")?;
    if let Some(gateway) = args.gateway {
        let (host, port) = split_host_port(&gateway, ConnectionProfile::DEFAULT_GATEWAY_PORT)?;
        profile.gateway = Some(GatewayConfig {
            host,
            port,
            transport: match args.gateway_transport {
                TransportArg::Auto => GatewayTransport::Auto,
                TransportArg::Http => GatewayTransport::Http,
                TransportArg::Websocket => GatewayTransport::Websocket,
            },
            account: args
                .gateway_user
                .as_deref()
                .map(Identity::parse)
                .transpose()
                .context("conta do gateway")?,
        });
    } else if args.gateway_user.is_some() {
        bail!("--gateway-user exige --gateway");
    }
    profile.gateway_reuse_host_credentials = args.gateway_reuse_host_credentials;
    profile.route = match args.route {
        Some(RouteArg::GatewayAlways) => RoutePreference::GatewayAlways,
        Some(RouteArg::ExternalOnly) => RoutePreference::ExternalOnly,
        Some(RouteArg::Never) => RoutePreference::Never,
        None if profile.gateway.is_some() => RoutePreference::GatewayAlways,
        None => RoutePreference::Never,
    };
    profile.network_profile = match args.network {
        NetworkArg::Auto => NetworkProfile::Auto,
        NetworkArg::CrispText => NetworkProfile::CrispText,
        NetworkArg::DataSaver => NetworkProfile::DataSaver,
        NetworkArg::SmoothVideo => NetworkProfile::SmoothVideo,
        NetworkArg::LowLatency => NetworkProfile::LowLatency,
    };
    profile.display.width = args.width;
    profile.display.height = args.height;
    profile.display.scale_percent = args.scale;
    profile.system_login = args.system_login;
    profile.audio.output = match args.audio {
        AudioArg::Local => AudioOutput::Local,
        AudioArg::Remote => AudioOutput::Remote,
        AudioArg::Off => AudioOutput::Off,
    };
    profile.audio.microphone = args.mic;
    if args.no_clipboard {
        profile.clipboard.client_to_host = false;
        profile.clipboard.host_to_client = false;
    }
    profile.validate()?;
    Ok(profile)
}

/// `host`, `host:porta` ou `[ipv6]:porta`; IPv6 sem colchetes é tratado como host sem porta.
fn split_host_port(value: &str, default_port: u16) -> anyhow::Result<(String, u16)> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').context("IPv6 sem ']'")?;
        let port = match tail.strip_prefix(':') {
            Some(port) => port.parse().context("porta do gateway")?,
            None if tail.is_empty() => default_port,
            None => bail!("endereço do gateway malformado"),
        };
        return Ok((format!("[{host}]"), port));
    }
    match value.split_once(':') {
        Some((host, port)) if !port.contains(':') => {
            Ok((host.to_owned(), port.parse().context("porta do gateway")?))
        }
        _ => Ok((value.to_owned(), default_port)),
    }
}

fn pin_certificate(
    repo: &ProfileRepository,
    profile: &str,
    sha256: &str,
    gateway: bool,
    replace: bool,
) -> anyhow::Result<ExitCode> {
    let settings = repo.load_settings()?;
    if !settings.manual_pin_allowed() {
        let code = ReasonCode::PinForbidden;
        eprintln!("{}: {}", code.code(), code.message());
        return Ok(ExitCode::from(EXIT_USAGE));
    }
    let fingerprint = normalize_fingerprint(sha256);
    if fingerprint.len() != 64 {
        bail!("impressão SHA-256 deve ter 64 dígitos hexadecimais");
    }
    let mut profile = repo.find(profile)?;
    let current = if gateway {
        repo.gateway_pin(profile.id)?
    } else {
        match &profile.cert_policy {
            CertPolicy::Pinned { sha256 } => Some(sha256.clone()),
            _ => None,
        }
    };
    // Trocar a fixação é aceitar outro servidor: exige intenção explícita, como no bloqueio ED-CERT-001.
    if let Some(old) = current.filter(|old| *old != fingerprint)
        && !replace
    {
        let code = ReasonCode::CertPinMismatch;
        eprintln!(
            "{}: o perfil já fixa outro certificado ({}). Confira a nova impressão fora de banda e repita com --replace.",
            code.code(),
            everydesk_core::cert::format_fingerprint(&old)
        );
        return Ok(ExitCode::from(EXIT_USAGE));
    }
    if gateway {
        if profile.gateway.is_none() {
            bail!("o perfil não tem gateway");
        }
        repo.set_gateway_pin(profile.id, &fingerprint)?;
    } else {
        profile.cert_policy = CertPolicy::Pinned {
            sha256: fingerprint,
        };
        repo.save(&profile)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn credentials_command(
    repo: &ProfileRepository,
    vault: &dyn CredentialVault,
    no_vault: bool,
    command: CredentialsCommand,
) -> anyhow::Result<ExitCode> {
    if no_vault {
        bail!("credenciais exigem o cofre do sistema; remova --no-vault");
    }
    match command {
        CredentialsCommand::Set {
            profile,
            gateway,
            password_stdin,
        } => {
            let profile = repo.find(&profile)?;
            let password = if password_stdin {
                read_stdin_secrets(1)?
                    .pop()
                    .context("entrada padrão vazia")?
            } else {
                Zeroizing::new(rpassword::prompt_password("Senha: ")?)
            };
            vault.store(vault_key(profile.id, gateway), &password)?;
        }
        CredentialsCommand::Rm { profile, gateway } => {
            let profile = repo.find(&profile)?;
            vault.delete(vault_key(profile.id, gateway))?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn vault_key(profile_id: uuid::Uuid, gateway: bool) -> VaultKey {
    if gateway {
        VaultKey::gateway(profile_id)
    } else {
        VaultKey::host(profile_id)
    }
}

fn settings_command(
    repo: &ProfileRepository,
    command: SettingsCommand,
) -> anyhow::Result<ExitCode> {
    let mut settings = repo.load_settings()?;
    if let SettingsCommand::Set(args) = command {
        if let Some(policy) = args.policy {
            settings.policy = match policy {
                PolicyArg::Personal => PolicyProfile::Personal,
                PolicyArg::Corporate => PolicyProfile::Corporate,
            };
        }
        if args.clear_internal_nets {
            settings.internal_networks.clear();
        }
        settings.internal_networks.extend(args.internal_net);
        if !args.vpn_prefix.is_empty() {
            settings.vpn_interface_prefixes = args.vpn_prefix;
        }
        if let Some(auto) = args.auto_reconnect {
            settings.auto_reconnect = auto;
        }
        if let Some(name) = args.client_name {
            settings.client_name = name;
        }
        repo.save_settings(&settings)?;
    }
    println!("{}", serde_json::to_string_pretty(&settings)?);
    Ok(ExitCode::SUCCESS)
}

fn read_stdin_secrets(count: usize) -> anyhow::Result<Vec<Zeroizing<String>>> {
    let mut secrets = Vec::with_capacity(count);
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    for _ in 0..count {
        let mut line = Zeroizing::new(String::new());
        if lock.read_line(&mut line)? == 0 {
            bail!("entrada padrão terminou antes das senhas esperadas");
        }
        let trimmed = line.trim_end_matches(['\r', '\n']).len();
        line.truncate(trimmed);
        secrets.push(line);
    }
    Ok(secrets)
}

async fn connect(
    repo: Arc<ProfileRepository>,
    vault: Arc<dyn CredentialVault>,
    args: ConnectArgs,
) -> anyhow::Result<ExitCode> {
    if !everydesk_rdp::real_engine_available() {
        let code = ReasonCode::EngineUnsupported;
        eprintln!(
            "{}: {} Compile com `--features freerdp` ou `--features ironrdp`.",
            code.code(),
            code.message()
        );
        return Ok(ExitCode::from(EXIT_USAGE));
    }
    let engine = match args.engine.as_deref() {
        None => everydesk_rdp::default_engine(),
        Some(name) => match everydesk_rdp::engine_by_name(name) {
            Some(engine) => engine,
            None => {
                let code = ReasonCode::EngineUnsupported;
                eprintln!(
                    "{}: motor '{name}' não compilado neste build (disponíveis: {}).",
                    code.code(),
                    everydesk_rdp::available_engines().join(", ")
                );
                return Ok(ExitCode::from(EXIT_USAGE));
            }
        },
    };
    let profile = repo.find(&args.profile)?;
    let settings = repo.load_settings()?;
    let wanted = usize::from(args.password_stdin) + usize::from(args.gateway_password_stdin);
    let mut secrets = if wanted > 0 {
        read_stdin_secrets(wanted)?
    } else {
        Vec::new()
    };
    let gateway_secret = args.gateway_password_stdin.then(|| secrets.pop()).flatten();
    let host_secret = args.password_stdin.then(|| secrets.pop()).flatten();
    let prompt = Arc::new(TerminalPrompt {
        host_secret: Mutex::new(host_secret),
        gateway_secret: Mutex::new(gateway_secret),
        remember: args.save_credentials,
        interactive: std::io::stdin().is_terminal(),
        profile_name: profile.name.clone(),
    });
    let manager = ConnectionManager::new(engine, vault, repo, settings, prompt);

    let (tx, rx) = mpsc::unbounded_channel();
    let printer = tokio::spawn(print_events(rx, args.json));
    let limit = Duration::from_secs(args.timeout);
    let options = ConnectOptions {
        mic_permission: MicPermission::Denied,
        mode: args.mode,
        ..ConnectOptions::default()
    };
    let connection =
        match tokio::time::timeout(limit, manager.connect(profile.id, options, tx)).await {
            Ok(Ok(connection)) => connection,
            Ok(Err(failure)) => {
                let _ = printer.await;
                eprintln!(
                    "falha: {} ({:?}): {}",
                    failure.code, failure.stage, failure.message
                );
                if let Some(issue) = &failure.certificate {
                    eprintln!("  certificado apresentado: {}", issue.presented_sha256);
                    if let Some(pinned) = &issue.pinned_sha256 {
                        eprintln!("  certificado fixado:      {pinned}");
                    }
                }
                if let Some(remediation) = failure.code.remediation() {
                    eprintln!("  {remediation}");
                }
                return Ok(ExitCode::from(EXIT_CONNECT_FAILED));
            }
            Err(_) => {
                eprintln!("tempo esgotado conectando ({} s)", args.timeout);
                return Ok(ExitCode::from(EXIT_TIMEOUT));
            }
        };

    let mut code = ExitCode::SUCCESS;
    let mut base = 0;
    if !args.resize.is_empty() {
        let framebuffer = connection.framebuffer();
        let first = tokio::time::timeout(limit, async {
            while framebuffer.seq() < 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        if first.is_err() {
            eprintln!("tempo esgotado esperando o 1º quadro antes de redimensionar");
            connection.close().await;
            return Ok(ExitCode::from(EXIT_TIMEOUT));
        }
        for size in &args.resize {
            let (w, h) = size
                .split_once('x')
                .and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)))
                .with_context(|| format!("tamanho inválido: {size} (use LxA, ex.: 1600x900)"))?;
            connection.resize(everydesk_rdp::MonitorLayout::single(w, h, 100));
            tokio::time::sleep(Duration::from_secs(6)).await;
        }
        base = framebuffer.seq();
    }
    if args.screenshot.is_some() || args.frames.is_some() {
        let frames = base + args.frames.unwrap_or(1).max(1);
        let framebuffer = connection.framebuffer();
        let reached = tokio::time::timeout(limit, async {
            while framebuffer.seq() < frames {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        match (reached, args.screenshot) {
            (Err(_), _) => {
                eprintln!("tempo esgotado esperando {frames} quadro(s)");
                code = ExitCode::from(EXIT_TIMEOUT);
            }
            (Ok(()), Some(path)) => {
                let snapshot = framebuffer.snapshot().context("nenhum quadro recebido")?;
                std::fs::write(&path, encode_png(&snapshot)?)
                    .with_context(|| format!("gravando {}", path.display()))?;
                eprintln!(
                    "captura {}x{} (quadro {}) gravada em {}",
                    snapshot.width,
                    snapshot.height,
                    snapshot.seq,
                    path.display()
                );
            }
            (Ok(()), None) => {}
        }
        connection.close().await;
    } else {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => connection.close().await,
            () = wait_until_closed(&connection) => {}
        }
    }
    let _ = printer.await;
    Ok(code)
}

async fn wait_until_closed(connection: &everydesk_client_core::Connection) {
    while !connection.is_closed() {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn print_events(mut rx: mpsc::UnboundedReceiver<ClientEvent>, json: bool) {
    while let Some(event) = rx.recv().await {
        let closed = matches!(event, ClientEvent::Closed);
        if json {
            if let Ok(line) = serde_json::to_string(&event) {
                println!("{line}");
            }
        } else if let Some(text) = describe(&event) {
            eprintln!("{text}");
        }
        if closed {
            break;
        }
    }
}

fn describe(event: &ClientEvent) -> Option<String> {
    Some(match event {
        ClientEvent::Stage {
            stage,
            status,
            attempt,
        } => {
            let stage = format!("{stage:?}").to_lowercase();
            let status = match status {
                StageStatus::Started => "iniciada".to_owned(),
                StageStatus::Succeeded => "concluída".to_owned(),
                StageStatus::Skipped => "não se aplica".to_owned(),
                StageStatus::Failed { code, message } => format!("FALHOU {code} ({message})"),
            };
            format!("[{stage}#{attempt}] {status}")
        }
        ClientEvent::RouteDecided { decision } => format!(
            "rota: {:?} ({})",
            decision.route,
            match &decision.reason {
                RouteReason::PolicyNever => "perfil sem gateway".to_owned(),
                RouteReason::PolicyGatewayAlways => "perfil exige gateway".to_owned(),
                RouteReason::InternalNetwork { interface } =>
                    format!("rede interna em {interface}"),
                RouteReason::VpnInterface { interface } => format!("VPN ativa em {interface}"),
                RouteReason::ExternalNetwork => "fora da rede interna".to_owned(),
            }
        ),
        ClientEvent::Connected { attempt } => format!("conectado (tentativa {attempt})"),
        ClientEvent::CertificatePinned { target, sha256 } => {
            format!("certificado do {} fixado: {sha256}", target_label(*target))
        }
        ClientEvent::CertificateRejected { code, issue } => {
            format!(
                "certificado do {} recusado: {code}",
                target_label(issue.target)
            )
        }
        ClientEvent::ChannelState { channel, state } => format!("canal {channel}: {state:?}"),
        ClientEvent::MicrophoneMuted { muted } => {
            format!("microfone {}", if *muted { "mudo" } else { "ativo" })
        }
        ClientEvent::SoundPlaying { playing } => {
            format!("som {}", if *playing { "tocando" } else { "parado" })
        }
        ClientEvent::Disconnected {
            reason,
            will_reconnect,
        } => format!(
            "desconectado: {reason:?}{}",
            if *will_reconnect {
                " — reconectando"
            } else {
                ""
            }
        ),
        ClientEvent::Reconnecting { attempt, delay_ms } => {
            format!("reconexão: tentativa {attempt} em {delay_ms} ms")
        }
        ClientEvent::ResolutionChanging { width, height } => {
            format!("reconectando em {width}x{height}: o servidor não muda a resolução na sessão")
        }
        ClientEvent::ReconnectGaveUp {
            attempts,
            elapsed_ms,
            failure,
        } => {
            let cause = failure
                .as_ref()
                .map_or_else(String::new, |f| format!(" ({f})"));
            format!(
                "reconexão automática encerrada após {attempts} tentativa(s) em {elapsed_ms} ms{cause}; reconecte manualmente"
            )
        }
        ClientEvent::Warning { code, message } => format!("aviso {code} ({message})"),
        // Só o tamanho: o conteúdo da área de transferência nunca vai para a saída do CLI.
        ClientEvent::ClipboardText { text } => {
            format!("área de transferência do host: {} caracteres", text.chars())
        }
        ClientEvent::Closed => "sessão encerrada".to_owned(),
        ClientEvent::RemoteMonitors { monitors } if monitors.len() > 1 => {
            format!("o host tem {} monitores", monitors.len())
        }
        ClientEvent::RemoteMonitors { .. }
        | ClientEvent::FrameReady { .. }
        | ClientEvent::Metrics { .. }
        | ClientEvent::Cursor { .. }
        | ClientEvent::Audit(_)
        | ClientEvent::ConnectFailed { .. } => {
            return None;
        }
    })
}

fn target_label(target: CertTarget) -> &'static str {
    match target {
        CertTarget::Host => "host",
        CertTarget::Gateway => "gateway",
    }
}

/// Prompt de terminal: senha sem eco; fixação só com confirmação digitada, nunca sem terminal.
struct TerminalPrompt {
    host_secret: Mutex<Option<Zeroizing<String>>>,
    gateway_secret: Mutex<Option<Zeroizing<String>>>,
    remember: bool,
    interactive: bool,
    profile_name: String,
}

#[async_trait]
impl UserPrompt for TerminalPrompt {
    async fn credentials(&self, request: CredentialRequest) -> Option<PromptedCredential> {
        let slot = match request.namespace {
            Namespace::Host => &self.host_secret,
            Namespace::Gateway => &self.gateway_secret,
            // O fluxo RDP nunca pede credencial SSH nem segredo do CP; recusar é o lado seguro.
            Namespace::Ssh | Namespace::CpDevice | Namespace::CpToken | Namespace::LanIdentity => {
                return None;
            }
        };
        let piped = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
        let interactive = self.interactive;
        let remember = self.remember && request.can_remember;
        tokio::task::spawn_blocking(move || {
            let label = match request.namespace {
                Namespace::Host => "computador remoto",
                Namespace::Gateway => "gateway",
                Namespace::Ssh => "servidor SSH",
                Namespace::CpDevice | Namespace::CpToken | Namespace::LanIdentity => {
                    "Control Plane"
                }
            };
            let identity = match request.suggested_identity {
                Some(identity) => identity,
                None if interactive => {
                    Identity::parse(&ask(&format!("Conta do {label}: "))?).ok()?
                }
                None => return None,
            };
            let password = match piped {
                Some(secret) => secret,
                None if interactive => Zeroizing::new(
                    rpassword::prompt_password(format!("Senha de {identity} ({label}): ")).ok()?,
                ),
                None => return None,
            };
            Some(PromptedCredential {
                identity,
                password,
                remember,
            })
        })
        .await
        .ok()
        .flatten()
    }

    async fn confirm_pin(&self, request: PinRequest) -> bool {
        eprintln!(
            "Certificado não confiável do {} {} (perfil {}):",
            target_label(request.target),
            request.server_name,
            self.profile_name
        );
        eprintln!("  sujeito:  {}", request.subject);
        eprintln!("  emissor:  {}", request.issuer);
        eprintln!("  SHA-256:  {}", request.sha256);
        if !self.interactive {
            eprintln!(
                "Confira a impressão fora de banda e fixe com: everydesk-cli cert pin '{}' {}{}",
                self.profile_name,
                request.sha256,
                if request.target == CertTarget::Gateway {
                    " --gateway"
                } else {
                    ""
                }
            );
            return false;
        }
        tokio::task::spawn_blocking(|| {
            ask("Confira a impressão fora de banda. Digite 'fixar' para confiar neste certificado: ")
                .is_some_and(|answer| answer == "fixar")
        })
        .await
        .unwrap_or(false)
    }
}

fn ask(question: &str) -> Option<String> {
    eprint!("{question}");
    std::io::stderr().flush().ok()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).ok()?;
    let answer = line.trim().to_owned();
    (!answer.is_empty()).then_some(answer)
}
