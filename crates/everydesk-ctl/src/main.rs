//! everydeskctl: operação do host sem interface gráfica (T-133). Fala com `org.everydesk.Agent1`;
//! `probe` e `matrix verify` funcionam localmente, sem o agente: ambiente detectado e entradas da matriz
//! de compatibilidade que casam com ele.

use std::io::{self, BufRead, Read as _, Write};
use std::path::PathBuf;

use anyhow::{Context as _, bail};
use clap::{Parser, Subcommand, ValueEnum};
use everydesk_core::capability::{CapabilityStatus, HostCapabilities};
use everydesk_core::endpoint::{BindAddress, EndpointSpec};
use everydesk_core::environment::EnvironmentFingerprint;
use everydesk_core::matrix::{Matrix, TrustedKeys};
use everydesk_core::mode::{BackendId, SessionMode};
use everydesk_core::reason::ReasonCode;
use everydesk_core::unattended::{TimeWindow, UnattendedConfig};
use everydesk_probe::ProbeContext;
use everydesk_probe::agent_api::{self, Agent1Proxy};
use everydesk_probe::exec::SystemRunner;
use everydesk_probe::logind::Logind;
use serde_json::Value;
use zbus::Connection;
use zeroize::Zeroizing;

/// Texto exibido e assinado (hash) no aceite do acesso não assistido (passo 1).
const UNATTENDED_NOTICE: &str = "Este computador poderá ser controlado remotamente sem ninguém presente, \
pelos titulares autorizados, dentro das redes e horários configurados. A tela física permanecerá protegida \
durante o acesso. O acesso fica registrado em auditoria e pode ser revogado a qualquer momento.";
const UNATTENDED_NOTICE_VERSION: &str = "1";

#[derive(Debug, Parser)]
#[command(
    name = "everydeskctl",
    version,
    about = "Controle do agente EveryDesk neste host"
)]
struct Cli {
    /// Saída em JSON (para automação).
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Estado de privacidade das sessões (as suas; root vê todas).
    Status,
    /// Capacidades avaliadas pelo agente (sondas dos backends + limitações da matriz).
    Capabilities,
    /// Diagnóstico com códigos ED-* e remediação.
    Diagnose,
    #[command(subcommand)]
    Endpoints(EndpointsCmd),
    #[command(subcommand)]
    Unattended(UnattendedCmd),
    #[command(subcommand)]
    Share(ShareCmd),
    /// Eventos de auditoria (os seus; --all exige privilégio de administração).
    Audit {
        #[arg(long)]
        all: bool,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Coleta local do ambiente, sem o agente (insumo para a matriz, T-010/T-014).
    Probe,
    /// Registra este host no Control Plane. O token de uso único é lido da entrada padrão para não
    /// aparecer na lista de processos nem no histórico do shell.
    Enroll {
        #[arg(long)]
        url: String,
    },
    /// Estado da conexão com o Control Plane.
    CpStatus,
    /// Fecha todos os endpoints, restaura a configuração original dos backends e desliga o acesso
    /// não assistido (usado na desinstalação).
    Deprovision {
        #[arg(long)]
        yes: bool,
    },
    #[command(subcommand)]
    Matrix(MatrixCmd),
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// Assistente de energia: roda como você, na sua sessão, sem privilégio.
    #[command(subcommand)]
    Power(PowerCmd),
    /// Versões publicadas (manifesto assinado); no Linux quem atualiza é o dnf/apt.
    #[command(subcommand)]
    Update(UpdateCmd),
    /// Domínio AD via realmd/SSSD. Ingressar exige administrador do host e do AD.
    #[command(subcommand)]
    Domain(DomainCmd),
    /// Senha da sua conta no servidor próprio: é com ela que o mstsc entra, com NLA.
    #[command(subcommand)]
    AccountPassword(AccountPasswordCmd),
}

#[derive(Debug, Subcommand)]
enum AccountPasswordCmd {
    /// Se esta conta precisa confirmar a senha (tem endpoint do servidor próprio) e se já confirmou.
    Status,
    /// Confere a senha da sua conta pelo PAM e entrega ao agente só o hash NT, credencial do NLA.
    Confirm {
        /// Lê a senha de uma linha da entrada padrão, sem perguntar (usado pelo app).
        #[arg(long)]
        stdin: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DomainCmd {
    /// Realms configurados, estado do SSSD e problemas que fariam o login de domínio falhar.
    Status,
    /// Descobre o domínio pelo DNS sem alterar nada.
    Discover { domain: String },
    /// Ingressa no domínio com `realm join`; a senha do AD é digitada direto para o realmd.
    Join {
        domain: String,
        /// Conta do AD com direito de ingressar máquinas.
        #[arg(long)]
        admin: String,
        /// Grupos do AD autorizados a entrar neste host (recomendado; sem eles vale a política do realm).
        #[arg(long = "permit-group")]
        permit_groups: Vec<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Sai do domínio com `realm leave`.
    Leave {
        domain: String,
        #[arg(long)]
        yes: bool,
    },
    /// Keytab do `TERMSRV/<host>`, com a qual o servidor próprio aceita conta de domínio pelo Kerberos.
    /// Sem argumentos, mostra a instalada.
    TermsrvKeytab {
        /// Keytab (`ktpass`, `ktutil`, `adcli`) com a chave AES do `TERMSRV/<host>`; o agente guarda só
        /// as entradas desse serviço.
        #[arg(conflicts_with = "remove")]
        file: Option<PathBuf>,
        /// Apaga a keytab do agente: conta de domínio deixa de entrar no servidor próprio.
        #[arg(long)]
        remove: bool,
    },
}

#[derive(Debug, Subcommand)]
enum UpdateCmd {
    /// Verifica o manifesto assinado e informa se há versão nova deste host.
    Check {
        /// URL do manifesto; padrão: `update_manifest_url` de /etc/everydesk/agent.toml.
        #[arg(long)]
        url: Option<String>,
        /// Arquivo .pub de release; padrão: chave embutida + /etc/everydesk/update-keys.d.
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long, default_value = "everydesk-agent-linux")]
        product: String,
        #[arg(long, default_value = "stable")]
        channel: String,
    },
}

#[derive(Debug, Subcommand)]
enum PowerCmd {
    /// O que pode suspender o host ou impedir de acordá-lo pela rede.
    Status,
    /// Aplica as correções que não exigem administrador, depois de mostrar cada uma.
    Fix {
        #[arg(long)]
        yes: bool,
    },
    /// Configuração de energia na tomada que a tela Energia mostra e muda (T-239).
    Settings,
    /// Suspende depois de N minutos sem uso na tomada; 0 é nunca.
    Idle {
        #[arg(value_parser = clap::value_parser!(u32).range(0..=1440))]
        minutes: u32,
    },
    /// Ação ao fechar a tampa na tomada (Plasma): nothing, lock ou suspend.
    Lid {
        #[arg(value_parser = ["nothing", "lock", "suspend"])]
        action: String,
    },
    /// Liga ou desliga o Wake-on-LAN por pacote mágico de uma conexão cabeada.
    WakeOnLan {
        uuid: String,
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCmd {
    /// Imprime a política padrão do perfil em TOML (base para /etc/everydesk/policy.toml).
    Defaults {
        #[arg(long, value_enum, default_value_t = ProfileArg::Personal)]
        profile: ProfileArg,
    },
    /// Valida um arquivo de política sem aplicá-lo.
    Check { path: PathBuf },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProfileArg {
    Personal,
    Corporate,
}

#[derive(Debug, Subcommand)]
enum EndpointsCmd {
    List,
    /// Provisiona um endpoint (um IP:porta; mais de um modo só no servidor próprio, ADR-022 e T-255).
    Add {
        #[arg(long)]
        id: String,
        #[arg(long, value_enum)]
        backend: BackendArg,
        /// Repita para oferecer mais de um modo (só no servidor próprio): o cliente EveryDesk escolhe o da
        /// conexão, e quem não escolhe (o mstsc) fica com o privado, quando oferecido.
        #[arg(long = "mode", value_enum, required = true)]
        modes: Vec<ModeArg>,
        #[arg(long, default_value_t = 3389)]
        port: u16,
        #[arg(long, default_value = "*")]
        bind: String,
        /// Dono da sessão para endpoints servidos no contexto do usuário (KRdp, GRD headless, servidor
        /// próprio).
        #[arg(long)]
        owner_uid: Option<u32>,
        /// Confirma ciência de que o modo cria sessão separada ou expõe a tela (obrigatório fora de PRIVATE_EXISTING).
        #[arg(long)]
        opt_in: bool,
        /// KRdp: o titular também entra com a senha da própria conta. Desliga o NLA do servidor (só TLS),
        /// inclusive para a senha de transporte, que continua valendo.
        #[arg(long)]
        system_login: bool,
    },
    Enable {
        id: String,
    },
    Disable {
        id: String,
    },
    Remove {
        id: String,
    },
}

#[derive(Debug, Subcommand)]
enum UnattendedCmd {
    /// Habilita o acesso não assistido após aceite explícito.
    Enable {
        #[arg(long = "uid")]
        uids: Vec<u32>,
        #[arg(long = "gid")]
        gids: Vec<u32>,
        /// Redes de origem (CIDR); sem nenhuma, só LAN/VPN privadas são aceitas.
        #[arg(long = "network")]
        networks: Vec<ipnet::IpNet>,
        /// Janela no formato `seg,ter,qua:08:00-18:00`.
        #[arg(long = "window")]
        windows: Vec<String>,
        /// Aceita o aviso sem pergunta interativa (automação com registro em auditoria).
        #[arg(long)]
        yes: bool,
    },
    Disable,
}

#[derive(Debug, Subcommand)]
enum ShareCmd {
    /// Pede para exibir esta sessão na tela física (exige sua senha; só a partir de sessão privada ativa).
    Request {
        #[arg(long, value_enum, default_value_t = ScopeArg::ViewOnly)]
        scope: ScopeArg,
        #[arg(long, default_value_t = 15)]
        minutes: u32,
    },
    Revoke,
}

#[derive(Debug, Subcommand)]
enum MatrixCmd {
    /// Verifica assinatura e conteúdo de uma matriz e mostra as entradas que casam com este host.
    Verify {
        matrix: PathBuf,
        #[arg(long)]
        signature: Option<PathBuf>,
        /// Arquivo .pub do minisign.
        #[arg(long)]
        key: PathBuf,
    },
    /// Pede ao agente que consulte agora o canal da matriz (só instala assinada e de série maior).
    Update,
    /// Volta à matriz anterior do canal e bloqueia a série revertida.
    Rollback,
    /// Matriz vigente (pacote ou canal), série e estado do canal.
    Status,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum BackendArg {
    Krdp,
    Grd,
    Xrdp,
    /// Servidor próprio (`everydesk-rdpd`): usuário e senha da conta do titular, com NLA.
    Everydesk,
}

impl From<BackendArg> for BackendId {
    fn from(b: BackendArg) -> Self {
        match b {
            BackendArg::Krdp => BackendId::Krdp,
            BackendArg::Grd => BackendId::Grd,
            BackendArg::Xrdp => BackendId::Xrdp,
            BackendArg::Everydesk => BackendId::Everydesk,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    PrivateExisting,
    SharedAssistance,
    RemoteLogin,
    VirtualHeadless,
}

impl From<ModeArg> for SessionMode {
    fn from(m: ModeArg) -> Self {
        match m {
            ModeArg::PrivateExisting => SessionMode::PrivateExisting,
            ModeArg::SharedAssistance => SessionMode::SharedAssistance,
            ModeArg::RemoteLogin => SessionMode::RemoteLogin,
            ModeArg::VirtualHeadless => SessionMode::VirtualHeadless,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ScopeArg {
    ViewOnly,
    Control,
}

fn parse_window(text: &str) -> anyhow::Result<TimeWindow> {
    let (days, range) = text
        .split_once(':')
        .context("janela sem ':' entre dias e horário")?;
    let (start, end) = range.split_once('-').context("horário sem '-'")?;
    let days = days
        .split(',')
        .map(|d| {
            let iso = match d.trim().to_ascii_lowercase().as_str() {
                "seg" | "mon" => "mon",
                "ter" | "tue" => "tue",
                "qua" | "wed" => "wed",
                "qui" | "thu" => "thu",
                "sex" | "fri" => "fri",
                "sab" | "sáb" | "sat" => "sat",
                "dom" | "sun" => "sun",
                other => bail!("dia inválido: {other}"),
            };
            Ok(serde_json::from_value(Value::String(iso.to_owned()))?)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(TimeWindow {
        days,
        start: start.parse().map_err(anyhow::Error::msg)?,
        end: end.parse().map_err(anyhow::Error::msg)?,
    })
}

fn status_text(status: &CapabilityStatus) -> String {
    match status {
        CapabilityStatus::Supported => "SUPORTADO".to_owned(),
        CapabilityStatus::Partial { reason } => format!("PARCIAL ({})", reason.code()),
        CapabilityStatus::Unsupported { reason } => format!("NÃO SUPORTADO ({})", reason.code()),
    }
}

fn print_environment(env: &EnvironmentFingerprint) {
    println!(
        "Ambiente: {} {} | kernel {} | desktop {} ({}) | MAC {:?}",
        env.distro_id,
        env.distro_version,
        env.kernel,
        env.desktop.as_deref().unwrap_or("?"),
        env.session_type.as_deref().unwrap_or("?"),
        env.mac
    );
    if let Some(c) = &env.compositor {
        println!(
            "Compositor: {} {}",
            c.name,
            c.version.as_deref().unwrap_or("?")
        );
    }
}

fn print_capabilities(caps: &HostCapabilities) {
    print_environment(&caps.environment);
    for backend in &caps.backends {
        println!(
            "\nBackend {} {} — entrada da matriz: {}",
            backend.backend,
            backend.version.as_deref().unwrap_or("?"),
            backend.matrix_entry.as_deref().unwrap_or("nenhuma")
        );
        for (mode, status) in &backend.modes {
            println!("  {:<18} {}", mode.as_str(), status_text(status));
        }
        for (feature, status) in &backend.features {
            println!("  {:<18} {}", feature.as_str(), status_text(status));
        }
    }
    if !caps.remediation.is_empty() {
        println!("\nRemediação:");
        for r in &caps.remediation {
            println!(
                "  [{}] {}{}",
                r.code.code(),
                r.message,
                r.detail
                    .as_ref()
                    .map(|d| format!(" — {d}"))
                    .unwrap_or_default()
            );
        }
    }
}

fn confirm(prompt: &str) -> anyhow::Result<bool> {
    print!("{prompt} ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim() == "ACEITO")
}

/// Só o fim de linha sai: espaço no fim pode fazer parte da senha.
fn read_password(input: &mut impl BufRead, from_stdin: bool) -> anyhow::Result<Zeroizing<String>> {
    let mut password = if from_stdin {
        let mut line = Zeroizing::new(String::with_capacity(512));
        input.read_line(&mut line)?;
        line
    } else {
        Zeroizing::new(rpassword::prompt_password("Senha da sua conta: ")?)
    };
    if password.ends_with('\n') {
        password.pop();
        if password.ends_with('\r') {
            password.pop();
        }
    }
    if password.is_empty() {
        bail!("senha vazia");
    }
    Ok(password)
}

/// Servidor próprio (SPEC §6.18). A senha é conferida aqui, no processo do titular: o `unix_chkpwd`
/// só confere a senha do próprio UID, e o agente de sessão roda com `NoNewPrivileges`, que anula o
/// setuid dele. Ao agente vai só o hash.
async fn account_password(
    cmd: AccountPasswordCmd,
    json: bool,
    agent: &Agent1Proxy<'_>,
) -> anyhow::Result<()> {
    let (wanted, stored) = agent.ntlm_status().await?;
    match cmd {
        AccountPasswordCmd::Status => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "wanted": wanted, "stored": stored })
                );
            } else if !wanted {
                println!(
                    "Esta conta não usa senha no servidor próprio: não tem endpoint dele ou é conta de \
                     domínio, que entra com Kerberos."
                );
            } else if stored {
                println!(
                    "Senha da conta confirmada: o mstsc entra com o usuário e a senha desta conta."
                );
            } else {
                println!(
                    "Senha da conta ainda não confirmada: rode `everydeskctl account-password confirm` \
                     ou desbloqueie a tela uma vez."
                );
            }
        }
        AccountPasswordCmd::Confirm { stdin } => {
            if !wanted {
                bail!(
                    "esta conta não usa senha no servidor próprio: não tem endpoint dele ou é conta de \
                     domínio, que entra com Kerberos"
                );
            }
            let password = read_password(&mut io::stdin().lock(), stdin)?;
            let user = nix::unistd::User::from_uid(nix::unistd::getuid())?
                .context("conta atual fora do banco de usuários")?
                .name;
            let check = everydesk_pam_client::PamCheck {
                service: everydesk_pam_client::RDP_SERVICE,
                user: &user,
                rhost: None,
                confdir: None,
            };
            match everydesk_pam_client::verify_password(&check, &password) {
                Ok(()) => {}
                Err(e @ everydesk_pam_client::PamError::Refused { .. }) => {
                    bail!("{}: {e}", ReasonCode::AuthFailed.code())
                }
                Err(e) => bail!("conferência da senha falhou: {e}"),
            }
            let hash = everydesk_pam_client::nt_hash(&password);
            drop(password);
            agent.set_ntlm_hash(hash.as_slice()).await?;
            if json {
                println!("{}", serde_json::json!({ "wanted": true, "stored": true }));
            } else {
                println!("Senha confirmada: o mstsc já entra com o usuário e a senha desta conta.");
            }
        }
    }
    Ok(())
}

async fn agent(system: &Connection) -> anyhow::Result<Agent1Proxy<'static>> {
    Agent1Proxy::new(system)
        .await
        .context("agente EveryDesk indisponível (everydesk-agentd está em execução?)")
}

async fn own_session(system: &Connection) -> anyhow::Result<String> {
    let logind = Logind::from_connection(system.clone());
    agent_api::own_graphical_session(&logind, nix::unistd::getuid().as_raw())
        .await
        .context("nenhuma sessão gráfica sua no seat0")
}

fn print_json_or(json: bool, raw: &str, human: impl FnOnce(&Value)) -> anyhow::Result<()> {
    let value: Value = serde_json::from_str(raw)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        human(&value);
    }
    Ok(())
}

/// Os modos saem das sondas de cada backend, que só o agente roda; aqui fica o ambiente que casa a matriz.
async fn local_environment() -> EnvironmentFingerprint {
    let runner = SystemRunner;
    let logind = Logind::system().await.ok();
    let sessions = match &logind {
        Some(l) => l.sessions().await.unwrap_or_default(),
        None => Vec::new(),
    };
    let reference = sessions
        .iter()
        .filter(|s| s.is_user_class() && s.is_graphical() && s.on_physical_seat())
        .max_by_key(|s| s.active);
    let ctx = ProbeContext::system(&runner);
    everydesk_probe::collect(&ctx, reference, None)
        .await
        .fingerprint
}

async fn power_findings() -> Vec<everydesk_probe::power_fix::Finding> {
    let (desktop, logind, lid) = power_context();
    everydesk_probe::power_fix::assess(&SystemRunner, desktop, &logind, lid).await
}

fn power_context() -> (
    everydesk_probe::power_fix::Desktop,
    everydesk_probe::power::PowerReport,
    bool,
) {
    use everydesk_probe::power_fix::{Desktop, has_lid};
    let root = std::path::Path::new("/");
    let logind = everydesk_probe::power::report(
        root,
        everydesk_probe::power::logind_conf_value(root, "IdleAction"),
    );
    let desktop = Desktop::detect(std::env::var("XDG_CURRENT_DESKTOP").ok().as_deref());
    (desktop, logind, has_lid(root))
}

/// UUID do NetworkManager vira argumento do nmcli: só hexadecimal e hífen, nunca cara de opção.
fn valid_nm_uuid(uuid: &str) -> bool {
    !uuid.is_empty()
        && uuid.len() <= 64
        && !uuid.starts_with('-')
        && uuid.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

async fn power_set(steps: Option<Vec<everydesk_probe::power_fix::Step>>) -> anyhow::Result<()> {
    let Some(steps) = steps else {
        bail!(
            "o ambiente gráfico desta sessão não guarda essa configuração; use as configurações de energia do sistema"
        );
    };
    let (ok, detail) = everydesk_probe::power_fix::run_steps(&SystemRunner, &steps).await;
    if !ok {
        bail!("{}", detail.unwrap_or_else(|| "falhou".into()));
    }
    if let Some(detail) = detail {
        println!("{detail}");
    }
    Ok(())
}

async fn power_command(cmd: PowerCmd, json: bool) -> anyhow::Result<()> {
    use everydesk_probe::power_fix::{
        LidChoice, apply, idle_steps, lid_steps, plan, settings, wake_on_lan_steps,
    };
    let (desktop, logind, lid) = power_context();
    match cmd {
        PowerCmd::Settings => {
            let current = settings(&SystemRunner, desktop, &logind, lid).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&current)?);
            } else {
                println!("{current:#?}");
            }
            return Ok(());
        }
        PowerCmd::Idle { minutes } => return power_set(idle_steps(desktop, minutes)).await,
        PowerCmd::Lid { action } => {
            let choice = LidChoice::parse(&action).context("ação da tampa inválida")?;
            return power_set(lid_steps(desktop, choice)).await;
        }
        PowerCmd::WakeOnLan { uuid, state } => {
            if !valid_nm_uuid(&uuid) {
                bail!("UUID de conexão inválido");
            }
            return power_set(Some(wake_on_lan_steps(&uuid, state == "on"))).await;
        }
        PowerCmd::Status | PowerCmd::Fix { .. } => {}
    }
    let fixes = plan(&power_findings().await);
    match cmd {
        PowerCmd::Status => {
            if json {
                println!("{}", serde_json::to_string_pretty(&fixes)?);
            } else if fixes.is_empty() {
                println!("Nada a corrigir: o host não deve suspender sozinho e acorda pela rede.");
            } else {
                for fix in &fixes {
                    println!("- {}", fix.description);
                    if let Some(admin) = &fix.admin_instructions {
                        println!("  {admin}");
                    }
                }
            }
        }
        PowerCmd::Settings
        | PowerCmd::Idle { .. }
        | PowerCmd::Lid { .. }
        | PowerCmd::WakeOnLan { .. } => {}
        PowerCmd::Fix { yes } => {
            if fixes.is_empty() {
                println!("Nada a corrigir.");
                return Ok(());
            }
            for fix in &fixes {
                println!("- {}", fix.description);
            }
            if !yes && !confirm("Digite ACEITO para aplicar as correções acima:")? {
                bail!("cancelado");
            }
            for result in apply(&SystemRunner, &fixes).await {
                let mark = if result.ok { "ok" } else { "pendente" };
                match result.detail {
                    Some(d) => println!("[{mark}] {} — {d}", result.description),
                    None => println!("[{mark}] {}", result.description),
                }
            }
        }
    }
    Ok(())
}

/// Nome de conta/grupo do AD vira argumento do realm: sem espaços nem cara de opção.
fn valid_principal(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name.len() <= 256
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '\\' | '$'))
}

/// Terminal herdado: o realmd pede a senha do AD ao administrador sem passar por este processo.
fn realm_interactive(args: &[&str]) -> anyhow::Result<()> {
    let status = std::process::Command::new("realm")
        .args(args)
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .status()
        .context("realm não encontrado (instale realmd, sssd e adcli)")?;
    if !status.success() {
        bail!(
            "realm {} falhou ({status})",
            args.first().copied().unwrap_or_default()
        );
    }
    Ok(())
}

async fn domain_command(cmd: DomainCmd, json: bool) -> anyhow::Result<()> {
    use everydesk_probe::domain::{discover, status, valid_domain};
    match cmd {
        DomainCmd::Status => {
            let st = status(&SystemRunner).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
                return Ok(());
            }
            if !st.realmd_available {
                println!("realmd indisponível: este host não está em domínio.");
                return Ok(());
            }
            for r in &st.realms {
                println!(
                    "{} — configurado: {}, cliente: {}, política: {}",
                    r.name,
                    r.configured.as_deref().unwrap_or("?"),
                    r.client_software.as_deref().unwrap_or("?"),
                    r.login_policy.as_deref().unwrap_or("?")
                );
            }
            println!("sssd: {}", if st.sssd_active { "ativo" } else { "parado" });
            for p in &st.problems {
                println!("! {p}");
            }
        }
        DomainCmd::Discover { domain } => {
            let realms = discover(&SystemRunner, &domain)
                .await
                .map_err(anyhow::Error::msg)?;
            println!("{}", serde_json::to_string_pretty(&realms)?);
        }
        DomainCmd::Join {
            domain,
            admin,
            permit_groups,
            yes,
        } => {
            if !valid_domain(&domain) || !valid_principal(&admin) {
                bail!("domínio ou conta inválidos");
            }
            if let Some(bad) = permit_groups.iter().find(|g| !valid_principal(g)) {
                bail!("grupo inválido: {bad}");
            }
            let scope = if permit_groups.is_empty() {
                String::new()
            } else {
                format!(" (restrita a: {})", permit_groups.join(", "))
            };
            println!(
                "O host vai ingressar em {domain}. Contas do domínio passam a poder entrar conforme a política do realm{scope}."
            );
            if !yes && !confirm("Digite ACEITO para ingressar:")? {
                bail!("cancelado");
            }
            let user_arg = format!("--user={admin}");
            realm_interactive(&["join", &user_arg, "--client-software=sssd", &domain])?;
            if !permit_groups.is_empty() {
                let mut args = vec!["permit", "-g"];
                args.extend(permit_groups.iter().map(String::as_str));
                realm_interactive(&args)?;
            }
            println!("Ingresso concluído. Confira com `everydeskctl domain status`.");
        }
        DomainCmd::Leave { domain, yes } => {
            if !valid_domain(&domain) {
                bail!("domínio inválido");
            }
            if !yes && !confirm("Digite ACEITO para sair do domínio:")? {
                bail!("cancelado");
            }
            realm_interactive(&["leave", &domain])?;
        }
        DomainCmd::TermsrvKeytab { file, remove } => {
            let system = Connection::system()
                .await
                .context("sem barramento de sistema")?;
            termsrv_keytab(&agent(&system).await?, file, remove, json).await?;
        }
    }
    Ok(())
}

/// Folga sobre o teto do agente (16 KiB): arquivo maior nem é lido inteiro.
const MAX_KEYTAB_READ: usize = 64 * 1024;

async fn termsrv_keytab(
    agent: &Agent1Proxy<'_>,
    file: Option<PathBuf>,
    remove: bool,
    json: bool,
) -> anyhow::Result<()> {
    if remove {
        let removed = agent.remove_termsrv_keytab().await?;
        if json {
            println!("{}", serde_json::json!({ "removed": removed }));
        } else if removed {
            println!(
                "Keytab do TERMSRV apagada: conta de domínio não entra mais no servidor próprio."
            );
        } else {
            println!("Não havia keytab do TERMSRV.");
        }
        return Ok(());
    }
    if let Some(path) = file {
        // Capacidade fixa: crescer o vetor deixaria cópias da chave na memória liberada.
        let mut keytab = Zeroizing::new(Vec::with_capacity(MAX_KEYTAB_READ + 1));
        std::fs::File::open(&path)
            .with_context(|| format!("sem acesso a {}", path.display()))?
            .take(MAX_KEYTAB_READ as u64 + 1)
            .read_to_end(&mut keytab)?;
        if keytab.len() > MAX_KEYTAB_READ {
            bail!("{} é grande demais para uma keytab", path.display());
        }
        let principals = agent.set_termsrv_keytab(&keytab).await?;
        if json {
            println!("{}", serde_json::json!({ "principals": principals }));
        } else {
            println!("Keytab do TERMSRV instalada, só com estas entradas:");
            for principal in &principals {
                println!("  {principal}");
            }
            println!("O arquivo de origem não é mais necessário ao EveryDesk.");
        }
        return Ok(());
    }
    let (installed, sealed, principals) = agent.termsrv_keytab_status().await?;
    if json {
        println!(
            "{}",
            serde_json::json!({ "installed": installed, "sealed": sealed, "principals": principals })
        );
    } else if !installed {
        println!(
            "Sem keytab do TERMSRV: conta de domínio não entra no servidor próprio. Instale com \
             `everydeskctl domain termsrv-keytab <arquivo>`."
        );
    } else {
        let at_rest = if sealed {
            "selada pelo systemd-creds"
        } else {
            "em claro, só do usuário do agente"
        };
        println!("Keytab do TERMSRV instalada ({at_rest}):");
        for principal in &principals {
            println!("  {principal}");
        }
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if let Command::Power(cmd) = cli.command {
        return power_command(cmd, cli.json).await;
    }
    if let Command::Domain(cmd) = cli.command {
        return domain_command(cmd, cli.json).await;
    }
    match cli.command {
        Command::Probe => {
            let env = local_environment().await;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&env)?);
            } else {
                print_environment(&env);
                for backend in &env.backends {
                    println!("Backend instalado: {} {}", backend.backend, backend.version);
                }
                println!(
                    "\nModos e recursos saem das sondas de cada backend, no agente: everydeskctl capabilities"
                );
            }
        }
        Command::Matrix(MatrixCmd::Verify {
            matrix,
            signature,
            key,
        }) => {
            let data = std::fs::read(&matrix)?;
            let sig_path =
                signature.unwrap_or_else(|| PathBuf::from(format!("{}.minisig", matrix.display())));
            let sig = std::fs::read_to_string(&sig_path)?;
            let mut keys = TrustedKeys::new();
            keys.add_public_key_file(&std::fs::read_to_string(key)?)?;
            let m = Matrix::load_verified(&data, &sig, &keys)?;
            println!("Assinatura válida; {} entradas.", m.entries.len());
            let env = local_environment().await;
            for backend in &env.backends {
                match m.matching_entry(&env, backend.backend, Some(&backend.version)) {
                    Some(entry) => {
                        println!(
                            "Backend {} {}: entrada {}",
                            backend.backend, backend.version, entry.id
                        );
                        for (key, result) in &entry.results {
                            println!("  {key:<28} {result:?}");
                        }
                    }
                    None => println!(
                        "Backend {} {}: nenhuma entrada; valem as sondas do agente",
                        backend.backend, backend.version
                    ),
                }
            }
        }
        Command::Policy(PolicyCmd::Defaults { profile }) => {
            let profile = match profile {
                ProfileArg::Personal => everydesk_core::policy::PolicyProfile::Personal,
                ProfileArg::Corporate => everydesk_core::policy::PolicyProfile::Corporate,
            };
            print!(
                "{}",
                toml_policy(&everydesk_core::policy::PolicyDocument::defaults(profile))?
            );
        }
        Command::Policy(PolicyCmd::Check { path }) => {
            let text = std::fs::read_to_string(&path)?;
            let policy = everydesk_core::policy::PolicyDocument::from_toml(&text)?;
            println!(
                "Política válida (perfil {:?}, versão {}).",
                policy.profile, policy.version
            );
        }
        Command::Update(UpdateCmd::Check {
            url,
            key,
            product,
            channel,
        }) => update_check(url, key, &product, &channel, cli.json).await?,
        command => {
            let system = Connection::system()
                .await
                .context("sem barramento de sistema")?;
            let agent = agent(&system).await?;
            run_agent_command(command, cli.json, &system, &agent).await?;
        }
    }
    Ok(())
}

async fn run_agent_command(
    command: Command,
    json: bool,
    system: &Connection,
    agent: &Agent1Proxy<'_>,
) -> anyhow::Result<()> {
    match command {
        Command::Status => {
            let raw = agent.list_sessions().await?;
            print_json_or(json, &raw, |v| {
                for s in v.as_array().into_iter().flatten() {
                    println!(
                        "sessão {:<6} uid {:<6} {:<22} {:<20} {}",
                        s["session_id"].as_str().unwrap_or("?"),
                        s["uid"],
                        s["handoff"].as_str().unwrap_or("?"),
                        s["privacy"].as_str().unwrap_or("?"),
                        s["reason"].as_str().unwrap_or("")
                    );
                }
            })?;
        }
        Command::Capabilities => {
            let raw = agent.get_capabilities().await?;
            if json {
                println!("{raw}");
            } else {
                print_capabilities(&serde_json::from_str(&raw)?);
            }
        }
        Command::Diagnose => {
            let raw = agent.diagnose().await?;
            print_json_or(json, &raw, |v| {
                if let Some(err) = v["matrix_error"].as_str() {
                    println!("Matriz: {err}");
                }
                for ep in v["endpoints"].as_array().into_iter().flatten() {
                    println!(
                        "endpoint {} ({} / {}) porta {} habilitado={} escutando={} problema={}",
                        ep["id"].as_str().unwrap_or("?"),
                        ep["backend"].as_str().unwrap_or("?"),
                        ep["mode"].as_str().unwrap_or("?"),
                        ep["port"],
                        ep["enabled"],
                        ep["listening"],
                        ep["capability_problem"].as_str().unwrap_or("-")
                    );
                }
                // Sem estas notas, a porta fechada pela zona não confiável não aparecia no terminal, só no app
                // (T-230).
                for note in v["firewall"]["notes"].as_array().into_iter().flatten() {
                    println!("Firewall: {}", note.as_str().unwrap_or("?"));
                }
                for r in v["remediation"].as_array().into_iter().flatten() {
                    println!(
                        "[{}] {} {}",
                        r["code"].as_str().unwrap_or("?"),
                        r["message"].as_str().unwrap_or(""),
                        r["detail"].as_str().unwrap_or("")
                    );
                }
            })?;
        }
        Command::Endpoints(cmd) => match cmd {
            EndpointsCmd::List => println!("{}", agent.list_endpoints().await?),
            EndpointsCmd::Add {
                id,
                backend,
                modes,
                port,
                bind,
                owner_uid,
                opt_in,
                system_login,
            } => {
                // Na ordem dos modos o privado vem primeiro: ele é o padrão de quem não escolhe.
                let mut modes: Vec<SessionMode> = modes.into_iter().map(Into::into).collect();
                modes.sort();
                modes.dedup();
                let extra_modes = modes.split_off(1);
                let spec = EndpointSpec {
                    id,
                    bind: bind.parse::<BindAddress>().map_err(anyhow::Error::msg)?,
                    port,
                    backend: backend.into(),
                    mode: modes[0],
                    extra_modes,
                    owner_uid,
                    explicit_opt_in: opt_in,
                    enabled: true,
                    system_login,
                };
                let raw = agent
                    .provision_endpoint(&serde_json::to_string(&spec)?)
                    .await?;
                let v: Value = serde_json::from_str(&raw)?;
                println!(
                    "Endpoint {} provisionado.",
                    v["endpoint"].as_str().unwrap_or("?")
                );
                if let Some(fp) = v["certificate_sha256"].as_str() {
                    println!(
                        "Certificado SHA-256: {}",
                        everydesk_core::cert::format_fingerprint(fp)
                    );
                }
                if let Some(user) = v["transport_username"].as_str() {
                    println!("Usuário NLA: {user}");
                }
                if let Some(pw) = v["transport_password"].as_str() {
                    println!("Senha de transporte NLA (exibida uma única vez): {pw}");
                }
                if spec.backend == BackendId::Everydesk {
                    println!(
                        "Entra-se com o usuário e a senha da conta do titular. Se ela ainda não foi digitada \
                         desde a criação do endpoint, confirme com `everydeskctl account-password confirm`."
                    );
                }
                if spec.system_login {
                    println!(
                        "O titular também entra com a senha da própria conta. Sem NLA neste endpoint: no app, \
                         marque \"Entrar com a senha da conta do computador\" no perfil da conexão."
                    );
                }
                if spec.modes().any(SessionMode::is_separate_session) {
                    println!(
                        "Atenção: este endpoint cria ou retoma uma sessão SEPARADA da tela física; \
                         não é a sessão em uso no computador."
                    );
                }
                let caps: Value = serde_json::from_str(&agent.get_capabilities().await?)?;
                let without_nla = caps["backends"].as_array().is_some_and(|list| {
                    list.iter().any(|b| {
                        b["backend"].as_str() == Some(spec.backend.as_str())
                            && b["transport_nla"].as_bool() == Some(false)
                    })
                });
                if without_nla {
                    println!(
                        "{}: clientes EveryDesk recusam este endpoint; clientes Microsoft conectam com NLA desligado.",
                        ReasonCode::BackendNoNla.code()
                    );
                }
            }
            EndpointsCmd::Enable { id } => agent.set_endpoint_enabled(&id, true).await?,
            EndpointsCmd::Disable { id } => agent.set_endpoint_enabled(&id, false).await?,
            EndpointsCmd::Remove { id } => agent.remove_endpoint(&id).await?,
        },
        Command::Unattended(cmd) => match cmd {
            UnattendedCmd::Enable {
                uids,
                gids,
                networks,
                windows,
                yes,
            } => {
                println!("{UNATTENDED_NOTICE}\n");
                if !yes && !confirm("Digite ACEITO para habilitar:")? {
                    bail!("aceite não confirmado; nada foi alterado");
                }
                let config = UnattendedConfig {
                    enabled: true,
                    acknowledgement: None,
                    allowed_uids: uids,
                    allowed_gids: gids,
                    source_networks: networks,
                    time_windows: windows
                        .iter()
                        .map(|w| parse_window(w))
                        .collect::<anyhow::Result<_>>()?,
                };
                let request = serde_json::json!({
                    "config": config,
                    "acknowledgement_text": UNATTENDED_NOTICE,
                    "acknowledgement_version": UNATTENDED_NOTICE_VERSION,
                });
                agent.set_unattended_access(&request.to_string()).await?;
                println!("Acesso não assistido habilitado.");
            }
            UnattendedCmd::Disable => {
                let request = serde_json::json!({"config": UnattendedConfig::default()});
                agent.set_unattended_access(&request.to_string()).await?;
                println!("Acesso não assistido desabilitado.");
            }
        },
        Command::Share(cmd) => {
            let session = own_session(system).await?;
            match cmd {
                ShareCmd::Request { scope, minutes } => {
                    let scope = match scope {
                        ScopeArg::ViewOnly => "view_only",
                        ScopeArg::Control => "control",
                    };
                    let state = agent
                        .request_physical_share(&session, scope, minutes.saturating_mul(60))
                        .await?;
                    println!(
                        "Compartilhamento ativo: {state}. Revogue com `everydeskctl share revoke`."
                    );
                }
                ShareCmd::Revoke => {
                    agent.revoke_physical_share(&session).await?;
                    println!(
                        "Compartilhamento revogado; a sessão volta ao modo privado após verificação."
                    );
                }
            }
        }
        Command::Audit { all, limit } => {
            let raw = agent.read_audit(all, limit).await?;
            print_json_or(json, &raw, |v| {
                for e in v.as_array().into_iter().flatten() {
                    println!(
                        "{} {:<8} {:<10} {:<28} {}",
                        e["ts"].as_str().unwrap_or("?"),
                        e["severity"].as_str().unwrap_or("?"),
                        e["component"].as_str().unwrap_or("?"),
                        e["event"].as_str().unwrap_or("?"),
                        e["code"].as_str().unwrap_or("")
                    );
                }
            })?;
        }
        Command::Enroll { url } => {
            let mut token = String::new();
            if io::IsTerminal::is_terminal(&io::stdin()) {
                eprint!("Token de enrollment: ");
            }
            io::stdin().lock().read_line(&mut token)?;
            let token = token.trim();
            if token.is_empty() {
                bail!("token vazio");
            }
            let device_id = agent.enroll(&url, token).await?;
            println!("Host registrado no Control Plane (dispositivo {device_id}).");
        }
        Command::CpStatus => {
            let raw = agent.control_plane_status().await?;
            print_json_or(json, &raw, |v| {
                if v["enrolled"] != true {
                    println!("Host não registrado no Control Plane (operação somente local).");
                    return;
                }
                println!("Control Plane: {}", v["url"].as_str().unwrap_or("?"));
                println!("Dispositivo:   {}", v["device_id"].as_str().unwrap_or("?"));
                println!(
                    "Último heartbeat: {}",
                    v["last_heartbeat_ok"].as_str().unwrap_or("nunca")
                );
                match v["policy_id"].as_str() {
                    Some(id) => println!("Política do CP: {id} (versão {})", v["policy_version"]),
                    None => println!("Política do CP: ainda não aplicada (vale a local)"),
                }
                if v["device_revoked"] == true {
                    println!("ATENÇÃO: dispositivo revogado no Control Plane.");
                }
                if let Some(e) = v["last_error"].as_str() {
                    println!("Último erro: {e}");
                }
            })?;
        }
        Command::Deprovision { yes } => {
            if !yes && !confirm("Todos os endpoints serão fechados. Digite ACEITO para continuar:")?
            {
                bail!("operação cancelada");
            }
            let raw = agent.deprovision().await?;
            print_json_or(json, &raw, |v| {
                println!("Endpoints fechados: {}", v["endpoints_closed"]);
                if v["termsrv_keytab_removed"] == true {
                    println!("Keytab do TERMSRV apagada.");
                }
                if v["pending_user_configs"]
                    .as_array()
                    .is_some_and(|a| !a.is_empty())
                {
                    println!(
                        "Agente de sessão ausente para os UIDs {}: o original do KRdp está em \
                         ~/.config/krdpserverrc.everydesk-backup de cada um.",
                        v["pending_user_configs"]
                    );
                }
                for e in v["errors"].as_array().into_iter().flatten() {
                    println!("erro: {}", e.as_str().unwrap_or(""));
                }
            })?;
        }
        Command::Matrix(MatrixCmd::Update) => {
            let raw = agent.update_matrix().await?;
            print_json_or(json, &raw, |v| match v["outcome"].as_str() {
                Some("installed") => println!(
                    "Matriz série {} instalada e verificada ({} entradas; série anterior: {}).",
                    v["serial"], v["entries"], v["previous"]
                ),
                _ => println!("Matriz em dia (série {}).", v["serial"]),
            })?;
        }
        Command::Matrix(MatrixCmd::Rollback) => {
            if !confirm("A matriz anterior volta a valer. Digite ACEITO para continuar:")? {
                bail!("operação cancelada");
            }
            let raw = agent.rollback_matrix().await?;
            print_json_or(json, &raw, |v| {
                println!(
                    "Matriz revertida da série {} para a {}; a série {} só volta com uma maior.",
                    v["from"], v["to"], v["from"]
                );
            })?;
        }
        Command::Matrix(MatrixCmd::Status) => {
            let raw = agent.matrix_status().await?;
            print_json_or(json, &raw, |v| {
                println!(
                    "Matriz vigente: série {} ({}), {} entradas.",
                    v["active_serial"],
                    v["origin"].as_str().unwrap_or("?"),
                    v["entries"]
                );
                if let Some(e) = v["error"].as_str() {
                    println!("Erro: {e}");
                }
                match v["channel_url"].as_str() {
                    Some(url) => {
                        println!("Canal: {url}");
                        let ch = &v["channel"];
                        println!(
                            "Última consulta: {}",
                            ch["last_check_at"].as_str().unwrap_or("nunca")
                        );
                        if let Some(e) = ch["last_error"].as_str() {
                            println!("Último erro do canal: {e}");
                        }
                        if !ch["blocked_serial"].is_null() {
                            println!("Série bloqueada por rollback: {}", ch["blocked_serial"]);
                        }
                    }
                    None => println!("Canal: não configurado (vale só a matriz do pacote)."),
                }
            })?;
        }
        Command::AccountPassword(cmd) => account_password(cmd, json, agent).await?,
        Command::Probe
        | Command::Matrix(MatrixCmd::Verify { .. })
        | Command::Policy(_)
        | Command::Power(_)
        | Command::Domain(_)
        | Command::Update(_) => {
            unreachable!("tratados sem o agente")
        }
    }
    Ok(())
}

/// Chave pública de release embutida no build oficial; builds locais usam só o diretório de chaves.
const BUILTIN_RELEASE_KEY: Option<&str> = option_env!("EVERYDESK_RELEASE_PUBKEY");
const RELEASE_KEYS_DIR: &str = "/etc/everydesk/update-keys.d";
const AGENT_CONFIG: &str = "/etc/everydesk/agent.toml";

/// Consulta sem privilégio e sem o agente: só lê o manifesto assinado e compara com esta versão.
async fn update_check(
    url: Option<String>,
    key: Option<PathBuf>,
    product: &str,
    channel: &str,
    json: bool,
) -> anyhow::Result<()> {
    let url = match url {
        Some(url) => url,
        None => configured_manifest_url(std::fs::read_to_string(AGENT_CONFIG))?,
    };
    let mut keys = everydesk_update::ReleaseKeys::new();
    match key {
        Some(path) => keys.add_public_key_file(&std::fs::read_to_string(path)?)?,
        None => {
            if let Some(builtin) = BUILTIN_RELEASE_KEY {
                keys.add_base64(builtin)?;
            }
            keys.load_dir(std::path::Path::new(RELEASE_KEYS_DIR));
        }
    }
    let client = everydesk_update::fetch::http_client()?;
    let manifest = everydesk_update::manifest::fetch_verified(&client, &url, &keys).await?;
    let current = semver::Version::parse(env!("CARGO_PKG_VERSION"))?;
    let decision = manifest.evaluate(&everydesk_update::Expectation::now(
        product, channel, &current,
    ))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&decision)?);
        return Ok(());
    }
    match decision {
        everydesk_update::Decision::UpToDate => println!("Atualizado ({current})."),
        everydesk_update::Decision::Update { version, mandatory } => println!(
            "Versão {version} disponível{} (instalada: {current}). Atualize pelo repositório \
             assinado: `sudo dnf upgrade everydesk` (Fedora) ou `sudo apt upgrade` (KDE Neon).",
            if mandatory { ", obrigatória" } else { "" }
        ),
        everydesk_update::Decision::Rollback { version, reason } => println!(
            "O canal recomenda voltar para {version}: {reason}. Use o gerenciador de pacotes \
             (`sudo dnf downgrade everydesk` ou `sudo apt install everydesk={version}`)."
        ),
    }
    Ok(())
}

fn configured_manifest_url(read: io::Result<String>) -> anyhow::Result<String> {
    let text = match read {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            bail!("não foi possível ler {AGENT_CONFIG} ({e}): rode com sudo ou informe --url")
        }
    };
    toml::from_str::<toml::Table>(&text)
        .ok()
        .and_then(|t| t.get("update_manifest_url")?.as_str().map(str::to_owned))
        .context("informe --url ou configure update_manifest_url em /etc/everydesk/agent.toml")
}

fn toml_policy(policy: &everydesk_core::policy::PolicyDocument) -> anyhow::Result<String> {
    Ok(format!(
        "# Política do agente EveryDesk. Invariantes de privacidade aparecem só para auditoria:\n\
         # o agente recusa o arquivo se algum deles for false.\n{}",
        toml::to_string(policy)?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nm_uuid_never_looks_like_an_option() {
        assert!(valid_nm_uuid("0c7f6a3e-1b2c-4d5e-8f90-123456789abc"));
        assert!(!valid_nm_uuid("--help"));
        assert!(!valid_nm_uuid("uuid; rm"));
        assert!(!valid_nm_uuid(""));
    }

    #[test]
    fn window_parsing() {
        let w = parse_window("seg,ter,qua:08:00-18:00").unwrap();
        assert_eq!(w.days.len(), 3);
        assert_eq!(w.start.to_string(), "08:00");
        assert!(parse_window("xyz:08:00-18:00").is_err());
        assert!(parse_window("seg08:00").is_err());
    }

    #[test]
    fn default_policies_round_trip_through_toml() {
        use everydesk_core::policy::{PolicyDocument, PolicyProfile};
        for profile in [PolicyProfile::Personal, PolicyProfile::Corporate] {
            let text = toml_policy(&PolicyDocument::defaults(profile)).unwrap();
            assert_eq!(PolicyDocument::from_toml(&text).unwrap().profile, profile);
        }
    }

    #[test]
    fn password_from_stdin_keeps_everything_but_the_line_end() {
        let read = |text: &str| read_password(&mut text.as_bytes(), true);
        assert_eq!(
            read("senha com espaço \n").unwrap().as_str(),
            "senha com espaço "
        );
        assert_eq!(read("senha\r\n").unwrap().as_str(), "senha");
        assert_eq!(read("senha").unwrap().as_str(), "senha");
        assert!(read("\n").is_err());
        assert!(read("").is_err());
    }

    /// /etc/everydesk é root:everydesk 0750: sem sudo o agent.toml não abre, e a mensagem mandava configurar
    /// uma URL que já está lá.
    #[test]
    fn unreadable_agent_config_is_not_reported_as_unconfigured() {
        let denied =
            configured_manifest_url(Err(io::ErrorKind::PermissionDenied.into())).unwrap_err();
        assert!(denied.to_string().contains("sudo"), "{denied}");
        let missing = configured_manifest_url(Err(io::ErrorKind::NotFound.into())).unwrap_err();
        assert!(
            missing
                .to_string()
                .contains("configure update_manifest_url")
        );
        let configured = configured_manifest_url(Ok(
            "update_manifest_url = \"https://u.example/m.json\"\n".into(),
        ));
        assert_eq!(configured.unwrap(), "https://u.example/m.json");
    }

    #[test]
    fn cli_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
