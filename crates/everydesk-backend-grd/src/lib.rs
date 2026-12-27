//! Adaptador gnome-remote-desktop. O Desktop Sharing stock espelha a console e por isso
//! nunca atende PRIVATE_EXISTING. Dois perfis, cada um com porta, certificado e credencial próprios:
//! login remoto do sistema (GDM, `grdctl --system`, REMOTE_LOGIN) e headless do usuário
//! (`grdctl --headless`, VIRTUAL_HEADLESS), este executado pelo agente de sessão dentro da sessão headless.

pub mod user;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use everydesk_core::backend::{
    BackendError, BackendEventStream, BackendProbe, ProvisionMaterial, SessionBackend,
    UserSessionBridge, Zeroizing,
};
use everydesk_core::capability::CapabilityStatus;
use everydesk_core::endpoint::{BindAddress, EndpointSpec};
use everydesk_core::fsm::{TerminateReason, TransportId};
use everydesk_core::mode::{BackendId, Feature, SessionMode, ShareMode};
use everydesk_core::reason::ReasonCode;
use everydesk_probe::exec::CommandRunner;
use everydesk_probe::packages::{self, names};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

pub const SYSTEM_UNIT: &str = "gnome-remote-desktop.service";
/// Unit de sistema do GDM que abre uma sessão GNOME headless para o usuário (`%i` = nome do usuário).
pub const HEADLESS_SESSION_UNIT: &str = "gnome-headless-session@";
pub const HEADLESS_USER_UNIT: &str = "gnome-remote-desktop-headless.service";
const DAEMON_PATHS: &[&str] = &[
    "usr/libexec/gnome-remote-desktop-daemon",
    "usr/lib/gnome-remote-desktop-daemon",
];
const BRIDGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Comando planejado; o stdin carrega a senha para que ela nunca apareça em `/proc/<pid>/cmdline`.
#[derive(Clone, PartialEq, Eq)]
pub struct PlannedCommand {
    pub program: &'static str,
    pub args: Vec<String>,
    pub stdin: Option<String>,
}

impl std::fmt::Debug for PlannedCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlannedCommand")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("stdin", &self.stdin.as_ref().map(|_| "<redigido>"))
            .finish()
    }
}

/// Perfil do `grdctl`: `--system` (GDM) ou `--headless` (sessão headless do usuário).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrdProfile {
    System,
    Headless,
}

impl GrdProfile {
    const fn flag(self) -> &'static str {
        match self {
            Self::System => "--system",
            Self::Headless => "--headless",
        }
    }
}

pub fn grdctl(profile: GrdProfile, args: &[&str]) -> PlannedCommand {
    PlannedCommand {
        program: "grdctl",
        args: std::iter::once(profile.flag())
            .chain(args.iter().copied())
            .map(str::to_owned)
            .collect(),
        stdin: None,
    }
}

fn systemctl(args: &[&str]) -> PlannedCommand {
    PlannedCommand {
        program: "systemctl",
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        stdin: None,
    }
}

/// Configuração de um perfil: porta fixa (sem negociação), certificado do agente e credencial de transporte.
pub fn profile_plan(
    profile: GrdProfile,
    port: u16,
    cert: &str,
    key: &str,
    username: &str,
    password: &str,
) -> Vec<PlannedCommand> {
    let port = port.to_string();
    let mut credentials = grdctl(profile, &["rdp", "set-credentials", username]);
    credentials.stdin = Some(format!("{password}\n"));
    vec![
        grdctl(profile, &["rdp", "set-port", &port]),
        // Sem negociação: o endpoint escuta exatamente na porta provisionada ou falha visivelmente.
        grdctl(profile, &["rdp", "disable-port-negotiation"]),
        grdctl(profile, &["rdp", "set-tls-cert", cert]),
        grdctl(profile, &["rdp", "set-tls-key", key]),
        credentials,
        grdctl(profile, &["rdp", "disable-view-only"]),
    ]
}

const SHARE_UNSUPPORTED: CapabilityStatus = CapabilityStatus::Unsupported {
    reason: ReasonCode::PrivShareUnsupported,
};

/// Plano puro do login remoto de sistema, separado da execução para ser testável sem tocar no sistema.
pub fn provision_plan(
    endpoint: &EndpointSpec,
    material: &ProvisionMaterial,
) -> Result<Vec<PlannedCommand>, BackendError> {
    check_endpoint(endpoint)?;
    if endpoint.mode != SessionMode::RemoteLogin {
        return Err(BackendError::Unsupported(
            ReasonCode::BackendModeUnavailable,
        ));
    }
    Ok(profile_plan(
        GrdProfile::System,
        endpoint.port,
        &material.cert_path.to_string_lossy(),
        &material.key_path.to_string_lossy(),
        &material.transport_username,
        &material.transport_password,
    ))
}

/// Regras comuns aos perfis: o GRD não escolhe IP de escuta e o Desktop Sharing stock nunca é privado.
fn check_endpoint(endpoint: &EndpointSpec) -> Result<(), BackendError> {
    match endpoint.mode {
        SessionMode::RemoteLogin | SessionMode::VirtualHeadless => {}
        SessionMode::PrivateExisting => {
            return Err(BackendError::Unsupported(ReasonCode::PrivModeUnavailable));
        }
        // O Desktop Sharing stock espelha a console: fica fora até existir fluxo com consentimento presencial.
        SessionMode::SharedAssistance | SessionMode::Auto | SessionMode::Shadow => {
            return Err(BackendError::Unsupported(
                ReasonCode::BackendModeUnavailable,
            ));
        }
    }
    if matches!(endpoint.bind, BindAddress::Ip(_)) {
        return Err(BackendError::Unsupported(
            ReasonCode::BackendBindUnsupported,
        ));
    }
    Ok(())
}

/// Comandos do agente de sistema para o agente de sessão no perfil headless. As tags não colidem com as
/// do KRdp, então o agente de sessão distingue os dois pelo próprio JSON.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum GrdUserCommand {
    /// Material gerado pelo agente de sistema (a senha é exibida uma única vez ao administrador).
    GrdHeadlessProvision {
        port: u16,
        cert_pem: String,
        key_pem: String,
        username: String,
        password: String,
    },
    GrdHeadlessStart,
    GrdHeadlessStop,
    GrdHeadlessRestore,
}

impl std::fmt::Debug for GrdUserCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GrdHeadlessProvision { port, username, .. } => f
                .debug_struct("GrdHeadlessProvision")
                .field("port", port)
                .field("username", username)
                .field("key_pem", &"<redigido>")
                .field("password", &"<redigido>")
                .finish(),
            Self::GrdHeadlessStart => f.write_str("GrdHeadlessStart"),
            Self::GrdHeadlessStop => f.write_str("GrdHeadlessStop"),
            Self::GrdHeadlessRestore => f.write_str("GrdHeadlessRestore"),
        }
    }
}

#[derive(Debug)]
pub struct GrdBackend {
    runner: Arc<dyn CommandRunner>,
    root: PathBuf,
    ports: watch::Sender<Vec<u16>>,
    bridge: Option<Arc<dyn UserSessionBridge>>,
    headless_owners: Mutex<HashMap<String, u32>>,
    system_enabled: Mutex<Vec<String>>,
}

impl GrdBackend {
    pub fn new(runner: Arc<dyn CommandRunner>, root: PathBuf) -> Self {
        let (ports, _) = watch::channel(Vec::new());
        Self {
            runner,
            root,
            ports,
            bridge: None,
            headless_owners: Mutex::new(HashMap::new()),
            system_enabled: Mutex::new(Vec::new()),
        }
    }

    /// O perfil headless roda como o usuário: sem a ponte para o agente de sessão ele fica indisponível.
    pub fn with_bridge(mut self, bridge: Arc<dyn UserSessionBridge>) -> Self {
        self.bridge = Some(bridge);
        self
    }

    async fn execute(&self, plan: &[PlannedCommand]) -> Result<(), BackendError> {
        execute_plan(self.runner.as_ref(), plan).await
    }

    fn watch_port(&self, port: u16, watch: bool) {
        self.ports.send_modify(|ports| {
            ports.retain(|p| *p != port);
            if watch {
                ports.push(port);
            }
        });
    }

    async fn send_user(&self, uid: u32, command: &GrdUserCommand) -> Result<(), BackendError> {
        let bridge = self.bridge.as_ref().ok_or_else(|| {
            BackendError::Other("perfil headless do GRD exige o agente de sessão".to_owned())
        })?;
        // O comando de provisionamento carrega chave privada e credencial: zerado ao sair de escopo.
        let json = Zeroizing::new(
            serde_json::to_string(command).map_err(|e| BackendError::Other(e.to_string()))?,
        );
        bridge.send_raw(uid, json, BRIDGE_TIMEOUT).await.map(drop)
    }

    fn headless_owner(endpoint: &EndpointSpec) -> Result<u32, BackendError> {
        endpoint
            .owner_uid
            .ok_or_else(|| BackendError::Other("perfil headless do GRD exige owner_uid".to_owned()))
    }

    async fn provision_headless(
        &self,
        endpoint: &EndpointSpec,
        material: &ProvisionMaterial,
    ) -> Result<(), BackendError> {
        let uid = Self::headless_owner(endpoint)?;
        // Reaplicação (boot, novo registro do agente de sessão): o GRD já guarda a credencial do perfil.
        if material.transport_password.is_empty() {
            return Ok(());
        }
        let cert_pem = std::fs::read_to_string(&material.cert_path)?;
        let key_pem = std::fs::read_to_string(&material.key_path)?;
        self.send_user(
            uid,
            &GrdUserCommand::GrdHeadlessProvision {
                port: endpoint.port,
                cert_pem,
                key_pem,
                username: material.transport_username.clone(),
                password: material.transport_password.clone(),
            },
        )
        .await?;
        if let Ok(mut owners) = self.headless_owners.lock() {
            owners.insert(endpoint.id.clone(), uid);
        }
        Ok(())
    }

    async fn set_headless_enabled(
        &self,
        endpoint: &EndpointSpec,
        enabled: bool,
    ) -> Result<(), BackendError> {
        let uid = Self::headless_owner(endpoint)?;
        if enabled {
            // O GNOME não roda duas sessões do mesmo usuário: com o titular na console, a headless conflitaria.
            if owner_on_console(uid).await? {
                return Err(BackendError::Unsupported(
                    ReasonCode::BackendModeUnavailable,
                ));
            }
            let user = user_name(uid).ok_or_else(|| {
                BackendError::Other(format!("UID {uid} sem nome resolvível via NSS"))
            })?;
            // A sessão headless sobe sem login presencial; o acesso continua exigindo a credencial do perfil.
            self.execute(&[systemctl(&["start", &headless_session_unit(&user)])])
                .await?;
            // No boot o agente de sessão ainda não existe: o perfil sobe quando ele se registrar.
            if let Err(e) = self.send_user(uid, &GrdUserCommand::GrdHeadlessStart).await {
                tracing::info!(endpoint = %endpoint.id, error = %e, "perfil headless pendente do agente de sessão");
            }
            if let Ok(mut owners) = self.headless_owners.lock() {
                owners.insert(endpoint.id.clone(), uid);
            }
        } else {
            // A sessão headless continua: encerrá-la perderia trabalho não salvo; só o acesso remoto para.
            // O titular segue registrado para a desinstalação ainda devolver o perfil.
            self.send_user(uid, &GrdUserCommand::GrdHeadlessStop)
                .await?;
        }
        self.watch_port(endpoint.port, enabled);
        Ok(())
    }
}

/// Consulta própria ao logind: só endpoints headless precisam dela, e sem resposta não há como provar a ausência.
async fn owner_on_console(uid: u32) -> Result<bool, BackendError> {
    let unavailable = |e: zbus::Error| BackendError::Other(format!("logind indisponível: {e}"));
    let logind = everydesk_probe::logind::Logind::system()
        .await
        .map_err(unavailable)?;
    let sessions = logind.sessions().await.map_err(unavailable)?;
    Ok(sessions
        .iter()
        .any(|s| s.uid == uid && s.is_user_class() && s.is_graphical() && s.on_physical_seat()))
}

pub fn headless_session_unit(user: &str) -> String {
    format!("{HEADLESS_SESSION_UNIT}{user}.service")
}

fn user_name(uid: u32) -> Option<String> {
    nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
        .ok()
        .flatten()
        .map(|u| u.name)
}

pub async fn execute_plan(
    runner: &dyn CommandRunner,
    plan: &[PlannedCommand],
) -> Result<(), BackendError> {
    for cmd in plan {
        let args: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
        let out = runner
            .run(cmd.program, &args, cmd.stdin.as_deref().map(str::as_bytes))
            .await?;
        if !out.success() {
            return Err(BackendError::Command {
                program: format!(
                    "{} {}",
                    cmd.program,
                    cmd.args.first().cloned().unwrap_or_default()
                ),
                status: out.status,
                // stderr pode ecoar a entrada; a camada de auditoria redige segredos conhecidos antes de gravar.
                stderr: out.stderr.trim().chars().take(300).collect(),
            });
        }
    }
    Ok(())
}

#[async_trait]
impl SessionBackend for GrdBackend {
    fn id(&self) -> BackendId {
        BackendId::Grd
    }

    async fn probe(&self) -> BackendProbe {
        let manager = packages::detect(&self.root);
        let version = packages::installed_version(self.runner.as_ref(), manager, names::GRD).await;
        let daemon = DAEMON_PATHS.iter().any(|p| self.root.join(p).exists());
        let installed = version.is_some() || daemon;
        BackendProbe {
            backend: BackendId::Grd,
            installed,
            version,
            result: if installed {
                Ok(())
            } else {
                Err(ReasonCode::BackendMissing)
            },
            curtain_mechanism: None,
            // Os mesmos de `check_endpoint`: o Desktop Sharing stock espelha a console.
            modes: BTreeMap::from([
                (
                    SessionMode::PrivateExisting,
                    CapabilityStatus::Unsupported {
                        reason: ReasonCode::PrivModeUnavailable,
                    },
                ),
                (
                    SessionMode::SharedAssistance,
                    CapabilityStatus::Unsupported {
                        reason: ReasonCode::BackendModeUnavailable,
                    },
                ),
                (SessionMode::RemoteLogin, CapabilityStatus::Supported),
                (SessionMode::VirtualHeadless, CapabilityStatus::Supported),
            ]),
            features: BTreeMap::from([
                (Feature::SharedAssistanceInPlace, SHARE_UNSUPPORTED),
                (Feature::SharedAssistanceReconnect, SHARE_UNSUPPORTED),
            ]),
            transport_nla: Some(true),
            notes: vec![
                "Desktop Sharing stock espelha a console física; não atende PRIVATE_EXISTING."
                    .to_owned(),
                "PRIVATE_EXISTING exige o handoff Mutter/GDM/GRD, que o GNOME ainda não tem (T-016)."
                    .to_owned(),
                "REMOTE_LOGIN (GDM) e VIRTUAL_HEADLESS (sessão headless do titular) criam sessão separada da console."
                    .to_owned(),
                "O GNOME não roda duas sessões do mesmo usuário: VIRTUAL_HEADLESS pressupõe o titular fora da console."
                    .to_owned(),
            ],
        }
    }

    async fn provision(
        &self,
        endpoint: &EndpointSpec,
        material: &ProvisionMaterial,
    ) -> Result<(), BackendError> {
        check_endpoint(endpoint)?;
        match endpoint.mode {
            SessionMode::VirtualHeadless => self.provision_headless(endpoint, material).await,
            _ => {
                let plan = provision_plan(endpoint, material)?;
                self.execute(&plan).await
            }
        }
    }

    async fn set_enabled(
        &self,
        endpoint: &EndpointSpec,
        enabled: bool,
    ) -> Result<(), BackendError> {
        check_endpoint(endpoint)?;
        if endpoint.mode == SessionMode::VirtualHeadless {
            return self.set_headless_enabled(endpoint, enabled).await;
        }
        // O polkit concede `manage-units` (start/stop) e não `manage-unit-files` (enable): a persistência entre
        // boots é do agente, que reabre os endpoints habilitados ao iniciar.
        let plan = if enabled {
            vec![
                grdctl(GrdProfile::System, &["rdp", "enable"]),
                systemctl(&["start", SYSTEM_UNIT]),
            ]
        } else {
            vec![
                systemctl(&["stop", SYSTEM_UNIT]),
                grdctl(GrdProfile::System, &["rdp", "disable"]),
            ]
        };
        self.execute(&plan).await?;
        if let Ok(mut on) = self.system_enabled.lock() {
            on.retain(|id| *id != endpoint.id);
            if enabled {
                on.push(endpoint.id.clone());
            }
        }
        self.watch_port(endpoint.port, enabled);
        Ok(())
    }

    fn subscribe(&self) -> BackendEventStream {
        everydesk_probe::transport::spawn(
            self.root.clone(),
            self.ports.subscribe(),
            Duration::from_millis(500),
        )
    }

    async fn terminate_remote(
        &self,
        _transport: Option<&TransportId>,
        _reason: TerminateReason,
    ) -> Result<(), BackendError> {
        // O GRD não encerra uma conexão isolada pela CLI; reiniciar o daemon derruba todos os transportes.
        // `try-restart` não sobe um daemon parado quando o fail-closed varre todos os backends.
        self.execute(&[systemctl(&["try-restart", SYSTEM_UNIT])])
            .await
    }

    async fn set_share_mode(&self, _mode: ShareMode) -> Result<(), BackendError> {
        Err(BackendError::Unsupported(ReasonCode::PrivShareUnsupported))
    }

    async fn deprovision(&self) -> Result<(), BackendError> {
        let mut owners: Vec<u32> = self
            .headless_owners
            .lock()
            .map(|o| o.values().copied().collect())
            .unwrap_or_default();
        owners.sort_unstable();
        owners.dedup();
        let mut errors = Vec::new();
        for uid in owners {
            if let Err(e) = self
                .send_user(uid, &GrdUserCommand::GrdHeadlessRestore)
                .await
            {
                errors.push(format!("UID {uid}: {e}"));
            }
        }
        if let Ok(mut known) = self.headless_owners.lock() {
            known.clear();
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(BackendError::Other(format!(
                "perfil headless não restaurado: {}",
                errors.join("; ")
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use everydesk_core::endpoint::BindAddress;
    use everydesk_probe::exec::FakeRunner;

    use super::*;

    fn endpoint(mode: SessionMode) -> EndpointSpec {
        EndpointSpec {
            id: "login".into(),
            bind: BindAddress::Any,
            port: 3390,
            backend: BackendId::Grd,
            mode,
            extra_modes: Vec::new(),
            owner_uid: None,
            explicit_opt_in: true,
            enabled: true,
            system_login: false,
        }
    }

    fn material() -> ProvisionMaterial {
        ProvisionMaterial {
            cert_path: "/var/lib/everydesk/certs/grd.crt".into(),
            key_path: "/var/lib/everydesk/certs/grd.key".into(),
            transport_username: "everydesk".into(),
            transport_password: "transporte-forte-123".into(),
        }
    }

    #[derive(Debug, Default)]
    struct RecordingBridge {
        sent: Mutex<Vec<(u32, String)>>,
    }

    #[async_trait]
    impl UserSessionBridge for RecordingBridge {
        async fn send_raw(
            &self,
            uid: u32,
            command_json: Zeroizing<String>,
            _timeout: Duration,
        ) -> Result<String, BackendError> {
            self.sent
                .lock()
                .unwrap()
                .push((uid, command_json.to_string()));
            Ok(String::new())
        }
    }

    #[test]
    fn password_never_goes_to_argv() {
        let plan = provision_plan(&endpoint(SessionMode::RemoteLogin), &material()).unwrap();
        for cmd in &plan {
            assert!(cmd.args.iter().all(|a| !a.contains("transporte-forte-123")));
            assert!(cmd.args.first().is_some_and(|a| a == "--system"));
        }
        let creds = plan
            .iter()
            .find(|c| c.args.contains(&"set-credentials".to_owned()))
            .unwrap();
        assert_eq!(creds.stdin.as_deref(), Some("transporte-forte-123\n"));
        assert!(!format!("{creds:?}").contains("transporte-forte-123"));
    }

    #[test]
    fn private_existing_and_stock_sharing_are_refused() {
        assert!(matches!(
            provision_plan(&endpoint(SessionMode::PrivateExisting), &material()),
            Err(BackendError::Unsupported(ReasonCode::PrivModeUnavailable))
        ));
        assert!(matches!(
            provision_plan(&endpoint(SessionMode::SharedAssistance), &material()),
            Err(BackendError::Unsupported(
                ReasonCode::BackendModeUnavailable
            ))
        ));
    }

    #[test]
    fn specific_bind_address_is_refused() {
        let mut ep = endpoint(SessionMode::RemoteLogin);
        ep.bind = BindAddress::Ip("10.0.0.5".parse().unwrap());
        assert!(matches!(
            provision_plan(&ep, &material()),
            Err(BackendError::Unsupported(
                ReasonCode::BackendBindUnsupported
            ))
        ));
    }

    #[tokio::test]
    async fn provision_executes_plan_in_order() {
        let fake = Arc::new(FakeRunner::new());
        for line in [
            "grdctl --system rdp set-port 3390",
            "grdctl --system rdp disable-port-negotiation",
            "grdctl --system rdp set-tls-cert /var/lib/everydesk/certs/grd.crt",
            "grdctl --system rdp set-tls-key /var/lib/everydesk/certs/grd.key",
            "grdctl --system rdp set-credentials everydesk",
            "grdctl --system rdp disable-view-only",
        ] {
            fake.respond(line, 0, "");
        }
        let backend = GrdBackend::new(fake.clone(), "/".into());
        backend
            .provision(&endpoint(SessionMode::RemoteLogin), &material())
            .await
            .unwrap();
        assert_eq!(fake.calls().len(), 6);
        assert_eq!(
            fake.stdin_commands(),
            ["grdctl --system rdp set-credentials everydesk"]
        );
    }

    #[tokio::test]
    async fn system_profile_uses_start_stop_and_try_restart() {
        let fake = Arc::new(FakeRunner::new());
        for line in [
            "grdctl --system rdp enable",
            "systemctl start gnome-remote-desktop.service",
            "systemctl stop gnome-remote-desktop.service",
            "grdctl --system rdp disable",
            "systemctl try-restart gnome-remote-desktop.service",
        ] {
            fake.respond(line, 0, "");
        }
        let backend = GrdBackend::new(fake.clone(), "/".into());
        let ep = endpoint(SessionMode::RemoteLogin);
        backend.set_enabled(&ep, true).await.unwrap();
        backend.set_enabled(&ep, false).await.unwrap();
        backend
            .terminate_remote(None, TerminateReason::Reclaim)
            .await
            .unwrap();
        assert_eq!(
            fake.calls(),
            [
                "grdctl --system rdp enable",
                "systemctl start gnome-remote-desktop.service",
                "systemctl stop gnome-remote-desktop.service",
                "grdctl --system rdp disable",
                "systemctl try-restart gnome-remote-desktop.service",
            ]
        );
    }

    #[tokio::test]
    async fn failing_command_stops_the_plan() {
        let fake = Arc::new(FakeRunner::new());
        fake.respond("grdctl --system rdp set-port 3390", 1, "");
        let backend = GrdBackend::new(fake.clone(), "/".into());
        let err = backend
            .provision(&endpoint(SessionMode::RemoteLogin), &material())
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::Command { status: 1, .. }));
        assert_eq!(fake.calls().len(), 1);
    }

    #[tokio::test]
    async fn headless_profile_goes_to_the_owner_session_agent() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("h.crt");
        let key = dir.path().join("h.key");
        std::fs::write(&cert, "CERT").unwrap();
        std::fs::write(&key, "KEY").unwrap();
        let bridge = Arc::new(RecordingBridge::default());
        let backend =
            GrdBackend::new(Arc::new(FakeRunner::new()), "/".into()).with_bridge(bridge.clone());
        let mut ep = endpoint(SessionMode::VirtualHeadless);
        assert!(
            backend.provision(&ep, &material()).await.is_err(),
            "sem titular não há sessão headless"
        );
        ep.owner_uid = Some(1000);
        let mut m = material();
        m.cert_path = cert;
        m.key_path = key;
        backend.provision(&ep, &m).await.unwrap();
        // Reaplicação sem material não reenvia credencial.
        let empty = ProvisionMaterial {
            transport_password: String::new(),
            ..m.clone()
        };
        backend.provision(&ep, &empty).await.unwrap();
        let sent = bridge.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        let (uid, json) = &sent[0];
        assert_eq!(*uid, 1000);
        let cmd: GrdUserCommand = serde_json::from_str(json).unwrap();
        assert!(matches!(
            cmd,
            GrdUserCommand::GrdHeadlessProvision { port: 3390, ref key_pem, .. } if key_pem == "KEY"
        ));
        assert!(!format!("{cmd:?}").contains("transporte-forte-123"));
        assert!(!format!("{cmd:?}").contains("KEY\""));
    }

    #[tokio::test]
    async fn deprovision_restores_headless_profile_even_after_disable() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("h.crt");
        let key = dir.path().join("h.key");
        std::fs::write(&cert, "CERT").unwrap();
        std::fs::write(&key, "KEY").unwrap();
        let bridge = Arc::new(RecordingBridge::default());
        let backend =
            GrdBackend::new(Arc::new(FakeRunner::new()), "/".into()).with_bridge(bridge.clone());
        let mut ep = endpoint(SessionMode::VirtualHeadless);
        ep.owner_uid = Some(1000);
        let mut m = material();
        m.cert_path = cert;
        m.key_path = key;
        backend.provision(&ep, &m).await.unwrap();
        backend.set_enabled(&ep, false).await.unwrap();
        backend.deprovision().await.unwrap();
        let cmds: Vec<GrdUserCommand> = bridge
            .sent
            .lock()
            .unwrap()
            .iter()
            .map(|(_, json)| serde_json::from_str(json).unwrap())
            .collect();
        assert_eq!(cmds.len(), 3);
        assert_eq!(cmds[1], GrdUserCommand::GrdHeadlessStop);
        assert_eq!(cmds[2], GrdUserCommand::GrdHeadlessRestore);
    }

    #[test]
    fn headless_session_unit_name() {
        assert_eq!(
            headless_session_unit("maria"),
            "gnome-headless-session@maria.service"
        );
    }

    #[tokio::test]
    async fn share_mode_is_unsupported() {
        let backend = GrdBackend::new(Arc::new(FakeRunner::new()), "/".into());
        assert!(backend.set_share_mode(ShareMode::Private).await.is_err());
    }
}
