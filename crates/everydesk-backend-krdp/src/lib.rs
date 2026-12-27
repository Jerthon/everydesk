//! Adaptador KRdp. O servidor KRdp roda na sessão do usuário, então o agente de sistema
//! comanda o agente de sessão (`user`) por uma ponte e mantém como último recurso o encerramento do processo.
//!
//! A partir do Plasma 6.8 o `krdpserverrc` tem `ExclusiveMode`: o servidor troca o seat0 para o greeter
//! (`org.freedesktop.DisplayManager.Seat.SwitchToGreeter`), cria telas virtuais para o remoto e bloqueia/
//! desbloqueia a própria sessão no logind. É a cortina `SeatSwitch` do PRIVATE_EXISTING no KDE.

pub mod user;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use everydesk_core::backend::{
    BackendError, BackendEventStream, BackendProbe, ProvisionMaterial, SessionBackend,
};
pub use everydesk_core::backend::{UserSessionBridge, Zeroizing};
use everydesk_core::capability::CapabilityStatus;
use everydesk_core::endpoint::{BindAddress, EndpointSpec};
use everydesk_core::fsm::{TerminateReason, TransportId};
use everydesk_core::mode::{BackendId, CurtainMechanism, Feature, SessionMode, ShareMode};
use everydesk_core::reason::ReasonCode;
use everydesk_core::version::Version;
use everydesk_probe::exec::CommandRunner;
use everydesk_probe::packages::{self, names};
use everydesk_probe::transport::canonical;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

pub const USER_UNIT: &str = "app-org.kde.krdpserver.service";
pub const SERVER_BINARY: &str = "krdpserver";

/// O que cada versão do KRdp sabe fazer. O mapeamento do 6.8 vem do pacote 6.8.3 (kcfg, CLI e chamadas
/// D-Bus do binário); a homologação ainda depende das PoCs (T-015, T-019).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KrdpVersionFeatures {
    /// Autenticação de usuários do sistema via PAM (`SystemUserEnabled`). Não é usada: no 6.8 ela só negocia
    /// TLS (sem NLA), e o produto usa a conta própria do KRdp com senha de transporte (ADR-023).
    pub system_user_auth: bool,
    /// Modo exclusivo (`ExclusiveMode`, Plasma 6.8+): troca de seat para o greeter.
    pub exclusive_mode: Option<CurtainMechanism>,
    pub share_in_place: bool,
    /// Compartilhamento com a tela física por `ExclusiveMode=false` + reinício do servidor (T-136).
    pub share_by_reconnect: bool,
    /// `--address` (6.8+): escuta num IP específico em vez de 0.0.0.0.
    pub bind_address: bool,
}

pub fn features_for(version: Option<&str>) -> KrdpVersionFeatures {
    let parsed = version.and_then(Version::parse_lenient);
    let at_least = |v: &str| {
        parsed
            .as_ref()
            .zip(Version::parse_lenient(v))
            .is_some_and(|(have, need)| *have >= need)
    };
    let exclusive = at_least("6.8");
    KrdpVersionFeatures {
        system_user_auth: at_least("6.7"),
        exclusive_mode: exclusive.then_some(CurtainMechanism::SeatSwitch),
        share_in_place: false,
        share_by_reconnect: exclusive,
        bind_address: exclusive,
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum KrdpCommand {
    /// Conta própria do KRdp para o titular (`Users=<titular>`, `SystemUserEnabled=false`): com PAM o
    /// KRdp 6.8 só negocia TLS e o cliente EveryDesk recusa por falta de NLA (observado em VM).
    Provision {
        port: u16,
        /// PRIVATE_EXISTING no 6.8+: monitores físicos fora e telas virtuais para o remoto.
        #[serde(default)]
        exclusive: bool,
        /// `None` mantém o padrão do KRdp (todas as interfaces).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<IpAddr>,
        /// Senha de transporte NLA gerada pelo agente de sistema (ADR-023, camada 1), gravada no chaveiro do
        /// titular no formato do qtkeychain. `None` na reaplicação: o chaveiro já tem a senha.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<Zeroizing<String>>,
        /// `SystemUserEnabled`: o titular também entra com a senha da conta. O KRdp então só negocia TLS.
        #[serde(default)]
        system_login: bool,
    },
    Start,
    Stop,
    Restart,
    RestoreConfig,
    /// Alterna o modo exclusivo com o servidor parado e o sobe de novo: o transporte cai e o titular reconecta.
    SetExclusive {
        exclusive: bool,
    },
}

impl std::fmt::Debug for KrdpCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Provision {
                port,
                exclusive,
                address,
                password,
                system_login,
            } => f
                .debug_struct("Provision")
                .field("port", port)
                .field("exclusive", exclusive)
                .field("address", address)
                .field("password", &password.as_ref().map(|_| "<redigido>"))
                .field("system_login", system_login)
                .finish(),
            Self::Start => f.write_str("Start"),
            Self::Stop => f.write_str("Stop"),
            Self::Restart => f.write_str("Restart"),
            Self::RestoreConfig => f.write_str("RestoreConfig"),
            Self::SetExclusive { exclusive } => f
                .debug_struct("SetExclusive")
                .field("exclusive", exclusive)
                .finish(),
        }
    }
}

/// Envio tipado de comandos do KRdp sobre a ponte genérica do core.
#[async_trait]
pub trait KrdpBridge {
    async fn send(
        &self,
        uid: u32,
        command: KrdpCommand,
        timeout: Duration,
    ) -> Result<String, BackendError>;
}

#[async_trait]
impl<T: UserSessionBridge + ?Sized> KrdpBridge for T {
    async fn send(
        &self,
        uid: u32,
        command: KrdpCommand,
        timeout: Duration,
    ) -> Result<String, BackendError> {
        let json = Zeroizing::new(
            serde_json::to_string(&command).map_err(|e| BackendError::Other(e.to_string()))?,
        );
        self.send_raw(uid, json, timeout).await
    }
}

const BRIDGE_TIMEOUT: Duration = Duration::from_secs(2);
/// Passa da janela de reconexão automática do cliente (15 s): quem acabou de ser derrubado não volta sozinho.
const RESTART_AFTER_TERMINATE: Duration = Duration::from_secs(20);
const KEYRING_TIMEOUT: Duration = Duration::from_secs(25);
/// Parar, editar e subir o servidor de novo leva mais que um comando simples; o broker espera essa
/// resposta sem processar outros eventos, então o limite fica curto.
const RESTART_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy)]
struct Owner {
    uid: u32,
    port: u16,
    exclusive: bool,
}

#[derive(Debug)]
pub struct KrdpBackend {
    runner: Arc<dyn CommandRunner>,
    root: PathBuf,
    bridge: Arc<dyn UserSessionBridge>,
    owners: Arc<Mutex<HashMap<String, Owner>>>,
    /// Por endpoint: o certificado mora no $HOME do titular e só o agente de sessão o lê. Volta a ser
    /// preenchido quando o agente de sessão se registra e o endpoint é reaplicado.
    certificates: Mutex<HashMap<String, String>>,
    ports: watch::Sender<Vec<u16>>,
    version: Mutex<Option<String>>,
}

impl KrdpBackend {
    pub fn new(
        runner: Arc<dyn CommandRunner>,
        root: PathBuf,
        bridge: Arc<dyn UserSessionBridge>,
    ) -> Self {
        let (ports, _) = watch::channel(Vec::new());
        Self {
            runner,
            root,
            bridge,
            owners: Arc::new(Mutex::new(HashMap::new())),
            certificates: Mutex::new(HashMap::new()),
            ports,
            version: Mutex::new(None),
        }
    }

    /// Versão vista na última sonda; sem sonda ainda, consulta o gerenciador de pacotes.
    pub async fn known_version(&self) -> Option<String> {
        if let Some(v) = self.version.lock().ok().and_then(|v| v.clone()) {
            return Some(v);
        }
        let manager = packages::detect(&self.root);
        let version = packages::installed_version(self.runner.as_ref(), manager, names::KRDP).await;
        if let (Some(v), Ok(mut cache)) = (&version, self.version.lock()) {
            *cache = Some(v.clone());
        }
        version
    }

    /// O KRdp não sabe derrubar só o cliente: encerrar o remoto é parar o servidor. Sem religar, o endpoint
    /// ficaria fechado até o próximo login do titular (visto em VM depois de uma retomada presencial).
    fn schedule_restart(&self, uid: u32) {
        let owners = Arc::clone(&self.owners);
        let bridge = Arc::clone(&self.bridge);
        tokio::spawn(async move {
            tokio::time::sleep(RESTART_AFTER_TERMINATE).await;
            // Endpoint desabilitado ou removido nesse meio-tempo fica fechado.
            let enabled = owners
                .lock()
                .is_ok_and(|o| o.values().any(|w| w.uid == uid));
            if enabled && let Err(e) = bridge.send(uid, KrdpCommand::Start, BRIDGE_TIMEOUT).await {
                tracing::warn!(uid, error = %e, "falha ao religar o KRdp depois de encerrar o remoto");
            }
        });
    }

    fn owner_uids(&self, only_exclusive: bool) -> Vec<u32> {
        let mut uids: Vec<u32> = self
            .owners
            .lock()
            .map(|o| {
                o.values()
                    .filter(|w| !only_exclusive || w.exclusive)
                    .map(|w| w.uid)
                    .collect()
            })
            .unwrap_or_default();
        uids.sort_unstable();
        uids.dedup();
        uids
    }

    /// Servidores a parar para encerrar `transport`: só o que carrega a conexão, nunca o de outro titular.
    /// Titulares na mesma porta, em IPs diferentes, se distinguem pelo UID do socket aceito, que herda o
    /// de quem escuta. Sem transporte (fail-closed, sessão encerrada) o adaptador não sabe o titular: todos.
    fn uids_to_stop(&self, transport: Option<&TransportId>) -> Result<Vec<u32>, BackendError> {
        let Some(transport) = transport else {
            return Ok(self.owner_uids(false));
        };
        let (port, remote) = parse_transport(transport).ok_or_else(|| {
            BackendError::Other(format!("transporte desconhecido: {}", transport.0))
        })?;
        let mut on_port: Vec<u32> = self
            .owners
            .lock()
            .map(|o| {
                o.values()
                    .filter(|w| w.port == port)
                    .map(|w| w.uid)
                    .collect()
            })
            .unwrap_or_default();
        on_port.sort_unstable();
        on_port.dedup();
        let holder = everydesk_probe::net::tcp_sockets(&self.root)
            .ok()
            .and_then(|entries| {
                everydesk_probe::net::established_on(&entries, port)
                    .into_iter()
                    .find(|e| canonical(e.remote) == remote)
                    .map(|e| e.uid)
            });
        Ok(match holder {
            Some(uid) if on_port.contains(&uid) => vec![uid],
            // Conexão que já saiu do `/proc`: o servidor ainda é parado, para o cliente não reconectar
            // sozinho, e sem o socket não há como separar titulares da mesma porta.
            _ => on_port,
        })
    }

    fn refresh_ports(&self) {
        let ports: Vec<u16> = self
            .owners
            .lock()
            .map(|o| o.values().map(|w| w.port).collect())
            .unwrap_or_default();
        self.ports.send_replace(ports);
    }

    fn remember(&self, endpoint: &EndpointSpec, uid: u32) {
        if let Ok(mut owners) = self.owners.lock() {
            owners.insert(
                endpoint.id.clone(),
                Owner {
                    uid,
                    port: endpoint.port,
                    exclusive: endpoint.mode == SessionMode::PrivateExisting,
                },
            );
        }
    }

    /// Último recurso do fail-closed: só o processo do servidor RDP do UID, nunca aplicativos do usuário.
    pub fn kill_server_processes(&self, uid: u32) -> usize {
        let mut killed = 0;
        for pid in find_server_pids(&self.root, uid) {
            let target = nix::unistd::Pid::from_raw(pid);
            if nix::sys::signal::kill(target, nix::sys::signal::Signal::SIGKILL).is_ok() {
                killed += 1;
            }
        }
        killed
    }
}

pub fn find_server_pids(root: &std::path::Path, uid: u32) -> Vec<i32> {
    everydesk_probe::sysinfo::pids_named(root, SERVER_BINARY, uid)
}

/// Transporte `tcp:<porta>:<IP:porta>` do observador de TCP.
fn parse_transport(transport: &TransportId) -> Option<(u16, SocketAddr)> {
    let rest = transport.0.strip_prefix("tcp:")?;
    let (port, remote) = rest.split_once(':')?;
    Some((port.parse().ok()?, remote.parse().ok()?))
}

#[async_trait]
impl SessionBackend for KrdpBackend {
    fn id(&self) -> BackendId {
        BackendId::Krdp
    }

    async fn probe(&self) -> BackendProbe {
        let manager = packages::detect(&self.root);
        let version = packages::installed_version(self.runner.as_ref(), manager, names::KRDP).await;
        if let Ok(mut cache) = self.version.lock() {
            cache.clone_from(&version);
        }
        let installed = version.is_some() || self.root.join("usr/bin").join(SERVER_BINARY).exists();
        let features = features_for(version.as_deref());
        // O modo exclusivo pede SwitchToGreeter ao display manager; com o GDM a tela física seguiria na sessão.
        let curtain_mechanism = features
            .exclusive_mode
            .filter(|_| everydesk_probe::display_manager_switches_seat(&self.root));
        let mut notes = Vec::new();
        if features.exclusive_mode.is_some() {
            notes.push(
                "Modo exclusivo (ExclusiveMode): troca o seat0 para o greeter via org.freedesktop.DisplayManager, \
                 que SDDM e Plasma Login implementam e o GDM não; confirmação pendente da PoC G-KDE (T-015)."
                    .to_owned(),
            );
            notes.push(
                "Compartilhamento com a tela física reinicia o servidor (ExclusiveMode=false): o cliente reconecta."
                    .to_owned(),
            );
        } else {
            notes.push(
                "Sem modo exclusivo nesta versão (chega no Plasma 6.8): a console física continua mostrando a sessão."
                    .to_owned(),
            );
        }
        notes.push(
            "Autenticação por conta própria do KRdp (Users=<titular>) com senha de transporte no chaveiro do \
             titular: com PAM (SystemUserEnabled) o 6.8 só negocia TLS e o cliente EveryDesk recusa."
                .to_owned(),
        );
        notes.push(
            "VIRTUAL_HEADLESS exige sessão Plasma sem login presencial, o que só existe com autologin: não oferecido (T-202)."
                .to_owned(),
        );
        // Fedora KDE: o plasma-setup roda antes do Plasma Login até existir /etc/plasma-setup-done.
        if self
            .root
            .join("usr/lib/systemd/system/plasma-setup.service")
            .exists()
            && !self.root.join("etc/plasma-setup-done").exists()
        {
            notes.push(
                "Assistente de primeiro uso (plasma-setup) pendente: não há greeter nem sessão do titular até concluí-lo."
                    .to_owned(),
            );
        }
        BackendProbe {
            backend: BackendId::Krdp,
            installed,
            version,
            result: if installed {
                Ok(())
            } else {
                Err(ReasonCode::BackendMissing)
            },
            curtain_mechanism,
            modes: probed_modes(curtain_mechanism.is_some()),
            features: probed_features(&features),
            // O KRdp só implementa a segurança NLA (README do projeto).
            transport_nla: Some(true),
            notes,
        }
    }

    async fn provision(
        &self,
        endpoint: &EndpointSpec,
        material: &ProvisionMaterial,
    ) -> Result<(), BackendError> {
        let uid = endpoint
            .owner_uid
            .ok_or_else(|| BackendError::Other("KRdp exige owner_uid".to_owned()))?;
        let mut command = provision_command(
            endpoint,
            &features_for(self.known_version().await.as_deref()),
        )?;
        let with_secret = !material.transport_password.is_empty();
        if let (true, KrdpCommand::Provision { password, .. }) = (with_secret, &mut command) {
            *password = Some(Zeroizing::new(material.transport_password.clone()));
        }
        // O certificado é gerado pelo agente de sessão, dono do $HOME onde o KRdp o lê. Gravar no chaveiro pode
        // esperar o prompt da carteira: o prazo cobre o limite do executor do agente de sessão (20 s).
        let timeout = if with_secret {
            KEYRING_TIMEOUT
        } else {
            BRIDGE_TIMEOUT
        };
        let detail = self.bridge.send(uid, command, timeout).await?;
        // Vai ao CP no heartbeat, que recusa o heartbeat inteiro se a impressão não for SHA-256 hex.
        if detail.len() == 64 && detail.bytes().all(|b| b.is_ascii_hexdigit()) {
            if let Ok(mut certificates) = self.certificates.lock() {
                certificates.insert(endpoint.id.clone(), detail.to_ascii_lowercase());
            }
        } else {
            tracing::warn!(endpoint = %endpoint.id, "agente de sessão não devolveu a impressão do certificado do KRdp");
        }
        self.remember(endpoint, uid);
        Ok(())
    }

    async fn set_enabled(
        &self,
        endpoint: &EndpointSpec,
        enabled: bool,
    ) -> Result<(), BackendError> {
        let uid = endpoint
            .owner_uid
            .ok_or_else(|| BackendError::Other("KRdp exige owner_uid".to_owned()))?;
        let command = if enabled {
            KrdpCommand::Start
        } else {
            KrdpCommand::Stop
        };
        self.bridge.send(uid, command, BRIDGE_TIMEOUT).await?;
        if enabled {
            self.remember(endpoint, uid);
        } else if let Ok(mut owners) = self.owners.lock() {
            owners.remove(&endpoint.id);
        }
        self.refresh_ports();
        Ok(())
    }

    fn subscribe(&self) -> BackendEventStream {
        everydesk_probe::transport::spawn(
            self.root.clone(),
            self.ports.subscribe(),
            Duration::from_millis(250),
        )
    }

    async fn terminate_remote(
        &self,
        transport: Option<&TransportId>,
        reason: TerminateReason,
    ) -> Result<(), BackendError> {
        let mut failures = Vec::new();
        for uid in self.uids_to_stop(transport)? {
            if let Err(e) = self
                .bridge
                .send(uid, KrdpCommand::Stop, BRIDGE_TIMEOUT)
                .await
            {
                // Agente de sessão ausente não pode impedir o fail-closed.
                let killed = self.kill_server_processes(uid);
                tracing::warn!(uid, killed, ?reason, error = %e, "agente de sessão não respondeu; servidor KRdp encerrado à força");
                if killed == 0 && !find_server_pids(&self.root, uid).is_empty() {
                    failures.push(uid);
                }
            }
            self.schedule_restart(uid);
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(BackendError::Other(format!(
                "não foi possível encerrar o KRdp dos UIDs {failures:?}"
            )))
        }
    }

    fn served_certificate(&self, endpoint: &EndpointSpec) -> Option<String> {
        self.certificates.lock().ok()?.get(&endpoint.id).cloned()
    }

    /// T-136: no 6.8 compartilhar é sair do modo exclusivo e voltar é reativá-lo; os dois reiniciam o servidor.
    async fn set_share_mode(&self, mode: ShareMode) -> Result<(), BackendError> {
        let features = features_for(self.known_version().await.as_deref());
        let exclusive = match mode {
            ShareMode::Private if !features.share_by_reconnect => return Ok(()),
            ShareMode::Shared(_) if !features.share_by_reconnect => {
                return Err(BackendError::Unsupported(ReasonCode::PrivShareUnsupported));
            }
            ShareMode::Private => true,
            ShareMode::Shared(_) => false,
        };
        let uids = self.owner_uids(true);
        if uids.is_empty() {
            return Err(BackendError::Other(
                "nenhum endpoint PRIVATE_EXISTING do KRdp ativo".to_owned(),
            ));
        }
        for uid in uids {
            self.bridge
                .send(
                    uid,
                    KrdpCommand::SetExclusive { exclusive },
                    RESTART_TIMEOUT,
                )
                .await?;
        }
        Ok(())
    }
}

/// Modos que o adaptador provisiona: o headless exigiria autologin (T-202).
fn probed_modes(curtain: bool) -> BTreeMap<SessionMode, CapabilityStatus> {
    BTreeMap::from([
        (
            SessionMode::PrivateExisting,
            if curtain {
                CapabilityStatus::Supported
            } else {
                CapabilityStatus::Unsupported {
                    reason: ReasonCode::PrivModeUnavailable,
                }
            },
        ),
        (SessionMode::SharedAssistance, CapabilityStatus::Supported),
        (
            SessionMode::VirtualHeadless,
            CapabilityStatus::Unsupported {
                reason: ReasonCode::BackendModeUnavailable,
            },
        ),
    ])
}

/// Só o compartilhamento com a tela física é do adaptador; som, área de transferência e telas são do
/// servidor, que os negocia na conexão.
fn probed_features(features: &KrdpVersionFeatures) -> BTreeMap<Feature, CapabilityStatus> {
    let share = |supported: bool| {
        if supported {
            CapabilityStatus::Supported
        } else {
            CapabilityStatus::Unsupported {
                reason: ReasonCode::PrivShareUnsupported,
            }
        }
    };
    BTreeMap::from([
        (
            Feature::SharedAssistanceInPlace,
            share(features.share_in_place),
        ),
        (
            Feature::SharedAssistanceReconnect,
            share(features.share_by_reconnect),
        ),
    ])
}

/// Plano puro do provisionamento: recusa o que a versão não entrega em vez de abrir um endpoint que espelharia a console.
pub fn provision_command(
    endpoint: &EndpointSpec,
    features: &KrdpVersionFeatures,
) -> Result<KrdpCommand, BackendError> {
    let exclusive = match endpoint.mode {
        SessionMode::PrivateExisting if features.exclusive_mode.is_some() => true,
        SessionMode::PrivateExisting => {
            return Err(BackendError::Unsupported(
                ReasonCode::BackendModeUnavailable,
            ));
        }
        SessionMode::SharedAssistance => false,
        // Sessão Plasma headless só existe com autologin, que o produto não liga (T-202).
        SessionMode::VirtualHeadless
        | SessionMode::RemoteLogin
        | SessionMode::Auto
        | SessionMode::Shadow => {
            return Err(BackendError::Unsupported(
                ReasonCode::BackendModeUnavailable,
            ));
        }
    };
    let address = match endpoint.bind {
        BindAddress::Any => None,
        BindAddress::Ip(ip) if features.bind_address => Some(ip),
        BindAddress::Ip(_) => {
            return Err(BackendError::Unsupported(
                ReasonCode::BackendBindUnsupported,
            ));
        }
    };
    Ok(KrdpCommand::Provision {
        port: endpoint.port,
        exclusive,
        address,
        password: None,
        system_login: endpoint.system_login,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use everydesk_core::endpoint::BindAddress;

    use super::*;

    #[derive(Debug, Default)]
    struct RecordingBridge {
        fail: bool,
        /// O que o agente de sessão devolve ao Provision.
        provision_reply: String,
        sent: Mutex<Vec<(u32, KrdpCommand)>>,
    }

    #[async_trait]
    impl UserSessionBridge for RecordingBridge {
        async fn send_raw(
            &self,
            uid: u32,
            command_json: Zeroizing<String>,
            _timeout: Duration,
        ) -> Result<String, BackendError> {
            let command: KrdpCommand = serde_json::from_str(&command_json).unwrap();
            let reply = match command {
                KrdpCommand::Provision { .. } => self.provision_reply.clone(),
                _ => String::new(),
            };
            if let Ok(mut sent) = self.sent.lock() {
                sent.push((uid, command));
            }
            if self.fail {
                Err(BackendError::Other("sem agente de sessão".into()))
            } else {
                Ok(reply)
            }
        }
    }

    fn endpoint() -> EndpointSpec {
        EndpointSpec {
            id: "privado".into(),
            bind: BindAddress::Any,
            port: 3389,
            backend: BackendId::Krdp,
            mode: SessionMode::PrivateExisting,
            extra_modes: Vec::new(),
            owner_uid: Some(1000),
            explicit_opt_in: false,
            enabled: true,
            system_login: false,
        }
    }

    fn material() -> ProvisionMaterial {
        ProvisionMaterial {
            cert_path: PathBuf::new(),
            key_path: PathBuf::new(),
            transport_username: "lab".into(),
            transport_password: "transporte-forte-123".into(),
        }
    }

    fn backend_with(version: &str, bridge: Arc<RecordingBridge>) -> KrdpBackend {
        let backend = KrdpBackend::new(
            Arc::new(everydesk_probe::exec::FakeRunner::new()),
            "/nonexistent".into(),
            bridge,
        );
        *backend.version.lock().unwrap() = Some(version.to_owned());
        backend
    }

    #[test]
    fn version_features() {
        assert!(features_for(Some("6.7.4")).system_user_auth);
        assert!(!features_for(Some("6.5.0")).system_user_auth);
        assert_eq!(features_for(Some("6.7.4")).exclusive_mode, None);
        let v68 = features_for(Some("6.8.3"));
        assert_eq!(v68.exclusive_mode, Some(CurtainMechanism::SeatSwitch));
        assert!(v68.share_by_reconnect && v68.bind_address && !v68.share_in_place);
        assert_eq!(features_for(None).exclusive_mode, None);
    }

    #[tokio::test]
    async fn private_mode_needs_exclusive_mode_and_a_display_manager_that_switches_the_seat() {
        for (version, unit, private) in [
            ("6.8.3", "plasmalogin.service", true),
            ("6.8.3", "sddm.service", true),
            ("6.8.3", "gdm.service", false),
            ("6.7.4", "plasmalogin.service", false),
        ] {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir_all(root.path().join("usr/bin")).unwrap();
            fs::write(root.path().join("usr/bin/rpm"), "").unwrap();
            let link = root
                .path()
                .join("etc/systemd/system/display-manager.service");
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(format!("/usr/lib/systemd/system/{unit}"), &link).unwrap();
            let runner = everydesk_probe::exec::FakeRunner::new();
            runner.respond("rpm -q --qf %{VERSION} krdp", 0, version);
            let probe = KrdpBackend::new(
                Arc::new(runner),
                root.path().into(),
                Arc::new(RecordingBridge::default()),
            )
            .probe()
            .await;
            let case = format!("{version} {unit}");
            assert_eq!(probe.curtain_mechanism.is_some(), private, "{case}");
            assert_eq!(
                probe.modes[&SessionMode::PrivateExisting].is_supported(),
                private,
                "{case}"
            );
            assert!(probe.modes[&SessionMode::SharedAssistance].is_supported());
            assert!(!probe.modes[&SessionMode::VirtualHeadless].is_available());
            assert_eq!(
                probe.features[&Feature::SharedAssistanceReconnect].is_supported(),
                version == "6.8.3",
                "{case}"
            );
            assert!(!probe.features[&Feature::SharedAssistanceInPlace].is_available());
        }
    }

    #[tokio::test]
    async fn commands_go_to_owner_session() {
        let bridge = Arc::new(RecordingBridge::default());
        let backend = backend_with("6.8.3", bridge.clone());
        backend.provision(&endpoint(), &material()).await.unwrap();
        backend.set_enabled(&endpoint(), true).await.unwrap();
        backend
            .terminate_remote(None, TerminateReason::Reclaim)
            .await
            .unwrap();
        let sent = bridge.sent.lock().unwrap().clone();
        assert_eq!(
            sent,
            vec![
                (
                    1000,
                    KrdpCommand::Provision {
                        port: 3389,
                        exclusive: true,
                        address: None,
                        password: Some(Zeroizing::new("transporte-forte-123".into())),
                        system_login: false,
                    }
                ),
                (1000, KrdpCommand::Start),
                (1000, KrdpCommand::Stop),
            ]
        );
    }

    #[tokio::test]
    async fn certificate_reported_by_session_agent_is_served() {
        let fingerprint = "AB".repeat(32);
        let bridge = Arc::new(RecordingBridge {
            provision_reply: fingerprint.clone(),
            ..Default::default()
        });
        let backend = backend_with("6.8.3", bridge);
        assert_eq!(backend.served_certificate(&endpoint()), None);
        backend.provision(&endpoint(), &material()).await.unwrap();
        assert_eq!(
            backend.served_certificate(&endpoint()),
            Some(fingerprint.to_ascii_lowercase())
        );

        // Resposta fora do formato não vira impressão: o CP recusaria o heartbeat inteiro.
        let garbage = Arc::new(RecordingBridge {
            provision_reply: "z".repeat(64),
            ..Default::default()
        });
        let backend = backend_with("6.8.3", garbage);
        backend.provision(&endpoint(), &material()).await.unwrap();
        assert_eq!(backend.served_certificate(&endpoint()), None);
    }

    #[test]
    fn provisioning_refuses_what_the_version_cannot_deliver() {
        let v67 = features_for(Some("6.7.4"));
        let v68 = features_for(Some("6.8.3"));
        assert!(matches!(
            provision_command(&endpoint(), &v67),
            Err(BackendError::Unsupported(
                ReasonCode::BackendModeUnavailable
            ))
        ));
        let mut headless = endpoint();
        headless.mode = SessionMode::VirtualHeadless;
        assert!(matches!(
            provision_command(&headless, &v68),
            Err(BackendError::Unsupported(
                ReasonCode::BackendModeUnavailable
            ))
        ));
        let mut bound = endpoint();
        bound.bind = BindAddress::Ip("10.0.0.5".parse().unwrap());
        assert!(matches!(
            provision_command(&bound, &v67),
            Err(BackendError::Unsupported(_))
        ));
        assert_eq!(
            provision_command(&bound, &v68).unwrap(),
            KrdpCommand::Provision {
                port: 3389,
                exclusive: true,
                address: Some("10.0.0.5".parse().unwrap()),
                password: None,
                system_login: false,
            }
        );
        let mut shared = endpoint();
        shared.mode = SessionMode::SharedAssistance;
        assert!(matches!(
            provision_command(&shared, &v67).unwrap(),
            KrdpCommand::Provision {
                exclusive: false,
                ..
            }
        ));
        let mut account = endpoint();
        account.system_login = true;
        assert!(matches!(
            provision_command(&account, &v68).unwrap(),
            KrdpCommand::Provision {
                system_login: true,
                ..
            }
        ));
    }

    #[test]
    fn old_provision_json_still_parses() {
        let cmd: KrdpCommand = serde_json::from_str(r#"{"cmd":"provision","port":3389}"#).unwrap();
        assert_eq!(
            cmd,
            KrdpCommand::Provision {
                port: 3389,
                exclusive: false,
                address: None,
                password: None,
                system_login: false,
            }
        );
    }

    #[test]
    fn transport_password_never_shows_in_debug() {
        let cmd = KrdpCommand::Provision {
            port: 3389,
            exclusive: true,
            address: None,
            password: Some(Zeroizing::new("transporte-forte-123".into())),
            system_login: false,
        };
        let text = format!("{cmd:?}");
        assert!(!text.contains("transporte-forte-123"));
        assert!(text.contains("<redigido>"));
    }

    #[tokio::test]
    async fn share_is_refused_before_6_8() {
        let backend = backend_with("6.7.4", Arc::new(RecordingBridge::default()));
        assert!(backend.set_share_mode(ShareMode::Private).await.is_ok());
        assert!(matches!(
            backend
                .set_share_mode(ShareMode::Shared(
                    everydesk_core::mode::ShareScope::ViewOnly
                ))
                .await,
            Err(BackendError::Unsupported(ReasonCode::PrivShareUnsupported))
        ));
    }

    #[tokio::test]
    async fn share_toggles_exclusive_mode_on_private_endpoints() {
        let bridge = Arc::new(RecordingBridge::default());
        let backend = backend_with("6.8.3", bridge.clone());
        assert!(
            backend
                .set_share_mode(ShareMode::Shared(everydesk_core::mode::ShareScope::Control))
                .await
                .is_err(),
            "sem endpoint privado ativo não há o que compartilhar"
        );
        backend.set_enabled(&endpoint(), true).await.unwrap();
        backend
            .set_share_mode(ShareMode::Shared(everydesk_core::mode::ShareScope::Control))
            .await
            .unwrap();
        backend.set_share_mode(ShareMode::Private).await.unwrap();
        let sent = bridge.sent.lock().unwrap().clone();
        assert_eq!(
            sent[1..],
            [
                (1000, KrdpCommand::SetExclusive { exclusive: false }),
                (1000, KrdpCommand::SetExclusive { exclusive: true }),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn terminate_restarts_the_server_unless_the_endpoint_was_disabled() {
        let bridge = Arc::new(RecordingBridge::default());
        let backend = backend_with("6.8.3", bridge.clone());
        backend.set_enabled(&endpoint(), true).await.unwrap();
        backend
            .terminate_remote(None, TerminateReason::Reclaim)
            .await
            .unwrap();
        tokio::time::sleep(RESTART_AFTER_TERMINATE + Duration::from_secs(1)).await;
        assert_eq!(
            bridge.sent.lock().unwrap()[1..],
            [(1000, KrdpCommand::Stop), (1000, KrdpCommand::Start)]
        );

        backend
            .terminate_remote(None, TerminateReason::Reclaim)
            .await
            .unwrap();
        backend.set_enabled(&endpoint(), false).await.unwrap();
        tokio::time::sleep(RESTART_AFTER_TERMINATE + Duration::from_secs(1)).await;
        let sent = bridge.sent.lock().unwrap().clone();
        assert_eq!(
            sent.last(),
            Some(&(1000, KrdpCommand::Stop)),
            "endpoint desabilitado não volta a escutar: {sent:?}"
        );
    }

    fn stops(bridge: &RecordingBridge) -> Vec<u32> {
        bridge
            .sent
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, command)| *command == KrdpCommand::Stop)
            .map(|(uid, _)| *uid)
            .collect()
    }

    /// A retomada ou a negação na sessão de um titular não para o servidor de outro, que tem a própria
    /// sessão remota; só o fail-closed sem transporte ainda alcança todos.
    #[tokio::test]
    async fn terminate_stops_only_the_server_that_carries_the_transport() {
        let bridge = Arc::new(RecordingBridge::default());
        let backend = backend_with("6.8.3", bridge.clone());
        let other = EndpointSpec {
            id: "outro".into(),
            port: 3390,
            owner_uid: Some(1001),
            ..endpoint()
        };
        backend.set_enabled(&endpoint(), true).await.unwrap();
        backend.set_enabled(&other, true).await.unwrap();
        backend
            .terminate_remote(
                Some(&TransportId("tcp:3390:192.0.2.10:50000".into())),
                TerminateReason::Reclaim,
            )
            .await
            .unwrap();
        assert_eq!(stops(&bridge), [1001]);
        backend
            .terminate_remote(
                Some(&TransportId("tcp:3389:192.0.2.20:50001".into())),
                TerminateReason::Denied(ReasonCode::PolDenied),
            )
            .await
            .unwrap();
        assert_eq!(stops(&bridge), [1001, 1000]);
        backend
            .terminate_remote(
                None,
                TerminateReason::FailClosed(ReasonCode::PrivCurtainFailed),
            )
            .await
            .unwrap();
        assert_eq!(stops(&bridge), [1001, 1000, 1000, 1001]);
        assert!(
            backend
                .terminate_remote(Some(&TransportId("grd:x".into())), TerminateReason::Reclaim)
                .await
                .is_err()
        );
        assert_eq!(
            stops(&bridge).len(),
            4,
            "transporte desconhecido não para ninguém"
        );
    }

    /// Linha do `/proc/net/tcp` com o socket aceito: endereços em hexadecimal, cada palavra na ordem do
    /// host.
    fn accepted_socket(root: &std::path::Path, local: &str, remote: &str, uid: u32) {
        let hex = |addr: SocketAddr| match addr.ip() {
            IpAddr::V4(ip) => format!(
                "{:08X}:{:04X}",
                u32::from_le_bytes(ip.octets()),
                addr.port()
            ),
            IpAddr::V6(_) => unreachable!("só IPv4 no teste"),
        };
        let line = format!(
            "   0: {} {} 01 00000000:00000000 00:00000000 00000000  {uid}        0 4242 1",
            hex(local.parse().unwrap()),
            hex(remote.parse().unwrap())
        );
        fs::create_dir_all(root.join("proc/net")).unwrap();
        fs::write(
            root.join("proc/net/tcp"),
            format!("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n{line}\n"),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn holders_on_the_same_port_are_told_apart_by_the_socket() {
        let root = tempfile::tempdir().unwrap();
        accepted_socket(root.path(), "10.0.0.2:3389", "192.0.2.10:50000", 1001);
        let bridge = Arc::new(RecordingBridge::default());
        let backend = KrdpBackend::new(
            Arc::new(everydesk_probe::exec::FakeRunner::new()),
            root.path().into(),
            bridge.clone(),
        );
        let maria = EndpointSpec {
            bind: BindAddress::Ip("10.0.0.1".parse().unwrap()),
            ..endpoint()
        };
        let joao = EndpointSpec {
            id: "joao".into(),
            bind: BindAddress::Ip("10.0.0.2".parse().unwrap()),
            owner_uid: Some(1001),
            ..endpoint()
        };
        backend.set_enabled(&maria, true).await.unwrap();
        backend.set_enabled(&joao, true).await.unwrap();
        backend
            .terminate_remote(
                Some(&TransportId("tcp:3389:192.0.2.10:50000".into())),
                TerminateReason::Reclaim,
            )
            .await
            .unwrap();
        assert_eq!(stops(&bridge), [1001]);
    }

    #[test]
    fn finds_only_server_processes_of_the_uid() {
        let dir = tempfile::tempdir().unwrap();
        let mk = |pid: &str, comm: &str, uid: u32| {
            let p = dir.path().join("proc").join(pid);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("comm"), format!("{comm}\n")).unwrap();
            fs::write(
                p.join("status"),
                format!("Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
            )
            .unwrap();
        };
        mk("100", "krdpserver", 1000);
        mk("101", "krdpserver", 1001);
        mk("102", "kate", 1000);
        assert_eq!(find_server_pids(dir.path(), 1000), vec![100]);
    }
}
