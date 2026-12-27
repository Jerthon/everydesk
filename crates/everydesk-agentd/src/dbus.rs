//! Interface D-Bus `org.everydesk.Agent1`. Autorização fina por polkit; identidade do chamador
//! sempre a partir das credenciais do barramento, nunca de argumentos.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use everydesk_audit::{AuditEvent, Severity};
use everydesk_backend_krdp::UserSessionBridge;
use everydesk_backend_rdpd::{RdpdEvent, RdpdSignals};
use everydesk_broker::{BrokerInput, SessionStatus, ShareRequest};
use everydesk_core::backend::BackendError;
use everydesk_core::endpoint::EndpointSpec;
use everydesk_core::mode::ShareScope;
use everydesk_core::unattended::UnattendedConfig;
use everydesk_update::matrix_channel::ChannelOutcome;
use serde::Deserialize;
use tokio::sync::oneshot;
use zbus::message::Header;
use zbus::names::BusName;
use zbus::object_server::SignalEmitter;
use zbus::{Connection, Variant, fdo, interface, proxy};

use crate::observer;
use crate::state::{AgentState, NtlmUnavailable};

pub const BUS_NAME: &str = "org.everydesk.Agent1";
pub const OBJECT_PATH: &str = "/org/everydesk/Agent1";

pub mod actions {
    pub const READ_STATE: &str = "org.everydesk.agent.read-state";
    pub const SHARE_REQUEST: &str = "org.everydesk.share.request";
    pub const SHARE_REVOKE: &str = "org.everydesk.share.revoke";
    pub const UNATTENDED: &str = "org.everydesk.unattended.manage";
    pub const PROVISION: &str = "org.everydesk.endpoint.provision";
    pub const AUDIT_READ: &str = "org.everydesk.audit.read";
    /// Ação separada porque o polkit tem um único conjunto de defaults por ação (auth_admin para todos os eventos).
    pub const AUDIT_READ_ALL: &str = "org.everydesk.audit.read-all";
    pub const MATRIX_UPDATE: &str = "org.everydesk.matrix.update";
    /// Keytab do TERMSRV do servidor próprio: quem a tem decifra os tickets de quem acessa o host.
    pub const KERBEROS: &str = "org.everydesk.kerberos.manage";
}

#[proxy(
    interface = "org.freedesktop.PolicyKit1.Authority",
    default_service = "org.freedesktop.PolicyKit1",
    default_path = "/org/freedesktop/PolicyKit1/Authority"
)]
trait Authority {
    fn check_authorization(
        &self,
        subject: &(&str, HashMap<&str, Variant<'_>>),
        action_id: &str,
        details: &HashMap<&str, &str>,
        flags: u32,
        cancellation_id: &str,
    ) -> zbus::Result<(bool, bool, HashMap<String, String>)>;
}

const ALLOW_USER_INTERACTION: u32 = 1;

/// Limites do pedido de conferência NTLM: nome e domínio cabem em 256 caracteres no Windows, e a
/// resposta NTLMv2 de um cliente comum tem algumas centenas de bytes.
const NTLM_MAX_NAME: usize = 1024;
const NTLM_MAX_RESPONSE: usize = 4096;
/// O token Kerberos de uma conta do AD em muitos grupos passa dos 12 KiB (o PAC); o Windows aceita até
/// 48 000 bytes (`MaxTokenSize`).
const KERBEROS_MAX_TOKEN: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct Caller {
    pub name: String,
    pub uid: u32,
}

/// Usuário de serviço da API LAN (`everydesk-lan.sysusers`); root também passa, para diagnóstico.
pub const LAN_SERVICE_USER: &str = "everydesk-lan";

fn ensure_lan_service(uid: u32) -> fdo::Result<()> {
    let lan = nix::unistd::User::from_name(LAN_SERVICE_USER)
        .ok()
        .flatten()
        .map(|u| u.uid.as_raw());
    if uid == 0 || lan == Some(uid) {
        Ok(())
    } else {
        Err(fdo::Error::AccessDenied(
            "método reservado ao serviço everydesk-lan".to_owned(),
        ))
    }
}

async fn caller(conn: &Connection, header: &Header<'_>) -> fdo::Result<Caller> {
    let sender = header
        .sender()
        .ok_or_else(|| fdo::Error::AccessDenied("chamada sem remetente".to_owned()))?
        .to_string();
    let dbus = fdo::DBusProxy::new(conn).await?;
    let creds = dbus
        .get_connection_credentials(
            BusName::try_from(sender.as_str()).map_err(|e| fdo::Error::Failed(e.to_string()))?,
        )
        .await?;
    let uid = creds
        .unix_user_id()
        .ok_or_else(|| fdo::Error::AccessDenied("credenciais sem UID".to_owned()))?;
    Ok(Caller { name: sender, uid })
}

async fn authorize(
    conn: &Connection,
    caller: &Caller,
    action: &str,
    interactive: bool,
) -> fdo::Result<()> {
    let authority = AuthorityProxy::new(conn).await?;
    let mut subject_details = HashMap::new();
    subject_details.insert("name", Variant::from(caller.name.as_str()));
    let subject = ("system-bus-name", subject_details);
    let flags = if interactive {
        ALLOW_USER_INTERACTION
    } else {
        0
    };
    let (authorized, _, _) = authority
        .check_authorization(&subject, action, &HashMap::new(), flags, "")
        .await
        .map_err(|e| fdo::Error::Failed(format!("polkit indisponível: {e}")))?;
    if authorized {
        Ok(())
    } else {
        Err(fdo::Error::AccessDenied(format!(
            "não autorizado: {action}"
        )))
    }
}

type PendingReply = (u32, oneshot::Sender<Result<String, String>>);

/// Ponte agente de sistema → agente de sessão para backends por usuário (KRdp).
#[derive(Debug)]
pub struct DbusBridge {
    conn: Arc<OnceLock<Connection>>,
    registry: Arc<crate::state::SessionRegistry>,
    next: AtomicU64,
    pending: Mutex<HashMap<u64, PendingReply>>,
}

impl DbusBridge {
    pub fn new(
        conn: Arc<OnceLock<Connection>>,
        registry: Arc<crate::state::SessionRegistry>,
    ) -> Self {
        Self {
            conn,
            registry,
            next: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// Só o agente de sessão do UID para quem o comando foi enviado pode concluí-lo.
    pub fn complete(&self, request_id: u64, uid: u32, result: Result<String, String>) -> bool {
        let Ok(mut pending) = self.pending.lock() else {
            return false;
        };
        match pending.get(&request_id) {
            Some((expected, _)) if *expected == uid => {}
            _ => return false,
        }
        if let Some((_, tx)) = pending.remove(&request_id) {
            let _ = tx.send(result);
        }
        true
    }
}

#[async_trait]
impl UserSessionBridge for DbusBridge {
    async fn send_raw(
        &self,
        uid: u32,
        json: everydesk_core::backend::Zeroizing<String>,
        timeout: Duration,
    ) -> Result<String, BackendError> {
        let conn = self
            .conn
            .get()
            .ok_or_else(|| BackendError::Other("barramento ainda não conectado".to_owned()))?;
        let destination = self
            .registry
            .name_for_uid(uid)
            .ok_or(BackendError::NoSessionAgent(uid))?;
        let request_id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        if let Ok(mut pending) = self.pending.lock() {
            pending.insert(request_id, (uid, tx));
        }
        // Sinal unicast: comandos de um usuário não chegam aos processos de outros usuários.
        let emitter = SignalEmitter::new(conn, OBJECT_PATH)
            .map_err(|e| BackendError::Other(e.to_string()))?
            .set_destination(
                BusName::try_from(destination.as_str())
                    .map_err(|e| BackendError::Other(e.to_string()))?
                    .into_owned(),
            );
        Agent1::backend_command(&emitter, uid, request_id, json.as_str())
            .await
            .map_err(|e| BackendError::Other(e.to_string()))?;
        let outcome = tokio::time::timeout(timeout, rx).await;
        if let Ok(mut pending) = self.pending.lock() {
            pending.remove(&request_id);
        }
        match outcome {
            Ok(Ok(Ok(detail))) => Ok(detail),
            Ok(Ok(Err(e))) => Err(BackendError::Other(e)),
            _ => Err(BackendError::Other(
                "agente de sessão não respondeu a tempo".to_owned(),
            )),
        }
    }
}

impl DbusBridge {
    /// Unicast ao nome que relatou os eventos: os servidores de outras contas nem veem o pedido.
    fn server_emitter(&self, server: &str) -> Result<SignalEmitter<'_>, BackendError> {
        let conn = self
            .conn
            .get()
            .ok_or_else(|| BackendError::Other("barramento ainda não conectado".to_owned()))?;
        Ok(SignalEmitter::new(conn, OBJECT_PATH)
            .map_err(|e| BackendError::Other(e.to_string()))?
            .set_destination(
                BusName::try_from(server)
                    .map_err(|e| BackendError::Other(e.to_string()))?
                    .into_owned(),
            ))
    }
}

#[async_trait]
impl RdpdSignals for DbusBridge {
    async fn terminate(
        &self,
        server: &str,
        remote: Option<SocketAddr>,
        reason: &str,
    ) -> Result<(), BackendError> {
        let emitter = self.server_emitter(server)?;
        let remote = remote.map(|r| r.to_string()).unwrap_or_default();
        Agent1::rdpd_terminate(&emitter, &remote, reason)
            .await
            .map_err(|e| BackendError::Other(e.to_string()))
    }

    async fn handoff(&self, server: &str, remote: SocketAddr) -> Result<(), BackendError> {
        let emitter = self.server_emitter(server)?;
        Agent1::rdpd_handoff(&emitter, &remote.to_string())
            .await
            .map_err(|e| BackendError::Other(e.to_string()))
    }
}

pub async fn emit_state_changed(conn: &Connection, status: &SessionStatus) -> zbus::Result<()> {
    let emitter = SignalEmitter::new(conn, OBJECT_PATH)?;
    Agent1::state_changed(
        &emitter,
        &status.session_id,
        status.handoff.as_str(),
        status.privacy.as_str(),
        status.reason.map(|r| r.code()).unwrap_or(""),
    )
    .await
}

pub async fn emit_audio_policy(
    conn: &Connection,
    session_id: &str,
    private: bool,
) -> zbus::Result<()> {
    let emitter = SignalEmitter::new(conn, OBJECT_PATH)?;
    Agent1::audio_policy(&emitter, session_id, private).await
}

pub async fn emit_share_requested(
    conn: &Connection,
    session_id: &str,
    scope: &str,
    minutes: u32,
) -> zbus::Result<()> {
    let emitter = SignalEmitter::new(conn, OBJECT_PATH)?;
    Agent1::share_requested(&emitter, session_id, scope, minutes).await
}

pub async fn emit_capabilities_changed(conn: &Connection) -> zbus::Result<()> {
    let emitter = SignalEmitter::new(conn, OBJECT_PATH)?;
    Agent1::capabilities_changed(&emitter).await
}

#[derive(Debug)]
pub struct Agent1 {
    pub state: Arc<AgentState>,
}

fn failed(e: impl std::fmt::Display) -> fdo::Error {
    fdo::Error::Failed(e.to_string())
}

/// Erros do `NtlmVerify`. A conta que não entra pelo NLA tem nome próprio para o servidor responder ao
/// cliente como o Windows à conta sem direito de logon remoto, e não como senha errada nem queda.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.everydesk.Agent1.Error")]
pub enum NtlmError {
    #[zbus(error)]
    ZBus(zbus::Error),
    LogonNotGranted(String),
}

impl From<fdo::Error> for NtlmError {
    fn from(error: fdo::Error) -> Self {
        Self::ZBus(error.into())
    }
}

impl Agent1 {
    /// Dono da sessão ou administrador (via ação de provisionamento, que exige auth_admin).
    async fn ensure_session_owner(
        &self,
        conn: &Connection,
        caller: &Caller,
        session_id: &str,
    ) -> fdo::Result<()> {
        let session = self
            .state
            .logind
            .session(session_id)
            .await
            .map_err(failed)?;
        if session.uid == caller.uid {
            return Ok(());
        }
        authorize(conn, caller, actions::PROVISION, false).await
    }
}

#[derive(Debug, Deserialize)]
struct UnattendedRequest {
    config: UnattendedConfig,
    acknowledgement_text: Option<String>,
    acknowledgement_version: Option<String>,
}

#[interface(name = "org.everydesk.Agent1")]
impl Agent1 {
    async fn get_state(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        session_id: &str,
    ) -> fdo::Result<(String, String, String, u64)> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::READ_STATE, false).await?;
        let status = self
            .state
            .broker
            .session_status(session_id)
            .ok_or_else(|| fdo::Error::InvalidArgs(format!("sessão desconhecida: {session_id}")))?;
        if status.uid != caller.uid {
            authorize(conn, &caller, actions::PROVISION, false).await?;
        }
        Ok((
            status.handoff.as_str().to_owned(),
            status.privacy.as_str().to_owned(),
            status
                .reason
                .map(|r| r.code().to_owned())
                .unwrap_or_default(),
            status.since_ms,
        ))
    }

    /// Serviço everydesk-lan (T-507): estado por endpoint, sem UID, sessão ou IP — é o que sai pela rede.
    async fn lan_status(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        ensure_lan_service(caller.uid)?;
        let list: Vec<serde_json::Value> = self
            .state
            .broker
            .status()
            .into_iter()
            .filter_map(|s| {
                s.endpoint.map(|endpoint| {
                    serde_json::json!({
                        "endpoint": endpoint,
                        "privacy_state": s.privacy.as_str(),
                        "handoff": s.handoff.as_str(),
                        "since_ms": s.since_ms,
                    })
                })
            })
            .collect();
        serde_json::to_string(&list).map_err(failed)
    }

    /// Pedido de compartilhamento vindo da LAN: vira só o aviso no painel, como o do CP; quem autoriza
    /// é o titular, na sessão, com senha (polkit).
    async fn lan_share_request(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        endpoint: &str,
        scope: &str,
        minutes: u32,
    ) -> fdo::Result<()> {
        let caller = caller(conn, &header).await?;
        ensure_lan_service(caller.uid)?;
        let scope: ShareScope = scope
            .parse()
            .map_err(|e| fdo::Error::InvalidArgs(format!("{e}")))?;
        if !(5..=60).contains(&minutes) {
            return Err(fdo::Error::InvalidArgs(
                "duração entre 5 e 60 minutos".to_owned(),
            ));
        }
        let session = self
            .state
            .broker
            .status()
            .into_iter()
            .find(|s| {
                s.endpoint.as_deref() == Some(endpoint)
                    && s.handoff == everydesk_core::state::HandoffState::PrivateRemoteActive
            })
            .ok_or_else(|| {
                fdo::Error::Failed(
                    everydesk_core::reason::ReasonCode::PrivShareInvalidState
                        .code()
                        .to_owned(),
                )
            })?;
        let scope_name = match scope {
            ShareScope::ViewOnly => "view_only",
            ShareScope::Control => "control",
        };
        emit_share_requested(conn, &session.session_id, scope_name, minutes)
            .await
            .map_err(failed)?;
        self.state.record(
            everydesk_audit::AuditEvent::new(
                "lan",
                "share_requested",
                everydesk_audit::Severity::Info,
            )
            .uid(session.uid)
            .session(session.session_id.clone())
            .field("endpoint", endpoint),
        );
        Ok(())
    }

    /// Usuário comum vê só as próprias sessões; o IP remoto é dado pessoal e não vai para terceiros.
    async fn list_sessions(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::READ_STATE, false).await?;
        let admin = caller.uid == 0;
        let list: Vec<SessionStatus> = self
            .state
            .broker
            .status()
            .into_iter()
            .filter(|s| admin || s.uid == caller.uid)
            .collect();
        serde_json::to_string(&list).map_err(failed)
    }

    async fn get_capabilities(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::READ_STATE, false).await?;
        serde_json::to_string(&self.state.capabilities()).map_err(failed)
    }

    async fn list_endpoints(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::READ_STATE, false).await?;
        Ok(self.state.endpoints_json())
    }

    async fn diagnose(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::READ_STATE, false).await?;
        serde_json::to_string(&self.state.diagnose().await).map_err(failed)
    }

    async fn register_session_agent(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        session_id: &str,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        let session = self
            .state
            .logind
            .session(session_id)
            .await
            .map_err(failed)?;
        if session.uid != caller.uid || !session.is_user_class() || !session.is_graphical() {
            return Err(fdo::Error::AccessDenied(
                "o agente de sessão só pode se registrar na própria sessão gráfica".to_owned(),
            ));
        }
        self.state
            .registry
            .register(session_id, caller.uid, &caller.name);
        tracing::info!(
            session = session_id,
            uid = caller.uid,
            "agente de sessão registrado"
        );
        self.state.schedule_user_endpoints(caller.uid);
        Ok(session_id.to_owned())
    }

    async fn report_audio(
        &self,
        #[zbus(header)] header: Header<'_>,
        session_id: &str,
        physical_audio_running: bool,
        host_capture_active: bool,
    ) -> fdo::Result<()> {
        let sender = header.sender().map(|s| s.to_string()).unwrap_or_default();
        if !self.state.registry.is_registered(session_id, &sender) {
            return Err(fdo::Error::AccessDenied(
                "agente de sessão não registrado".to_owned(),
            ));
        }
        self.state
            .broker
            .send(BrokerInput::AudioReport {
                session_id: session_id.to_owned(),
                physical_audio_running,
                host_capture_active,
            })
            .await;
        Ok(())
    }

    async fn report_backend_result(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        request_id: u64,
        ok: bool,
        detail: &str,
    ) -> fdo::Result<()> {
        let caller = caller(conn, &header).await?;
        let detail: String = detail.chars().take(300).collect();
        let result = if ok { Ok(detail) } else { Err(detail) };
        if self.state.bridge.complete(request_id, caller.uid, result) {
            Ok(())
        } else {
            Err(fdo::Error::AccessDenied(
                "resultado não corresponde a comando pendente".to_owned(),
            ))
        }
    }

    /// Só o titular, autenticando de novo (auth_self), dentro da sessão remota.
    async fn request_physical_share(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        session_id: &str,
        scope: &str,
        duration_secs: u32,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        let session = self
            .state
            .logind
            .session(session_id)
            .await
            .map_err(failed)?;
        if session.uid != caller.uid {
            return Err(fdo::Error::AccessDenied(
                "somente o titular da sessão pode compartilhar".to_owned(),
            ));
        }
        let scope: ShareScope = scope
            .parse()
            .map_err(|e| fdo::Error::InvalidArgs(format!("{e}")))?;
        authorize(conn, &caller, actions::SHARE_REQUEST, true).await?;
        self.state
            .broker
            .request_share(
                session_id,
                ShareRequest::Grant {
                    scope,
                    duration_secs,
                },
            )
            .await
            .map(|()| "SHARED_EXPLICIT".to_owned())
            .map_err(|code| fdo::Error::Failed(code.to_string()))
    }

    async fn revoke_physical_share(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        session_id: &str,
    ) -> fdo::Result<()> {
        let caller = caller(conn, &header).await?;
        self.ensure_session_owner(conn, &caller, session_id).await?;
        authorize(conn, &caller, actions::SHARE_REVOKE, false).await?;
        self.state
            .broker
            .request_share(session_id, ShareRequest::Revoke)
            .await
            .map_err(|code| fdo::Error::Failed(code.to_string()))
    }

    /// Configuração vigente para a UI do host editar sem perder campos. Quem pode acessar a máquina
    /// é informação de administração: exige a mesma ação de gravar, sem pedir senha de novo.
    async fn get_unattended_access(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        // Leitura de estado, sem segredo: o app lê a cada abertura e sem diálogo. Com a autorização de
        // administrador, que o polkit só guarda por minutos para o mesmo processo, o app reaberto mostrava
        // um rascunho vazio, e salvá-lo apagava redes e titulares (T-234). Mudar segue no `unattended.manage`.
        authorize(conn, &caller, actions::READ_STATE, false).await?;
        let cfg = self
            .state
            .inputs
            .lock()
            .map_err(|_| fdo::Error::Failed("estado envenenado".to_owned()))?
            .unattended
            .clone();
        serde_json::to_string(&cfg).map_err(failed)
    }

    async fn set_unattended_access(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        request_json: &str,
    ) -> fdo::Result<()> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::UNATTENDED, true).await?;
        let request: UnattendedRequest = serde_json::from_str(request_json)
            .map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        let mut cfg = request.config;
        // O aceite é carimbado pelo agente com a identidade autenticada, não aceito do cliente.
        if cfg.enabled {
            let text = request.acknowledgement_text.ok_or_else(|| {
                fdo::Error::InvalidArgs("habilitar exige o texto de aceite exibido".to_owned())
            })?;
            cfg.acknowledgement = Some(everydesk_core::unattended::Acknowledgement {
                by_uid: caller.uid,
                by_name: observer::user_name(caller.uid).unwrap_or_else(|| caller.uid.to_string()),
                at_unix: time::OffsetDateTime::now_utc().unix_timestamp(),
                text_version: request
                    .acknowledgement_version
                    .unwrap_or_else(|| "1".to_owned()),
                text_sha256: everydesk_probe::certs::sha256_hex(text.as_bytes()),
            });
        } else {
            cfg.acknowledgement = None;
        }
        self.state
            .set_unattended(cfg, caller.uid)
            .await
            .map_err(failed)
    }

    async fn provision_endpoint(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        spec_json: &str,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::PROVISION, true).await?;
        let spec: EndpointSpec =
            serde_json::from_str(spec_json).map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        let result = self
            .state
            .provision_endpoint(spec, caller.uid)
            .await
            .map_err(failed)?;
        let _ = emit_capabilities_changed(conn).await;
        serde_json::to_string(&result).map_err(failed)
    }

    async fn set_endpoint_enabled(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        id: &str,
        enabled: bool,
    ) -> fdo::Result<()> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::PROVISION, true).await?;
        self.state
            .set_endpoint_enabled(id, enabled, caller.uid)
            .await
            .map_err(failed)
    }

    async fn remove_endpoint(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        id: &str,
    ) -> fdo::Result<()> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::PROVISION, true).await?;
        self.state
            .remove_endpoint(id, caller.uid)
            .await
            .map_err(failed)
    }

    /// Desinstalação completa: fecha endpoints, devolve a configuração original dos backends
    /// e desliga o acesso não assistido. Chamado pelos scriptlets de remoção dos pacotes.
    async fn deprovision(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::PROVISION, true).await?;
        let report = self.state.deprovision(caller.uid).await;
        serde_json::to_string(&report).map_err(failed)
    }

    /// Registra o host no Control Plane com token de uso único; a chave privada é gerada aqui e não sai do host.
    async fn enroll(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        url: &str,
        token: &str,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::PROVISION, true).await?;
        let enrollment = self
            .state
            .enroll(url, token, caller.uid)
            .await
            .map_err(failed)?;
        crate::cp::start(self.state.clone(), conn.clone());
        Ok(enrollment.device_id.to_string())
    }

    /// Consulta agora o canal da matriz; só instala matriz assinada e de série maior, que já vale
    /// quando a resposta chega.
    async fn update_matrix(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::MATRIX_UPDATE, true).await?;
        let outcome = crate::matrix_update::update_now(&self.state, Some(caller.uid))
            .await
            .map_err(fdo::Error::Failed)?;
        if matches!(outcome, ChannelOutcome::Installed { .. }) {
            crate::matrix_update::apply_active(&self.state, conn).await;
        }
        serde_json::to_string(&outcome).map_err(failed)
    }

    /// Volta à matriz anterior do canal; a série revertida não é reinstalada automaticamente.
    async fn rollback_matrix(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::MATRIX_UPDATE, true).await?;
        let outcome = crate::matrix_update::rollback(&self.state, caller.uid)
            .await
            .map_err(fdo::Error::Failed)?;
        crate::matrix_update::apply_active(&self.state, conn).await;
        serde_json::to_string(&outcome).map_err(failed)
    }

    async fn matrix_status(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::READ_STATE, false).await?;
        serde_json::to_string(&crate::matrix_update::status(&self.state.config)).map_err(failed)
    }

    async fn control_plane_status(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::READ_STATE, false).await?;
        let status = self
            .state
            .cp_status
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();
        serde_json::to_string(&status).map_err(failed)
    }

    /// Titular lê os próprios eventos; ver todos exige o privilégio de administração do produto.
    async fn read_audit(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        all: bool,
        limit: u32,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::AUDIT_READ, false).await?;
        if all {
            authorize(conn, &caller, actions::AUDIT_READ_ALL, true).await?;
        }
        let filter = (!all).then_some(caller.uid);
        let events = self
            .state
            .audit
            .tail(limit.clamp(1, 1000) as usize, filter)
            .map_err(failed)?;
        self.state.record_limited(
            AuditEvent::new("agentd", "audit_read", Severity::Info)
                .uid(caller.uid)
                .field("all", all),
            caller.uid,
        );
        serde_json::to_string(&events).map_err(failed)
    }

    /// Servidor próprio (SPEC §6.18, T-193): confere a resposta NTLMv2 de uma conexão com o hash do
    /// titular e devolve só a SessionBaseKey; o hash não sai do agente. Sem polkit, porque o chamador
    /// só confere a própria conta, e só com endpoint habilitado. Resposta que não confere: `AuthFailed`.
    /// Conta sem endpoint habilitado ou sem hash legível: `LogonNotGranted`, qualquer que seja a senha.
    async fn ntlm_verify(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        user: &str,
        domain: &str,
        server_challenge: Vec<u8>,
        nt_response: Vec<u8>,
    ) -> Result<Vec<u8>, NtlmError> {
        let caller = caller(conn, &header).await?;
        let server_challenge: [u8; 8] = server_challenge
            .as_slice()
            .try_into()
            .map_err(|_| fdo::Error::InvalidArgs("o desafio NTLM tem 8 bytes".to_owned()))?;
        if user.len() > NTLM_MAX_NAME
            || domain.len() > NTLM_MAX_NAME
            || nt_response.len() > NTLM_MAX_RESPONSE
        {
            return Err(fdo::Error::InvalidArgs(
                "pedido de conferência NTLM grande demais".to_owned(),
            )
            .into());
        }
        let _turn = self.state.ntlm_pacing.wait(caller.uid).await;
        match self
            .state
            .ntlm_session_key(caller.uid, user, domain, &server_challenge, &nt_response)
        {
            Ok(Some(key)) => Ok(key.to_vec()),
            Ok(None) => {
                self.state
                    .ntlm_pacing
                    .failed(caller.uid, std::time::Instant::now());
                Err(fdo::Error::AuthFailed(
                    "resposta NTLM não confere com a senha da conta".to_owned(),
                )
                .into())
            }
            Err(NtlmUnavailable::NotGranted(reason)) => Err(NtlmError::LogonNotGranted(reason)),
            Err(NtlmUnavailable::Failed(reason)) => Err(failed(reason).into()),
        }
    }

    /// Servidor próprio: canais que a política libera a uma conexão nova (área de transferência por
    /// direção, som e microfone), com o critério do `NtlmVerify`.
    async fn rdpd_channels(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<HashMap<String, bool>> {
        let caller = caller(conn, &header).await?;
        self.state.rdpd_channels(caller.uid).ok_or_else(|| {
            fdo::Error::AccessDenied("conta sem endpoint do servidor próprio habilitado".to_owned())
        })
    }

    /// Servidor próprio: conexão aceita, autenticada (com o modo que o servidor deu a ela,
    /// `authenticated:<MODO>`) ou perdida pelo servidor da conta. O barramento informa o UID, e só conta
    /// com endpoint habilitado fala aqui; o adaptador confere a conexão no `/proc/net/tcp`, nas portas
    /// dos endpoints da conta, e guarda o nome do remetente para os pedidos de queda.
    async fn rdpd_event(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        kind: &str,
        remote: &str,
    ) -> fdo::Result<()> {
        let caller = caller(conn, &header).await?;
        let event = RdpdEvent::parse(kind, remote).map_err(fdo::Error::InvalidArgs)?;
        let ports = self.state.rdpd_ports(caller.uid);
        if ports.is_empty() {
            return Err(fdo::Error::AccessDenied(
                "conta sem endpoint do servidor próprio habilitado".to_owned(),
            ));
        }
        self.state
            .rdpd
            .report(caller.uid, &ports, &caller.name, event)
            .map_err(failed)?;
        // No endpoint com mais de um modo, a auditoria da conexão só diz os do endpoint; o que ela usou
        // sai daqui (T-255).
        if let RdpdEvent::Authenticated(remote, Some(mode)) = event {
            self.state.record_limited(
                AuditEvent::new("transport", "connection_mode", Severity::Info)
                    .uid(caller.uid)
                    .field("remote", remote.to_string())
                    .field("mode", mode.as_str()),
                caller.uid,
            );
        }
        Ok(())
    }

    /// Confirmação da senha da conta pelo `everydeskctl`, que confere a senha pelo PAM antes. O
    /// agente não tem como conferir a senha de outro UID; o hash plantado só passaria do NLA, porque
    /// o servidor confere a senha delegada pelo PAM.
    async fn set_ntlm_hash(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        hash: Vec<u8>,
    ) -> fdo::Result<()> {
        let caller = caller(conn, &header).await?;
        let hash = zeroize::Zeroizing::new(hash);
        let hash: crate::ntlm::NtHash = zeroize::Zeroizing::new(
            hash.as_slice()
                .try_into()
                .map_err(|_| fdo::Error::InvalidArgs("o hash NT tem 16 bytes".to_owned()))?,
        );
        let state = self.state.clone();
        // A selagem leva perto de 1 s com o TPM: não ocupa um worker do runtime.
        tokio::task::spawn_blocking(move || {
            state.store_ntlm_hash(caller.uid, &hash, "account_password_confirm")
        })
        .await
        .map_err(failed)?
        .map_err(failed)
    }

    /// Se a conta do chamador precisa do hash (tem endpoint do servidor próprio) e se ele já está
    /// guardado: a aba Este computador pede a confirmação da senha quando falta.
    async fn ntlm_status(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<(bool, bool)> {
        let caller = caller(conn, &header).await?;
        Ok((
            self.state.wants_ntlm_hash(caller.uid),
            self.state.ntlm.contains(caller.uid),
        ))
    }

    /// Som e microfone do servidor próprio da conta (T-242): o teto da política e a escolha da conta.
    async fn media_settings(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<String> {
        let caller = caller(conn, &header).await?;
        Ok(self.state.media_settings(caller.uid).to_string())
    }

    /// Sem polkit: vale só para o servidor próprio da conta que chama e só restringe o que a política
    /// libera, como o `SetNtlmHash` vale só para a própria conta.
    async fn set_media_settings(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        audio_out: bool,
        microphone_in: bool,
        camera_in: bool,
    ) -> fdo::Result<()> {
        let caller = caller(conn, &header).await?;
        self.state
            .set_media(
                caller.uid,
                crate::media::MediaPrefs {
                    audio_out,
                    microphone_in,
                    camera_in,
                },
            )
            .map_err(failed)
    }

    /// Servidor próprio (SPEC §6.18, T-191): confere com a keytab do TERMSRV o ticket Kerberos de uma
    /// conexão e devolve só a parte cifrada dele, com a chave da sessão; a chave do serviço não sai do
    /// agente. Com o critério do `NtlmVerify`, e só para conta de domínio. Ticket que não abre ou de outra
    /// conta: `AuthFailed`.
    async fn kerberos_verify(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        token: Vec<u8>,
    ) -> fdo::Result<Vec<u8>> {
        let caller = caller(conn, &header).await?;
        if token.len() > KERBEROS_MAX_TOKEN {
            return Err(fdo::Error::InvalidArgs(
                "token Kerberos grande demais".to_owned(),
            ));
        }
        match self
            .state
            .kerberos_ticket(caller.uid, &token)
            .map_err(failed)?
        {
            Some(part) => Ok(part.to_vec()),
            None => Err(fdo::Error::AuthFailed(
                "ticket Kerberos não aceito para esta conta".to_owned(),
            )),
        }
    }

    /// Instala a keytab do `TERMSRV/<host>` (`everydeskctl domain termsrv-keytab`), da qual o agente guarda
    /// só as entradas desse serviço. Devolve os principais guardados.
    async fn set_termsrv_keytab(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        keytab: Vec<u8>,
    ) -> fdo::Result<Vec<String>> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::KERBEROS, true).await?;
        let keytab = zeroize::Zeroizing::new(keytab);
        self.state
            .set_termsrv_keytab(&keytab, caller.uid)
            .map_err(failed)
    }

    async fn remove_termsrv_keytab(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<bool> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::KERBEROS, true).await?;
        self.state.remove_termsrv_keytab(caller.uid).map_err(failed)
    }

    /// Se há keytab do TERMSRV, se ela fica selada e os principais dela; nunca a chave.
    async fn termsrv_keytab_status(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<(bool, bool, Vec<String>)> {
        let caller = caller(conn, &header).await?;
        authorize(conn, &caller, actions::READ_STATE, false).await?;
        let keytab = self.state.kerberos.load().map_err(failed)?;
        Ok((
            keytab.is_some(),
            self.state.kerberos.is_sealed(),
            keytab.map(|k| k.principals()).unwrap_or_default(),
        ))
    }

    #[zbus(signal)]
    async fn state_changed(
        emitter: &SignalEmitter<'_>,
        session_id: &str,
        handoff: &str,
        privacy: &str,
        reason: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn audio_policy(
        emitter: &SignalEmitter<'_>,
        session_id: &str,
        private: bool,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn backend_command(
        emitter: &SignalEmitter<'_>,
        uid: u32,
        request_id: u64,
        command_json: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn capabilities_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    /// Unicast ao servidor próprio da conta: derrubar a conexão de `remote` (`IP:porta`), ou todas com
    /// `remote` vazio. `reason` é `denied`, `reclaim`, `fail_closed`, `session_gone` ou `replaced`.
    #[zbus(signal)]
    async fn rdpd_terminate(
        emitter: &SignalEmitter<'_>,
        remote: &str,
        reason: &str,
    ) -> zbus::Result<()>;

    /// Unicast ao servidor próprio: a conexão de `remote` foi autorizada no modo privado, e ele tira a
    /// sessão da tela física antes do primeiro quadro.
    #[zbus(signal)]
    async fn rdpd_handoff(emitter: &SignalEmitter<'_>, remote: &str) -> zbus::Result<()>;

    /// Pedido de compartilhamento vindo do cliente EveryDesk via CP; a autorização continua no painel (polkit).
    #[zbus(signal)]
    async fn share_requested(
        emitter: &SignalEmitter<'_>,
        session_id: &str,
        scope: &str,
        minutes: u32,
    ) -> zbus::Result<()>;
}

#[cfg(test)]
mod tests {
    use everydesk_backend_krdp::{KrdpBridge, KrdpCommand};

    use super::*;
    use crate::state::SessionRegistry;

    #[tokio::test]
    async fn bridge_rejects_results_from_other_uid() {
        let bridge = DbusBridge::new(
            Arc::new(OnceLock::new()),
            Arc::new(SessionRegistry::default()),
        );
        let (tx, _rx) = oneshot::channel();
        bridge.pending.lock().unwrap().insert(7, (1000, tx));
        assert!(!bridge.complete(7, 1001, Ok(String::new())));
        assert!(bridge.complete(7, 1000, Ok(String::new())));
        assert!(!bridge.complete(7, 1000, Ok(String::new())));
    }

    #[tokio::test]
    async fn bridge_needs_registered_session_agent() {
        let conn = Arc::new(OnceLock::new());
        let bridge = DbusBridge::new(conn, Arc::new(SessionRegistry::default()));
        let err = bridge
            .send(1000, KrdpCommand::Start, Duration::from_millis(10))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("barramento") || err.to_string().contains("não registrado")
        );
    }
}
