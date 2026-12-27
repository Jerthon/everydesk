use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use async_trait::async_trait;
use futures_core::Stream;
pub use zeroize::Zeroizing;

use crate::capability::CapabilityStatus;
use crate::endpoint::EndpointSpec;
use crate::fsm::{TerminateReason, TransportId};
use crate::mode::{BackendId, CurtainMechanism, Feature, SessionMode, ShareMode};
use crate::reason::ReasonCode;

/// Eventos que o adaptador consegue observar no servidor RDP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendEvent {
    TransportUp {
        transport: TransportId,
        remote: Option<SocketAddr>,
    },
    Authenticated {
        transport: TransportId,
        user: String,
        /// Modo que o servidor deu à conexão, entre os do endpoint (servidor próprio, T-255). `None`: o
        /// servidor não diz, e vale o modo padrão do endpoint.
        mode: Option<SessionMode>,
    },
    StreamStarted {
        transport: TransportId,
        session_id: String,
    },
    StreamStopped {
        transport: TransportId,
    },
    TransportDown {
        transport: TransportId,
    },
    Error {
        reason: ReasonCode,
        detail: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendProbe {
    pub backend: BackendId,
    pub installed: bool,
    pub version: Option<String>,
    pub result: Result<(), ReasonCode>,
    /// Como o adaptador tira a sessão da tela física neste host; sem mecanismo não há modo privado.
    pub curtain_mechanism: Option<CurtainMechanism>,
    /// Modos que o adaptador provisiona neste host, ou o motivo de não provisionar; o que ficar de fora
    /// é indisponível. A disponibilidade sai daqui, e a matriz só registra limitações conhecidas (T-139).
    pub modes: BTreeMap<SessionMode, CapabilityStatus>,
    /// Recursos que o adaptador conhece neste host; o que ficar de fora segue o `Matrix::evaluate`.
    pub features: BTreeMap<Feature, CapabilityStatus>,
    /// `Some(false)` quando o servidor só autentica depois do TLS (sem CredSSP).
    pub transport_nla: Option<bool>,
    pub notes: Vec<String>,
}

/// Material de provisionamento; a senha de transporte NLA nunca é a senha da conta do usuário (ADR-023).
#[derive(Clone)]
pub struct ProvisionMaterial {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub transport_username: String,
    pub transport_password: String,
}

impl std::fmt::Debug for ProvisionMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvisionMaterial")
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("transport_username", &self.transport_username)
            .field("transport_password", &"<redigido>")
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("não suportado: {0}")]
    Unsupported(ReasonCode),
    #[error("comando {program} falhou (status {status}): {stderr}")]
    Command {
        program: String,
        status: i32,
        stderr: String,
    },
    #[error("E/S: {0}")]
    Io(#[from] std::io::Error),
    /// O titular está fora da sessão, ou o agente dela ainda não subiu.
    #[error("agente de sessão do UID {0} não registrado")]
    NoSessionAgent(u32),
    #[error("{0}")]
    Other(String),
}

impl BackendError {
    pub fn reason(&self) -> ReasonCode {
        match self {
            Self::Unsupported(reason) => *reason,
            _ => ReasonCode::BackendError,
        }
    }
}

pub type BackendEventStream = Pin<Box<dyn Stream<Item = BackendEvent> + Send>>;

/// Canal agente de sistema → agente de sessão do UID para backends servidos no contexto do usuário.
/// O conteúdo é um comando JSON do adaptador que o emite; a implementação real usa sinal D-Bus unicast.
/// O JSON pode carregar credencial de transporte e chave privada, por isso é zerado ao sair de escopo.
/// No sucesso devolve o detalhe do agente de sessão (vazio na maioria dos comandos), dado não confiável:
/// vem de um processo do usuário.
#[async_trait]
pub trait UserSessionBridge: Send + Sync + std::fmt::Debug {
    async fn send_raw(
        &self,
        uid: u32,
        command_json: Zeroizing<String>,
        timeout: Duration,
    ) -> Result<String, BackendError>;
}

#[async_trait]
pub trait SessionBackend: Send + Sync {
    fn id(&self) -> BackendId;

    async fn probe(&self) -> BackendProbe;

    async fn provision(
        &self,
        endpoint: &EndpointSpec,
        material: &ProvisionMaterial,
    ) -> Result<(), BackendError>;

    async fn set_enabled(&self, endpoint: &EndpointSpec, enabled: bool)
    -> Result<(), BackendError>;

    fn subscribe(&self) -> BackendEventStream;

    async fn terminate_remote(
        &self,
        transport: Option<&TransportId>,
        reason: TerminateReason,
    ) -> Result<(), BackendError>;

    async fn set_share_mode(&self, mode: ShareMode) -> Result<(), BackendError>;

    /// Conexão autorizada no modo privado: o servidor tira a sessão da tela física e a mostra ao
    /// transporte. Quem já faz isso ao autenticar (KRdp) não precisa da ordem.
    async fn engage_curtain(&self, _transport: &TransportId) -> Result<(), BackendError> {
        Ok(())
    }

    /// Impressão SHA-256 do certificado que o endpoint apresenta, quando quem o gerou foi o próprio
    /// adaptador (no contexto do usuário). Material do sistema o agente já conhece: `None`.
    fn served_certificate(&self, _endpoint: &EndpointSpec) -> Option<String> {
        None
    }

    /// Desinstalação: devolve o que o adaptador alterou fora do estado do agente.
    async fn deprovision(&self) -> Result<(), BackendError> {
        Ok(())
    }
}
