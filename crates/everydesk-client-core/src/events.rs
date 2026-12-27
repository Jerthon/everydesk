use std::fmt;

use everydesk_rdp::{
    CertTarget, ChannelId, ChannelState, DisconnectReason, EngineMetrics, Monitor, RemoteCursor,
};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::certs::CertificateIssue;
use crate::connection::ConnectFailure;
use crate::diagnostics::Diagnosis;
use crate::route::{Route, RouteDecision};
use everydesk_core::ReasonCode;

/// Etapas exibidas na tela de conexão, na ordem em que acontecem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Route,
    Gateway,
    Tls,
    Nla,
    Channels,
    Session,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StageStatus {
    Started,
    Succeeded,
    Skipped,
    Failed { code: ReasonCode, message: String },
}

/// Eventos de uma conexão para a UI/CLI. Não carregam segredos nem conteúdo de tela.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientEvent {
    Stage {
        attempt: u32,
        stage: Stage,
        status: StageStatus,
    },
    RouteDecided {
        decision: RouteDecision,
    },
    Connected {
        attempt: u32,
    },
    /// Falha da primeira tentativa; a conexão termina logo em seguida com `Closed`.
    ConnectFailed {
        failure: ConnectFailure,
    },
    CertificatePinned {
        target: CertTarget,
        sha256: String,
    },
    CertificateRejected {
        code: ReasonCode,
        issue: CertificateIssue,
    },
    ChannelState {
        channel: ChannelId,
        state: ChannelState,
    },
    /// Há quadro novo no framebuffer; só reemitido depois que a UI o consumir.
    FrameReady {
        seq: u64,
    },
    Metrics {
        metrics: EngineMetrics,
        diagnosis: Diagnosis,
    },
    MicrophoneMuted {
        muted: bool,
    },
    /// O som do host começou ou parou de sair neste aparelho. A sessão que termina ou reconecta não avisa: a
    /// nova começa em silêncio.
    SoundPlaying {
        playing: bool,
    },
    Disconnected {
        reason: DisconnectReason,
        will_reconnect: bool,
    },
    Reconnecting {
        attempt: u32,
        delay_ms: u64,
    },
    /// A sessão vai reconectar no tamanho novo da janela: o servidor não muda a resolução de uma
    /// sessão aberta.
    ResolutionChanging {
        width: u32,
        height: u32,
    },
    ReconnectGaveUp {
        attempts: u32,
        elapsed_ms: u64,
        /// Falha da última tentativa; `None` quando o prazo acabou antes dela. Sem `retryable` (credencial ou
        /// certificado recusado, acesso vencido), insistir não resolve e o app não tenta de novo sozinho.
        failure: Option<ConnectFailure>,
    },
    Warning {
        code: ReasonCode,
        message: String,
    },
    /// Texto que o host pôs na área de transferência, já filtrado pela direção liberada.
    ClipboardText {
        text: ClipboardText,
    },
    /// Forma nova do cursor do host; repetições da mesma forma não chegam aqui.
    Cursor {
        cursor: RemoteCursor,
    },
    /// Monitores do host dentro do quadro, a cada ativação (vazio quando o host não informa).
    RemoteMonitors {
        monitors: Vec<Monitor>,
    },
    Audit(AuditRecord),
    /// Último evento da conexão.
    Closed,
}

/// Conteúdo da área de transferência do host. Só a UI lê o texto: `Debug` e a serialização (log,
/// `--json` do CLI) mostram o tamanho.
#[derive(Clone, PartialEq, Eq)]
pub struct ClipboardText(String);

impl ClipboardText {
    pub fn new(text: String) -> Self {
        Self(text)
    }

    pub fn into_string(self) -> String {
        self.0
    }

    pub fn chars(&self) -> usize {
        self.0.chars().count()
    }
}

impl fmt::Debug for ClipboardText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClipboardText({} caracteres)", self.chars())
    }
}

impl Serialize for ClipboardText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("ClipboardText", 1)?;
        state.serialize_field("chars", &self.chars())?;
        state.end()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    ConnectRequested,
    RouteDecided,
    StageSucceeded,
    StageFailed,
    CertificatePinned,
    CertificateRejected,
    CredentialsSaved,
    VaultUnavailable,
    SessionEstablished,
    ChannelChanged,
    MicrophoneMuted,
    MicrophoneUnmuted,
    ReconnectAttempt,
    ReconnectGaveUp,
    ViewOnlyEnabled,
    ViewOnlyDisabled,
    InputBlocked,
    SessionExpiring,
    SessionExpired,
    SessionIdle,
    RemoteLocked,
    SessionEnded,
    /// Pasta de troca (T-501): só direção, tamanho e SHA-256, nunca o nome do arquivo.
    FileSent,
    FileReceived,
    FileRefused,
}

/// Registro de auditoria do cliente: pseudônimo da sessão, etapa e código;
/// nunca credenciais, contas, conteúdo de tela, clipboard ou teclas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub ts: String,
    pub component: String,
    pub event: AuditKind,
    pub session_ref: String,
    pub profile_id: Uuid,
    pub engine: String,
    pub attempt: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<Stage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<ReasonCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<Route>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<ChannelId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer: Option<crate::transfer::TransferRecord>,
}

impl AuditRecord {
    pub fn new(
        event: AuditKind,
        session_ref: &str,
        profile_id: Uuid,
        engine: &str,
        attempt: u32,
    ) -> Self {
        Self {
            ts: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default(),
            component: "client".to_owned(),
            event,
            session_ref: session_ref.to_owned(),
            profile_id,
            engine: engine.to_owned(),
            attempt,
            stage: None,
            code: None,
            route: None,
            cert_sha256: None,
            channel: None,
            transfer: None,
        }
    }
}
