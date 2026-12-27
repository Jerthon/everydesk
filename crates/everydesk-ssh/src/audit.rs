use everydesk_core::ReasonCode;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::hostkey::HostKeyInfo;
use crate::policy::TransferDirection;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshAuditKind {
    ConnectRequested,
    HostKeyPinned,
    HostKeyRejected,
    Authenticated,
    AuthFailed,
    CredentialsSaved,
    VaultUnavailable,
    TerminalOpened,
    TerminalDenied,
    TerminalClosed,
    SftpOpened,
    SftpDenied,
    TransferCompleted,
    TransferDenied,
    TransferFailed,
    IdleTimeout,
    SessionEnded,
}

/// Auditoria do SSH: pseudônimo da sessão e resultado. Nunca credenciais, contas,
/// comandos, saída do terminal nem nomes de arquivo; o conteúdo transferido entra só pelo SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAuditRecord {
    pub ts: String,
    pub component: String,
    pub event: SshAuditKind,
    pub session_ref: String,
    pub profile_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<ReasonCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<TransferDirection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
}

/// Eventos para a UI/FFI. Assim como no RDP, nenhum carrega segredo ou conteúdo.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SshEvent {
    HostKeyPinned {
        fingerprint: String,
    },
    HostKeyRejected {
        code: ReasonCode,
        presented: HostKeyInfo,
    },
    Authenticated,
    Warning {
        code: ReasonCode,
        message: String,
    },
    Audit(SshAuditRecord),
}

pub type SshEventSender = mpsc::UnboundedSender<SshEvent>;

#[derive(Debug, Clone)]
pub(crate) struct Auditor {
    session_ref: String,
    profile_id: Uuid,
    events: SshEventSender,
}

impl Auditor {
    pub(crate) fn new(profile_id: Uuid, events: SshEventSender) -> Self {
        Self {
            session_ref: Uuid::new_v4().simple().to_string(),
            profile_id,
            events,
        }
    }

    pub(crate) fn session_ref(&self) -> &str {
        &self.session_ref
    }

    pub(crate) fn emit(&self, event: SshEvent) {
        // Receptor fechado: a UI saiu, e a sessão segue sem eventos.
        let _ = self.events.send(event);
    }

    pub(crate) fn audit(&self, event: SshAuditKind, fill: impl FnOnce(&mut SshAuditRecord)) {
        let mut record = SshAuditRecord {
            ts: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default(),
            component: "client-ssh".to_owned(),
            event,
            session_ref: self.session_ref.clone(),
            profile_id: self.profile_id,
            code: None,
            host_key_sha256: None,
            direction: None,
            bytes: None,
            content_sha256: None,
        };
        fill(&mut record);
        self.emit(SshEvent::Audit(record));
    }
}
