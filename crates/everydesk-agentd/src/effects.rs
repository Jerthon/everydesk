use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use everydesk_audit::{AuditEvent, AuditLog};
use everydesk_broker::{Effects, SessionStatus};
use everydesk_core::backend::SessionBackend;
use everydesk_core::endpoint::EndpointSpec;
use everydesk_core::fsm::{AuditRecord, Severity, TerminateReason, TransportId};
use everydesk_core::mode::{BackendId, ShareMode};
use everydesk_core::session::TargetSession;
use everydesk_probe::logind::Logind;
use zbus::{Connection, OwnedFd};

use crate::dbus::{self, OBJECT_PATH};
use crate::login_notice::LoginNotice;

/// O broker espera a emissão do sinal; escrita presa no barramento não pode travar o ator inteiro.
const SIGNAL_TIMEOUT: Duration = Duration::from_secs(2);

pub type Backends = HashMap<BackendId, Arc<dyn SessionBackend>>;

pub struct AgentEffects {
    backends: Backends,
    logind: Logind,
    audit: Arc<AuditLog>,
    inhibitors: Mutex<HashMap<String, OwnedFd>>,
    conn: Arc<OnceLock<Connection>>,
    notice: LoginNotice,
}

impl std::fmt::Debug for AgentEffects {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentEffects")
            .field("backends", &self.backends.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl AgentEffects {
    pub fn new(
        backends: Backends,
        logind: Logind,
        audit: Arc<AuditLog>,
        conn: Arc<OnceLock<Connection>>,
        notice: LoginNotice,
    ) -> Self {
        Self {
            backends,
            logind,
            audit,
            inhibitors: Mutex::new(HashMap::new()),
            conn,
            notice,
        }
    }

    fn record(&self, event: AuditEvent) {
        if let Err(e) = self.audit.record(event) {
            tracing::error!(error = %e, "falha ao gravar auditoria");
        }
    }
}

#[async_trait]
impl Effects for AgentEffects {
    async fn terminate_remote(
        &self,
        backend: Option<BackendId>,
        transport: Option<&TransportId>,
        reason: TerminateReason,
    ) -> Result<(), String> {
        let targets: Vec<&Arc<dyn SessionBackend>> = match backend {
            Some(id) => self.backends.get(&id).into_iter().collect(),
            None => self.backends.values().collect(),
        };
        let mut errors = Vec::new();
        for b in targets {
            if let Err(e) = b.terminate_remote(transport, reason).await {
                errors.push(format!("{}: {e}", b.id()));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    async fn lock_session(&self, session_id: &str) -> Result<(), String> {
        self.logind
            .lock_session(session_id)
            .await
            .map_err(|e| e.to_string())
    }

    async fn unlock_session(&self, session_id: &str) -> Result<(), String> {
        self.logind
            .unlock_session(session_id)
            .await
            .map_err(|e| e.to_string())
    }

    async fn activate_session(&self, session_id: &str) -> Result<(), String> {
        self.logind
            .activate_session(session_id)
            .await
            .map_err(|e| e.to_string())
    }

    async fn set_sleep_inhibitor(&self, session_id: &str, on: bool) -> Result<(), String> {
        if on {
            let fd = self
                .logind
                .inhibit_sleep("Sessão remota EveryDesk ativa")
                .await
                .map_err(|e| e.to_string())?;
            if let Ok(mut map) = self.inhibitors.lock() {
                map.insert(session_id.to_owned(), fd);
            }
        } else if let Ok(mut map) = self.inhibitors.lock() {
            map.remove(session_id);
        }
        Ok(())
    }

    async fn set_private_audio(&self, target: &TargetSession, private: bool) -> Result<(), String> {
        let conn = self.conn.get().ok_or("barramento ainda não conectado")?;
        tokio::time::timeout(
            SIGNAL_TIMEOUT,
            dbus::emit_audio_policy(conn, &target.session_id, private),
        )
        .await
        .map_err(|_| "tempo esgotado ao emitir AudioPolicy".to_owned())?
        .map_err(|e| e.to_string())
    }

    async fn set_share_mode(
        &self,
        backend: Option<BackendId>,
        mode: ShareMode,
    ) -> Result<(), String> {
        let Some(b) = backend.and_then(|id| self.backends.get(&id)) else {
            return Err("sessão sem backend associado".to_owned());
        };
        b.set_share_mode(mode).await.map_err(|e| e.to_string())
    }

    async fn engage_curtain(
        &self,
        backend: Option<BackendId>,
        transport: &TransportId,
    ) -> Result<(), String> {
        let Some(b) = backend.and_then(|id| self.backends.get(&id)) else {
            return Err("sessão sem backend associado".to_owned());
        };
        b.engage_curtain(transport).await.map_err(|e| e.to_string())
    }

    async fn audit(&self, target: &TargetSession, record: &AuditRecord, status: &SessionStatus) {
        let kind = serde_json::to_value(record.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| format!("{:?}", record.kind));
        let mut event = AuditEvent::new("broker", &kind, record.severity)
            .maybe_code(record.reason)
            .uid(target.uid)
            .session(target.session_id.clone())
            .field("handoff", status.handoff.as_str())
            .field("privacy", status.privacy.as_str());
        if let Some(endpoint) = &status.endpoint {
            event = event.field("endpoint", endpoint.as_str());
        }
        if let Some(remote) = &status.remote {
            event = event.field("remote", remote.as_str());
        }
        self.record(event);
    }

    async fn audit_connection(
        &self,
        endpoint: &EndpointSpec,
        transport: &TransportId,
        remote: Option<SocketAddr>,
        up: bool,
    ) {
        let mut event = AuditEvent::new(
            "transport",
            if up {
                "connection_started"
            } else {
                "connection_ended"
            },
            Severity::Info,
        )
        .field("endpoint", endpoint.id.as_str())
        .field("mode", endpoint.modes_label())
        .field("transport", transport.0.as_str());
        if let Some(r) = remote {
            event = event.field("remote", r.to_string());
        }
        self.record(event);
    }

    async fn publish_state(&self, status: &SessionStatus) {
        self.notice.update(status);
        let Some(conn) = self.conn.get() else {
            return;
        };
        match tokio::time::timeout(SIGNAL_TIMEOUT, dbus::emit_state_changed(conn, status)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(error = %e, path = OBJECT_PATH, "falha ao emitir StateChanged");
            }
            Err(_) => {
                tracing::warn!(path = OBJECT_PATH, "tempo esgotado ao emitir StateChanged");
            }
        }
    }

    async fn session_discarded(&self, session_id: &str) {
        self.notice.forget(session_id);
    }
}
