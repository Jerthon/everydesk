use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

use axum::response::sse::Event;
use everydesk_core::{SessionMode, ShareScope};
use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::broadcast;
use utoipa::ToSchema;
use uuid::Uuid;

/// Capacidade por dispositivo: um agente que atrasa mais que isso perde o stream e reconecta,
/// recebendo de novo o estado pendente (revogações e liberações vigentes).
const CHANNEL_CAPACITY: usize = 64;

/// Mensagens enviadas ao agente pelo stream SSE.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMessage {
    Hello {
        device_id: Uuid,
        policy_id: Option<Uuid>,
        policy_version: Option<i32>,
        #[serde(with = "time::serde::rfc3339")]
        #[schema(value_type = String, format = DateTime)]
        server_time: OffsetDateTime,
    },
    /// Liberação temporária do IP de origem do cliente para o endpoint (`dynamic_grant`).
    DynamicGrant {
        session_id: Uuid,
        endpoint_id: Uuid,
        endpoint_local_id: String,
        port: u16,
        #[schema(value_type = String)]
        source_ip: IpAddr,
        #[serde(with = "time::serde::rfc3339")]
        #[schema(value_type = String, format = DateTime)]
        valid_until: OffsetDateTime,
        #[schema(value_type = String)]
        mode: SessionMode,
        client_device_id: Uuid,
        /// Thumbprint RFC 7638 da chave do dispositivo cliente, igual ao `cnf.jkt` do token.
        client_key_thumbprint: String,
    },
    RevokeSession {
        session_id: Uuid,
        reason: String,
        #[serde(with = "time::serde::rfc3339")]
        #[schema(value_type = String, format = DateTime)]
        revoked_at: OffsetDateTime,
    },
    PolicyChanged {
        policy_id: Uuid,
        version: i32,
    },
    /// A confirmação final do compartilhamento acontece no host (polkit), nunca no CP.
    ShareRequest {
        session_id: Uuid,
        request_id: Uuid,
        #[schema(value_type = String)]
        scope: ShareScope,
        duration_minutes: u32,
    },
    ShareStop {
        session_id: Uuid,
    },
    DeviceRevoked,
}

impl AgentMessage {
    pub fn event_name(&self) -> &'static str {
        match self {
            Self::Hello { .. } => "hello",
            Self::DynamicGrant { .. } => "dynamic_grant",
            Self::RevokeSession { .. } => "revoke_session",
            Self::PolicyChanged { .. } => "policy_changed",
            Self::ShareRequest { .. } => "share_request",
            Self::ShareStop { .. } => "share_stop",
            Self::DeviceRevoked => "device_revoked",
        }
    }

    pub fn to_sse(&self) -> Event {
        Event::default()
            .event(self.event_name())
            .json_data(self)
            .unwrap_or_else(|_| Event::default().comment("falha ao serializar mensagem"))
    }
}

/// Canais SSE por dispositivo. Vale para uma instância do CP; com várias instâncias seria preciso
/// um barramento compartilhado (ex.: LISTEN/NOTIFY do Postgres).
#[derive(Debug, Default)]
pub struct AgentHub {
    channels: Mutex<HashMap<Uuid, broadcast::Sender<AgentMessage>>>,
}

impl AgentHub {
    pub fn subscribe(&self, device_id: Uuid) -> broadcast::Receiver<AgentMessage> {
        let mut channels = self.channels.lock().unwrap_or_else(PoisonError::into_inner);
        channels
            .entry(device_id)
            .or_insert_with(|| broadcast::channel(CHANNEL_CAPACITY).0)
            .subscribe()
    }

    /// Entrega a mensagem aos streams abertos do dispositivo; `false` quando nenhum está conectado.
    pub fn send(&self, device_id: Uuid, message: AgentMessage) -> bool {
        let mut channels = self.channels.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(sender) = channels.get(&device_id) else {
            return false;
        };
        if sender.send(message).is_ok() {
            return true;
        }
        channels.remove(&device_id);
        false
    }

    pub fn is_connected(&self, device_id: Uuid) -> bool {
        let channels = self.channels.lock().unwrap_or_else(PoisonError::into_inner);
        channels
            .get(&device_id)
            .is_some_and(|sender| sender.receiver_count() > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivers_only_to_subscribed_device() {
        let hub = AgentHub::default();
        let host = Uuid::new_v4();
        assert!(!hub.send(host, AgentMessage::DeviceRevoked));
        let mut rx = hub.subscribe(host);
        assert!(hub.is_connected(host));
        assert!(hub.send(host, AgentMessage::ShareStop { session_id: host }));
        assert!(matches!(rx.try_recv(), Ok(AgentMessage::ShareStop { .. })));
        assert!(!hub.send(Uuid::new_v4(), AgentMessage::DeviceRevoked));
    }

    #[test]
    fn message_serializes_with_type_tag() {
        let msg = AgentMessage::PolicyChanged {
            policy_id: Uuid::nil(),
            version: 3,
        };
        let json = serde_json::to_value(&msg).unwrap();
        assert_eq!(json["type"], "policy_changed");
        assert_eq!(json["version"], 3);
    }
}
