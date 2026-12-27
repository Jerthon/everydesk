use std::collections::HashSet;
use std::convert::Infallible;
use std::net::IpAddr;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use everydesk_core::endpoint::{EndpointError, EndpointSet, EndpointSpec};
use everydesk_core::{Feature, HandoffState, HostCapabilities, PrivacyState, SessionMode};
use futures_util::{Stream, StreamExt, stream};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::types::Json as SqlJson;
use time::OffsetDateTime;
use tokio_stream::wrappers::BroadcastStream;
use utoipa::ToSchema;
use uuid::Uuid;

use super::check_text;
use super::devices::check_version;
use crate::AppState;
use crate::device_auth::DeviceRequest;
use crate::error::ApiError;
use crate::hub::AgentMessage;
use crate::model::{AgentHealth, ClientKind, DeviceKind, EndCause};
use crate::policy::SignedPolicy;

const MAX_ENDPOINTS: usize = 32;
const MAX_SESSIONS: usize = 64;
const MAX_EVENTS: usize = 500;
const MAX_EVENT_DATA_BYTES: usize = 4096;
/// Limite do histórico de transições por sessão, para a linha não crescer sem fim.
const MAX_TRANSITIONS: i32 = 50;

/// Política vigente assinada para este dispositivo e este pedido, com `valid_until` para o cache
/// fail-closed do agente.
#[utoipa::path(get, path = "/v1/agents/me/policy", tag = "agents",
    security(("device_signature" = [])),
    responses((status = 200, body = SignedPolicy), (status = 401, body = crate::error::ErrorBody)))]
pub async fn policy(
    State(state): State<AppState>,
    request: DeviceRequest,
) -> Result<Json<SignedPolicy>, ApiError> {
    request.require_kind(DeviceKind::Host)?;
    let row = crate::policy::effective(&state.db, request.device.policy_id)
        .await?
        .ok_or_else(|| {
            ApiError::Internal(anyhow::anyhow!("nenhuma política padrão configurada"))
        })?;
    let valid_until = OffsetDateTime::now_utc()
        + time::Duration::minutes(i64::from(state.config.policy_validity_minutes));
    Ok(Json(crate::policy::sign(
        &state.keys,
        row.document()?,
        valid_until,
        row.id,
        request.device.id,
        hex::encode(request.device.nonce),
    )?))
}

/// Stream SSE do agente: revogações, mudanças de política, liberações dinâmicas e pedidos de
/// compartilhamento. Ao conectar, recebe de novo o que ainda está pendente para o host.
#[utoipa::path(get, path = "/v1/agents/me/stream", tag = "agents",
    security(("device_signature" = [])),
    responses((status = 200, description = "text/event-stream com AgentMessage", content_type = "text/event-stream", body = AgentMessage)))]
pub async fn stream(
    State(state): State<AppState>,
    request: DeviceRequest,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    request.require_kind(DeviceKind::Host)?;
    let device_id = request.device.id;
    // Assina antes de ler o estado pendente: assim nada enviado entre as duas etapas se perde
    // (no pior caso chega duplicado, e o agente trata mensagens por id de forma idempotente).
    let live = BroadcastStream::new(state.hub.subscribe(device_id));
    let policy = crate::policy::effective(&state.db, request.device.policy_id).await?;
    let mut initial = vec![AgentMessage::Hello {
        device_id,
        policy_id: policy.as_ref().map(|p| p.id),
        policy_version: policy.as_ref().map(|p| p.version),
        server_time: OffsetDateTime::now_utc(),
    }];
    initial.extend(pending_messages(&state, device_id).await?);
    tracing::info!(device = %device_id, "stream do agente conectado");

    // Atraso além da capacidade do canal encerra o stream; o agente reconecta e recebe o pendente.
    let live = live
        .take_while(|item| std::future::ready(item.is_ok()))
        .filter_map(|item| std::future::ready(item.ok()));
    let events = stream::iter(initial)
        .chain(live)
        .scan(false, |revoked, message| {
            if *revoked {
                return std::future::ready(None);
            }
            *revoked = matches!(message, AgentMessage::DeviceRevoked);
            std::future::ready(Some(message))
        })
        .map(|message| Ok(message.to_sse()));
    Ok(Sse::new(events).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

#[derive(sqlx::FromRow)]
struct PendingRow {
    id: Uuid,
    revoked_at: Option<OffsetDateTime>,
    endpoint_id: Option<Uuid>,
    local_id: Option<String>,
    port: Option<i32>,
    source_ip: Option<ipnet::IpNet>,
    grant_valid_until: Option<OffsetDateTime>,
    mode: Option<String>,
    client_device_id: Option<Uuid>,
    pubkey: Option<Vec<u8>>,
}

/// Revogações vão também para sessões já encerradas enquanto a liberação delas vale: o agente que
/// estava desconectado na hora da revogação ainda pode ter o IP do cliente liberado no firewall.
const PENDING_SQL: &str = "SELECT s.id, s.revoked_at, s.endpoint_id, e.local_id, e.port, s.source_ip, \
        s.grant_valid_until, s.mode, s.client_device_id, c.pubkey \
     FROM session_connections s \
     LEFT JOIN host_endpoints e ON e.id = s.endpoint_id \
     LEFT JOIN devices c ON c.id = s.client_device_id \
     WHERE s.host_device_id = $1 AND ( \
         (s.revoked_at IS NOT NULL AND (s.ended_at IS NULL OR s.grant_valid_until > now())) \
         OR (s.revoked_at IS NULL AND s.ended_at IS NULL AND s.grant_valid_until > now())) \
     ORDER BY s.started_at";

async fn pending_messages(state: &AppState, host: Uuid) -> Result<Vec<AgentMessage>, ApiError> {
    let rows: Vec<PendingRow> = sqlx::query_as(PENDING_SQL)
        .bind(host)
        .fetch_all(&state.db)
        .await?;
    let messages = rows.into_iter().filter_map(|row| {
        if let Some(revoked_at) = row.revoked_at {
            return Some(AgentMessage::RevokeSession {
                session_id: row.id,
                reason: "pending".into(),
                revoked_at,
            });
        }
        let pubkey: [u8; 32] = row.pubkey?.try_into().ok()?;
        Some(AgentMessage::DynamicGrant {
            session_id: row.id,
            endpoint_id: row.endpoint_id?,
            endpoint_local_id: row.local_id?,
            port: u16::try_from(row.port?).ok()?,
            source_ip: row.source_ip?.addr(),
            valid_until: row.grant_valid_until?,
            mode: row.mode?.parse::<SessionMode>().ok()?,
            client_device_id: row.client_device_id?,
            client_key_thumbprint: crate::tokens::jwk_thumbprint(&pubkey),
        })
    });
    Ok(messages.collect())
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatRequest {
    pub agent_version: String,
    #[serde(default)]
    pub os_version: Option<String>,
    pub health: AgentHealth,
    /// `HostCapabilities` do core; obrigatório quando `endpoints` é enviado.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub capabilities: Option<HostCapabilities>,
    #[serde(default)]
    pub endpoints: Option<Vec<HeartbeatEndpoint>>,
    /// Conjunto completo das sessões remotas ativas no host; ausentes são dadas como encerradas.
    #[serde(default)]
    pub sessions: Vec<HeartbeatSession>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatEndpoint {
    #[schema(value_type = Object)]
    pub spec: EndpointSpec,
    /// Endereço anunciado aos clientes (IP ou FQDN alcançável na LAN/VPN).
    pub address: String,
    #[serde(default)]
    pub cert_sha256: Option<String>,
    #[serde(default)]
    pub realm: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub curtain_verified_at: Option<OffsetDateTime>,
    #[serde(default)]
    pub physical_seat: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub virtual_outputs: Option<Value>,
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub device_state: Option<Value>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatSession {
    /// Id do CP para sessões autorizadas; para clientes Microsoft o agente gera um UUID próprio.
    pub session_id: Uuid,
    #[schema(value_type = String)]
    pub privacy_state: PrivacyState,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub handoff_state: Option<HandoffState>,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub mode: Option<SessionMode>,
    #[serde(default)]
    pub client_kind: Option<ClientKind>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HeartbeatResponse {
    pub policy_id: Option<Uuid>,
    /// Quando difere da versão em cache, o agente busca `GET /v1/agents/me/policy`.
    pub policy_version: Option<i32>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub server_time: OffsetDateTime,
}

struct EndpointRow {
    local_id: String,
    backend: String,
    address: String,
    port: i32,
    cert_sha256: Option<String>,
    /// Os modos do endpoint, o padrão primeiro (T-255).
    modes: Vec<String>,
    realm: Option<String>,
    audio_out: String,
    audio_in: String,
    private_existing: String,
    curtain_mechanism: Option<String>,
    curtain_verified_at: Option<OffsetDateTime>,
    physical_seat: Option<String>,
    session_id: Option<String>,
    virtual_outputs: Option<Value>,
    device_state: Option<Value>,
    enabled: bool,
    system_login: bool,
}

/// Heartbeat: estado, versão, capacidades, endpoints e `privacy_state` por sessão.
#[utoipa::path(post, path = "/v1/agents/me/heartbeat", tag = "agents",
    request_body = HeartbeatRequest,
    security(("device_signature" = [])),
    responses((status = 200, body = HeartbeatResponse), (status = 422, body = crate::error::ErrorBody)))]
pub async fn heartbeat(
    State(state): State<AppState>,
    request: DeviceRequest,
) -> Result<Json<HeartbeatResponse>, ApiError> {
    let body: HeartbeatRequest = request.json()?;
    let device = &request.device;
    check_version(&body.agent_version)?;
    if let Some(os_version) = &body.os_version {
        check_text("os_version", os_version, 64)?;
    }
    let is_host = device.kind == DeviceKind::Host;
    if !is_host
        && (body.capabilities.is_some() || body.endpoints.is_some() || !body.sessions.is_empty())
    {
        return Err(ApiError::Unprocessable(
            "capacidades, endpoints e sessões só são aceitos de hosts".into(),
        ));
    }
    if let Some(caps) = &body.capabilities
        && caps.schema_version != HostCapabilities::SCHEMA_VERSION
    {
        return Err(ApiError::Unprocessable(
            "schema_version de capacidades não suportado".into(),
        ));
    }
    let endpoints = match (&body.endpoints, &body.capabilities) {
        (Some(_), None) => {
            return Err(ApiError::Unprocessable(
                "endpoints exigem capabilities no mesmo heartbeat".into(),
            ));
        }
        (Some(endpoints), Some(caps)) => Some(endpoint_rows(endpoints, caps)?),
        (None, _) => None,
    };
    if body.sessions.len() > MAX_SESSIONS {
        return Err(ApiError::Unprocessable(format!(
            "no máximo {MAX_SESSIONS} sessões por heartbeat"
        )));
    }
    // Ids repetidos fariam o ON CONFLICT tocar a mesma linha duas vezes e abortar o comando.
    let unique: HashSet<Uuid> = body.sessions.iter().map(|s| s.session_id).collect();
    if unique.len() != body.sessions.len() {
        return Err(ApiError::Unprocessable(
            "session_id repetido no heartbeat".into(),
        ));
    }
    let private_existing = body
        .capabilities
        .as_ref()
        .map(|caps| status_text(caps.mode_status(SessionMode::PrivateExisting)));

    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE devices SET agent_version = $2, os_version = COALESCE($3, os_version), health = $4, \
             last_seen_at = now(), capabilities = COALESCE($5, capabilities), \
             private_existing_status = COALESCE($6, private_existing_status) \
         WHERE id = $1",
    )
    .bind(device.id)
    .bind(&body.agent_version)
    .bind(&body.os_version)
    .bind(body.health.as_str())
    .bind(body.capabilities.as_ref().map(SqlJson))
    .bind(&private_existing)
    .execute(&mut *tx)
    .await?;
    if let Some(rows) = endpoints {
        sync_endpoints(&mut tx, device.id, rows).await?;
    }
    if is_host {
        sync_sessions(&mut tx, device.id, &body.sessions).await?;
    }
    tx.commit().await?;

    let policy = crate::policy::effective(&state.db, device.policy_id).await?;
    Ok(Json(HeartbeatResponse {
        policy_id: policy.as_ref().map(|p| p.id),
        policy_version: policy.as_ref().map(|p| p.version),
        server_time: OffsetDateTime::now_utc(),
    }))
}

fn status_text(status: everydesk_core::CapabilityStatus) -> String {
    let json = serde_json::to_value(status).unwrap_or(Value::Null);
    match (json["status"].as_str(), status.reason()) {
        (Some(label), Some(reason)) => format!("{label}:{}", reason.code()),
        (Some(label), None) => label.to_owned(),
        _ => "UNKNOWN".to_owned(),
    }
}

/// Valida a estrutura de cada endpoint com as regras do core. Falta de capacidade não recusa o
/// heartbeat: o agente informa o estado real e o CP registra o motivo para o console.
fn endpoint_rows(
    endpoints: &[HeartbeatEndpoint],
    caps: &HostCapabilities,
) -> Result<Vec<EndpointRow>, ApiError> {
    if endpoints.len() > MAX_ENDPOINTS {
        return Err(ApiError::Unprocessable(format!(
            "no máximo {MAX_ENDPOINTS} endpoints"
        )));
    }
    let mut seen = HashSet::new();
    endpoints
        .iter()
        .map(|ep| {
            let spec = &ep.spec;
            match EndpointSet::default().validate_new(spec, caps) {
                Ok(()) | Err(EndpointError::Capability(_)) => {}
                Err(err) => {
                    return Err(ApiError::Unprocessable(format!(
                        "endpoint '{}': {err}",
                        spec.id
                    )));
                }
            }
            if !seen.insert(spec.id.clone()) {
                return Err(ApiError::Unprocessable(format!(
                    "endpoint '{}' duplicado",
                    spec.id
                )));
            }
            check_address(&ep.address)?;
            if let Some(cert) = &ep.cert_sha256
                && (cert.len() != 64 || !cert.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(ApiError::Unprocessable(
                    "cert_sha256 deve ter 64 dígitos hex".into(),
                ));
            }
            for (field, value, max) in [
                ("realm", &ep.realm, 255),
                ("physical_seat", &ep.physical_seat, 64),
                ("session_id", &ep.session_id, 64),
            ] {
                if let Some(value) = value {
                    check_text(field, value, max)?;
                }
            }
            for value in [&ep.virtual_outputs, &ep.device_state]
                .into_iter()
                .flatten()
            {
                if value.to_string().len() > MAX_EVENT_DATA_BYTES {
                    return Err(ApiError::Unprocessable(
                        "estado de endpoint grande demais".into(),
                    ));
                }
            }
            let backend_caps = caps.backend(spec.backend);
            Ok(EndpointRow {
                local_id: spec.id.clone(),
                backend: spec.backend.as_str().to_owned(),
                address: ep.address.clone(),
                port: i32::from(spec.port),
                cert_sha256: ep.cert_sha256.as_ref().map(|c| c.to_ascii_lowercase()),
                modes: spec.modes().map(|m| m.as_str().to_owned()).collect(),
                realm: ep.realm.clone(),
                audio_out: status_text(caps.feature(spec.backend, Feature::AudioOut)),
                audio_in: status_text(caps.feature(spec.backend, Feature::AudioIn)),
                private_existing: status_text(
                    caps.status(spec.backend, SessionMode::PrivateExisting),
                ),
                curtain_mechanism: backend_caps
                    .and_then(|b| b.curtain_mechanism)
                    .and_then(|m| serde_json::to_value(m).ok())
                    .and_then(|v| v.as_str().map(str::to_owned)),
                curtain_verified_at: ep.curtain_verified_at,
                physical_seat: ep.physical_seat.clone(),
                session_id: ep.session_id.clone(),
                virtual_outputs: ep.virtual_outputs.clone(),
                device_state: ep.device_state.clone(),
                enabled: spec.enabled,
                system_login: spec.system_login,
            })
        })
        .collect()
}

fn check_address(address: &str) -> Result<(), ApiError> {
    let hostname_ok = !address.is_empty()
        && address.len() <= 253
        && address
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'));
    if address.parse::<IpAddr>().is_ok() || hostname_ok {
        Ok(())
    } else {
        Err(ApiError::Unprocessable(format!(
            "endereço de endpoint inválido: {address}"
        )))
    }
}

async fn sync_endpoints(
    tx: &mut sqlx::PgConnection,
    device_id: Uuid,
    rows: Vec<EndpointRow>,
) -> Result<(), sqlx::Error> {
    let local_ids: Vec<String> = rows.iter().map(|row| row.local_id.clone()).collect();
    sqlx::query("DELETE FROM host_endpoints WHERE device_id = $1 AND NOT (local_id = ANY($2))")
        .bind(device_id)
        .bind(&local_ids)
        .execute(&mut *tx)
        .await?;
    let previous: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT local_id, cert_sha256, pinned_cert_sha256 FROM host_endpoints WHERE device_id = $1",
    )
    .bind(device_id)
    .fetch_all(&mut *tx)
    .await?;
    for row in &rows {
        let Some(announced) = &row.cert_sha256 else {
            continue;
        };
        let Some((_, last, Some(pinned))) = previous.iter().find(|p| p.0 == row.local_id) else {
            continue;
        };
        // Registra a troca uma vez, quando aparece; os heartbeats seguintes repetem a mesma impressão.
        if announced != pinned && last.as_ref() != Some(announced) {
            metrics::counter!("everydesk_endpoint_cert_changes_total").increment(1);
            crate::audit::record(
                &mut *tx,
                &format!("device:{device_id}"),
                "endpoint.cert_changed",
                Some(&format!("endpoint:{device_id}/{}", row.local_id)),
                serde_json::json!({ "pinned": pinned, "announced": announced }),
                None,
            )
            .await?;
        }
    }
    for row in rows {
        // A primeira impressão anunciada fica fixada (o heartbeat é assinado pela chave do host);
        // trocas posteriores só valem depois de aprovadas no console.
        sqlx::query(
            "INSERT INTO host_endpoints AS cur (device_id, local_id, backend, address, port, protocol, cert_sha256, \
                 allowed_modes, realm, audio_out_status, audio_in_status, private_existing_capability, \
                 curtain_mechanism, curtain_verified_at, physical_seat, session_id, virtual_outputs, \
                 device_state, enabled, updated_at, pinned_cert_sha256, cert_pinned_at, system_login) \
             VALUES ($1, $2, $3, $4, $5, 'rdp', $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, \
                 $18, now(), $6, CASE WHEN $6::text IS NOT NULL THEN now() END, $19) \
             ON CONFLICT (device_id, local_id) DO UPDATE SET backend = EXCLUDED.backend, \
                 pinned_cert_sha256 = COALESCE(cur.pinned_cert_sha256, EXCLUDED.cert_sha256), \
                 cert_pinned_at = CASE WHEN cur.pinned_cert_sha256 IS NULL AND EXCLUDED.cert_sha256 IS NOT NULL \
                     THEN now() ELSE cur.cert_pinned_at END, \
                 address = EXCLUDED.address, port = EXCLUDED.port, cert_sha256 = EXCLUDED.cert_sha256, \
                 allowed_modes = EXCLUDED.allowed_modes, realm = EXCLUDED.realm, \
                 audio_out_status = EXCLUDED.audio_out_status, audio_in_status = EXCLUDED.audio_in_status, \
                 private_existing_capability = EXCLUDED.private_existing_capability, \
                 curtain_mechanism = EXCLUDED.curtain_mechanism, \
                 curtain_verified_at = EXCLUDED.curtain_verified_at, physical_seat = EXCLUDED.physical_seat, \
                 session_id = EXCLUDED.session_id, virtual_outputs = EXCLUDED.virtual_outputs, \
                 device_state = EXCLUDED.device_state, enabled = EXCLUDED.enabled, \
                 system_login = EXCLUDED.system_login, updated_at = now()",
        )
        .bind(device_id)
        .bind(&row.local_id)
        .bind(&row.backend)
        .bind(&row.address)
        .bind(row.port)
        .bind(&row.cert_sha256)
        .bind(&row.modes)
        .bind(&row.realm)
        .bind(&row.audio_out)
        .bind(&row.audio_in)
        .bind(&row.private_existing)
        .bind(&row.curtain_mechanism)
        .bind(row.curtain_verified_at)
        .bind(&row.physical_seat)
        .bind(&row.session_id)
        .bind(row.virtual_outputs.map(SqlJson))
        .bind(row.device_state.map(SqlJson))
        .bind(row.enabled)
        .bind(row.system_login)
        .execute(&mut *tx)
        .await?;
    }
    Ok(())
}

/// Um único comando para todas as sessões reportadas (sem N+1); as que sumiram do relatório
/// são encerradas porque o heartbeat traz o conjunto completo.
async fn sync_sessions(
    tx: &mut sqlx::PgConnection,
    host: Uuid,
    sessions: &[HeartbeatSession],
) -> Result<(), sqlx::Error> {
    let ids: Vec<Uuid> = sessions.iter().map(|s| s.session_id).collect();
    let states: Vec<String> = sessions
        .iter()
        .map(|s| s.privacy_state.as_str().to_owned())
        .collect();
    let modes: Vec<Option<String>> = sessions
        .iter()
        .map(|s| s.mode.map(|m| m.as_str().to_owned()))
        .collect();
    let kinds: Vec<String> = sessions
        .iter()
        .map(|s| {
            s.client_kind
                .unwrap_or(ClientKind::Unknown)
                .as_str()
                .to_owned()
        })
        .collect();
    let handoffs: Vec<Option<String>> = sessions
        .iter()
        .map(|s| s.handoff_state.map(|h| h.as_str().to_owned()))
        .collect();
    sqlx::query(
        // A transição proposta vai no primeiro elemento de EXCLUDED.privacy_transitions, porque o
        // handoff não é coluna e só assim chega ao ramo de UPDATE. Sessões que a retenção deu
        // como perdidas por falta de notícia voltam a ficar abertas quando o agente as reporta.
        "INSERT INTO session_connections AS s (id, host_device_id, client_kind, mode, result, privacy_state, \
             privacy_transitions, last_reported_at) \
         SELECT r.id, $1, r.kind, r.mode, 'reported', r.state, \
             jsonb_build_array(jsonb_strip_nulls(jsonb_build_object('ts', now(), 'state', r.state, 'handoff', r.handoff))), \
             now() \
         FROM UNNEST($2::uuid[], $3::text[], $4::text[], $5::text[], $7::text[]) AS r(id, state, mode, kind, handoff) \
         ON CONFLICT (id) DO UPDATE SET \
             privacy_transitions = CASE \
                 WHEN s.privacy_state IS NOT DISTINCT FROM EXCLUDED.privacy_state THEN s.privacy_transitions \
                 WHEN jsonb_array_length(s.privacy_transitions) >= $6 \
                     THEN (s.privacy_transitions - 0) || (EXCLUDED.privacy_transitions -> 0) \
                 ELSE s.privacy_transitions || (EXCLUDED.privacy_transitions -> 0) END, \
             privacy_state = EXCLUDED.privacy_state, \
             mode = COALESCE(s.mode, EXCLUDED.mode), \
             last_reported_at = now(), \
             ended_at = NULL, \
             end_cause = NULL \
         WHERE s.host_device_id = EXCLUDED.host_device_id \
           AND (s.ended_at IS NULL OR s.end_cause IN ('agent_lost', 'not_started'))",
    )
    .bind(host)
    .bind(&ids)
    .bind(&states)
    .bind(&modes)
    .bind(&kinds)
    .bind(MAX_TRANSITIONS)
    .bind(&handoffs)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE session_connections SET ended_at = now(), end_cause = 'not_reported' \
         WHERE host_device_id = $1 AND ended_at IS NULL AND last_reported_at IS NOT NULL \
           AND NOT (id = ANY($2))",
    )
    .bind(host)
    .bind(&ids)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EventBatch {
    pub events: Vec<AgentEvent>,
}

#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentEvent {
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub ts: OffsetDateTime,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub data: Option<Map<String, Value>>,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub source_ip: Option<IpAddr>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EventBatchResponse {
    pub accepted: usize,
}

/// Lote de eventos de auditoria do agente (append-only). Chaves sensíveis são redigidas antes
/// de gravar, como defesa extra à redação feita no próprio agente.
#[utoipa::path(post, path = "/v1/agents/me/events", tag = "agents",
    request_body = EventBatch,
    security(("device_signature" = [])),
    responses((status = 202, body = EventBatchResponse), (status = 413, body = crate::error::ErrorBody), (status = 422, body = crate::error::ErrorBody)))]
pub async fn events(
    State(state): State<AppState>,
    request: DeviceRequest,
) -> Result<(StatusCode, Json<EventBatchResponse>), ApiError> {
    let batch: EventBatch = request.json()?;
    if batch.events.is_empty() || batch.events.len() > MAX_EVENTS {
        return Err(ApiError::Unprocessable(format!(
            "envie de 1 a {MAX_EVENTS} eventos"
        )));
    }
    let now = OffsetDateTime::now_utc();
    let oldest = now - time::Duration::days(i64::from(state.config.retention.events_days));
    let mut rows = Vec::with_capacity(batch.events.len());
    for event in batch.events {
        let kind_ok = !event.kind.is_empty()
            && event.kind.len() <= 64
            && event.kind.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            });
        if !kind_ok {
            return Err(ApiError::Unprocessable(
                "type deve usar [a-z0-9._-], até 64 caracteres".into(),
            ));
        }
        if let Some(target) = &event.target {
            check_text("target", target, 128)?;
        }
        if event.ts > now + time::Duration::minutes(5) || event.ts < oldest {
            return Err(ApiError::Unprocessable("ts fora da janela aceita".into()));
        }
        let data = crate::audit::redact_map(event.data.unwrap_or_default());
        if data.to_string().len() > MAX_EVENT_DATA_BYTES {
            return Err(ApiError::Unprocessable(format!(
                "data excede {MAX_EVENT_DATA_BYTES} bytes"
            )));
        }
        rows.push(serde_json::json!({
            "ts": event.ts.format(&time::format_description::well_known::Rfc3339).map_err(|err| ApiError::Internal(err.into()))?,
            "type": event.kind,
            "target": event.target,
            "data": data,
            "source_ip": event.source_ip,
        }));
    }
    let accepted = rows.len();
    sqlx::query(
        "INSERT INTO events (ts, actor, type, target, data, source_ip) \
         SELECT r.ts, $2, r.type, r.target, COALESCE(r.data, '{}'::jsonb), r.source_ip \
         FROM jsonb_to_recordset($1) AS r(ts timestamptz, type text, target text, data jsonb, source_ip inet)",
    )
    .bind(SqlJson(Value::Array(rows)))
    .bind(request.device.actor())
    .execute(&state.db)
    .await?;
    Ok((StatusCode::ACCEPTED, Json(EventBatchResponse { accepted })))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionEnded {
    pub cause: EndCause,
    #[serde(default)]
    pub bytes_in: Option<i64>,
    #[serde(default)]
    pub bytes_out: Option<i64>,
    #[serde(default)]
    pub codec: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionEndedResponse {
    /// Tempo entre a revogação no CP e a confirmação do encerramento pelo agente (meta ≤ 5 s).
    pub revocation_propagation_ms: Option<i32>,
}

/// Confirmação de encerramento pelo agente; mede a propagação de revogações.
#[utoipa::path(post, path = "/v1/agents/me/sessions/{id}/ended", tag = "agents",
    params(("id" = Uuid, Path)),
    request_body = SessionEnded,
    security(("device_signature" = [])),
    responses((status = 200, body = SessionEndedResponse), (status = 404, body = crate::error::ErrorBody)))]
pub async fn session_ended(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    request: DeviceRequest,
) -> Result<Json<SessionEndedResponse>, ApiError> {
    request.require_kind(DeviceKind::Host)?;
    let body: SessionEnded = request.json()?;
    if let Some(codec) = &body.codec {
        check_text("codec", codec, 32)?;
    }
    if body.bytes_in.is_some_and(|b| b < 0) || body.bytes_out.is_some_and(|b| b < 0) {
        return Err(ApiError::Unprocessable(
            "contadores de bytes não podem ser negativos".into(),
        ));
    }
    // O relógio do CP mede a propagação, para não depender da sincronia do relógio do host.
    let row: Option<Option<i32>> = sqlx::query_scalar(
        "UPDATE session_connections SET ended_at = now(), end_cause = $3, bytes_in = $4, bytes_out = $5, \
             codec = COALESCE($6, codec), \
             revocation_propagation_ms = CASE WHEN revoked_at IS NOT NULL \
                 THEN LEAST(extract(epoch FROM (clock_timestamp() - revoked_at)) * 1000, 2147483647)::int END \
         WHERE id = $1 AND host_device_id = $2 AND ended_at IS NULL \
         RETURNING revocation_propagation_ms",
    )
    .bind(id)
    .bind(request.device.id)
    .bind(body.cause.as_str())
    .bind(body.bytes_in)
    .bind(body.bytes_out)
    .bind(&body.codec)
    .fetch_optional(&state.db)
    .await?;
    let propagation = row.ok_or(ApiError::NotFound)?;
    if let Some(ms) = propagation {
        metrics::histogram!("everydesk_revocation_propagation_ms").record(f64::from(ms));
        if ms > 5000 {
            tracing::warn!(session = %id, propagation_ms = ms, "revogação acima da meta de 5 s");
        } else {
            tracing::info!(session = %id, propagation_ms = ms, "revogação confirmada pelo agente");
        }
    }
    crate::audit::record_quietly(
        &state.db,
        &request.device.actor(),
        "session.ended",
        Some(&format!("session:{id}")),
        serde_json::json!({ "cause": body.cause, "revocation_propagation_ms": propagation }),
        None,
    )
    .await;
    Ok(Json(SessionEndedResponse {
        revocation_propagation_ms: propagation,
    }))
}

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use sqlx::PgPool;
    use uuid::Uuid;

    fn filters_host_by_index(node: &Value) -> bool {
        node["Index Cond"]
            .as_str()
            .is_some_and(|cond| cond.contains("host_device_id"))
            || node["Plans"]
                .as_array()
                .is_some_and(|plans| plans.iter().any(filters_host_by_index))
    }

    // Roda a cada conexão do agente: sem índice por host, cada reconexão varria a tabela de sessões.
    #[sqlx::test]
    #[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
    async fn pending_messages_filter_the_host_by_index(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL enable_seqscan = off")
            .execute(&mut *tx)
            .await
            .unwrap();
        let plan: Value = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "EXPLAIN (FORMAT JSON) {}",
            super::PENDING_SQL
        )))
        .bind(Uuid::new_v4())
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert!(filters_host_by_index(&plan[0]["Plan"]), "{plan:#}");
    }
}
