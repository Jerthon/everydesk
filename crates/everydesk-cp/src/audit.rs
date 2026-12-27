//! Auditoria central (append-only) e direitos do titular.

use std::net::IpAddr;

use ipnet::IpNet;
use serde::Serialize;
use serde_json::{Map, Value};
use sqlx::types::Json;
use sqlx::{PgExecutor, PgPool};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::AppState;
use crate::error::ApiError;

/// Chaves que nunca podem chegar ao banco de auditoria, mesmo que um agente as envie por engano.
const SENSITIVE_KEY_FRAGMENTS: &[&str] = &[
    "password",
    "passwd",
    "senha",
    "secret",
    "token",
    "ticket",
    "authorization",
    "cookie",
    "credential",
    "private_key",
    "clipboard",
    "keystroke",
    "content",
    "ntlm",
    "kerberos",
    "otp",
];

pub const REDACTED: &str = "<redigido>";

pub async fn record<'e>(
    db: impl PgExecutor<'e>,
    actor: &str,
    kind: &str,
    target: Option<&str>,
    data: Value,
    source_ip: Option<IpAddr>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO events (ts, actor, type, target, data, source_ip) VALUES (now(), $1, $2, $3, $4, $5)",
    )
    .bind(actor)
    .bind(kind)
    .bind(target)
    .bind(Json(data))
    .bind(source_ip)
    .execute(db)
    .await?;
    Ok(())
}

/// Para eventos acessórios (ex.: falhas de autenticação): a requisição segue mesmo se a gravação falhar.
pub async fn record_quietly(
    db: &PgPool,
    actor: &str,
    kind: &str,
    target: Option<&str>,
    data: Value,
    source_ip: Option<IpAddr>,
) {
    if let Err(err) = record(db, actor, kind, target, data, source_ip).await {
        tracing::error!(error = %err, event = kind, "falha ao gravar evento de auditoria");
    }
}

pub fn redact(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, inner) in map.iter_mut() {
                let lower = key.to_ascii_lowercase();
                if SENSITIVE_KEY_FRAGMENTS
                    .iter()
                    .any(|frag| lower.contains(frag))
                {
                    *inner = Value::String(REDACTED.into());
                } else {
                    redact(inner);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(redact),
        _ => {}
    }
}

pub fn redact_map(map: Map<String, Value>) -> Value {
    let mut value = Value::Object(map);
    redact(&mut value);
    value
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SubjectExport {
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub generated_at: OffsetDateTime,
    #[schema(value_type = Object)]
    pub user: Value,
    #[schema(value_type = Vec<Object>)]
    pub groups: Vec<Value>,
    #[schema(value_type = Vec<Object>)]
    pub devices: Vec<Value>,
    #[schema(value_type = Vec<Object>)]
    pub grants: Vec<Value>,
    #[schema(value_type = Vec<Object>)]
    pub sessions: Vec<Value>,
    #[schema(value_type = Vec<Object>)]
    pub events: Vec<Value>,
}

/// Exportação dos dados do próprio titular. Só entram linhas ligadas ao `user_id`; dados do host
/// de destino (que pode pertencer a outra pessoa) aparecem apenas como identificador.
pub async fn export_subject(db: &PgPool, user_id: Uuid) -> Result<SubjectExport, ApiError> {
    let user: Option<Json<Value>> = sqlx::query_scalar(
        "SELECT to_jsonb(t) FROM (SELECT id, oidc_issuer, oidc_subject, display_name, status, \
         mfa_assurance, directory_identity, created_at, updated_at FROM users WHERE id = $1) t",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await?;
    let user = user.ok_or(ApiError::NotFound)?.0;

    let fetch = |sql: &'static str| async move {
        let rows: Json<Vec<Value>> = sqlx::query_scalar(sql).bind(user_id).fetch_one(db).await?;
        Ok::<_, sqlx::Error>(rows.0)
    };
    let groups = fetch(jsonb_rows_sql!(
        "SELECT g.name, g.source FROM user_groups ug JOIN groups g ON g.id = ug.group_id WHERE ug.user_id = $1"
    ))
    .await?;
    let devices = fetch(jsonb_rows_sql!(
        "SELECT id, kind, os, os_version, logical_hostname, label, status, agent_version, enrolled_at, \
         last_seen_at, revoked_at FROM devices WHERE owner_user_id = $1 ORDER BY enrolled_at"
    ))
    .await?;
    let grants = fetch(jsonb_rows_sql!(
        "SELECT id, host_device_id, scopes, valid_from, valid_until, origin, created_at, revoked_at \
         FROM access_grants WHERE subject_type = 'user' AND subject_id = $1 ORDER BY created_at"
    ))
    .await?;
    let sessions = fetch(jsonb_rows_sql!(
        "SELECT id, host_device_id, client_device_id, client_kind, started_at, ended_at, mode, result, \
         deny_reason_code, end_cause, host(source_ip) AS source_ip, masklen(source_ip) AS source_ip_prefix, \
         privacy_state, privacy_transitions, revoked_at FROM session_connections \
         WHERE user_id = $1 ORDER BY started_at"
    ))
    .await?;
    let mut events = fetch(jsonb_rows_sql!(
        "SELECT ts, type, target, data, host(source_ip) AS source_ip, masklen(source_ip) AS source_ip_prefix \
         FROM events WHERE actor = 'user:' || $1::text ORDER BY id"
    ))
    .await?;
    redact_third_parties(&mut events, user_id);
    Ok(SubjectExport {
        generated_at: OffsetDateTime::now_utc(),
        user,
        groups,
        devices,
        grants,
        sessions,
        events,
    })
}

/// Anonimiza o titular: remove identificadores diretos, revoga acessos e apaga IPs ligados a ele.
/// Roda no pool de manutenção porque precisa alterar `events`, que é append-only para a aplicação.
pub async fn anonymize_user(
    state: &AppState,
    user_id: Uuid,
    actor: Uuid,
) -> Result<Vec<Uuid>, ApiError> {
    let mut tx = state.maintenance_db.begin().await?;
    let updated = sqlx::query(
        "UPDATE users SET oidc_subject = 'anonimizado:' || id::text, display_name = NULL, \
         directory_identity = NULL, mfa_assurance = NULL, status = 'anonymized', updated_at = now() \
         WHERE id = $1 AND status <> 'anonymized'",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?;
        return Err(if exists {
            ApiError::Conflict("usuário já anonimizado".into())
        } else {
            ApiError::NotFound
        });
    }
    sqlx::query("DELETE FROM user_groups WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE access_grants SET revoked_at = now() \
         WHERE subject_type = 'user' AND subject_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM console_sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    // Dispositivos pessoais carregam nomes como "notebook-fulano" (hostname ou nome dado no
    // cadastro, também guardado no token) e deixam de ter dono ativo.
    sqlx::query(
        "UPDATE devices SET logical_hostname = NULL, label = NULL, \
         status = CASE WHEN kind = 'client' THEN 'revoked' ELSE status END, \
         revoked_at = CASE WHEN kind = 'client' AND revoked_at IS NULL THEN now() ELSE revoked_at END \
         WHERE owner_user_id = $1",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE enrollment_tokens SET label = NULL WHERE owner_user_id = $1 AND label IS NOT NULL",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE session_connections SET source_ip = NULL WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL everydesk.retention = 'on'")
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE events SET source_ip = NULL WHERE actor = 'user:' || $1::text AND source_ip IS NOT NULL")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    // O nome dado no cadastro também fica nos eventos do cadastro (ator é o dispositivo, pelo índice) e
    // da emissão do token (ator é o admin: varre `events`, numa ação rara).
    sqlx::query(
        "UPDATE events SET data = data - 'label' \
         WHERE actor IN (SELECT 'device:' || id::text FROM devices WHERE owner_user_id = $1) \
         AND type = 'device.enrolled' AND jsonb_typeof(data->'label') = 'string'",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE events SET data = data - 'label' \
         WHERE type = 'enrollment_token.created' AND data->>'owner_user_id' = $1::text \
         AND jsonb_typeof(data->'label') = 'string'",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    let live: Vec<Uuid> = sqlx::query_scalar(concat!(
        "SELECT s.id FROM session_connections s WHERE s.user_id = $1 AND ",
        revocable_session_sql!()
    ))
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?;
    record(
        &mut *tx,
        &format!("user:{actor}"),
        "user.anonymized",
        Some(&format!("user:{user_id}")),
        serde_json::json!({}),
        None,
    )
    .await?;
    tx.commit().await?;
    Ok(live)
}

/// Ações do próprio titular podem citar outras pessoas (ex.: um admin que concedeu acesso a
/// alguém); na exportação esses identificadores viram um marcador.
fn redact_third_parties(events: &mut [Value], user_id: Uuid) {
    const THIRD_PARTY: &str = "<terceiro>";
    fn walk(value: &mut Value, own: &str) {
        match value {
            Value::Object(map) => {
                for (key, inner) in map.iter_mut() {
                    let names_person = key == "subject_id" || key.ends_with("user_id");
                    if names_person && inner.as_str().is_some_and(|id| id != own) {
                        *inner = Value::String(THIRD_PARTY.into());
                    } else {
                        walk(inner, own);
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|item| walk(item, own)),
            _ => {}
        }
    }
    let own = user_id.to_string();
    let own_target = format!("user:{own}");
    for event in events {
        if let Some(target) = event.get_mut("target")
            && target
                .as_str()
                .is_some_and(|t| t.starts_with("user:") && t != own_target)
        {
            *target = Value::String(format!("user:{THIRD_PARTY}"));
        }
        if let Some(data) = event.get_mut("data") {
            walk(data, &own);
        }
    }
}

/// Renderização de IP para console e API: mostra o prefixo quando o endereço já foi truncado.
pub fn display_ip(ip: Option<IpNet>) -> String {
    match ip {
        None => "—".into(),
        Some(net) if net.prefix_len() == net.max_prefix_len() => net.addr().to_string(),
        Some(net) => net.trunc().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_covers_nested_sensitive_keys() {
        let mut value = serde_json::json!({
            "session_ref": "s-1",
            "Password": "hunter2",
            "nested": { "access_token": "abc", "items": [{ "clipboard_text": "x" }] },
            "code": "ED-PRIV-002"
        });
        redact(&mut value);
        let text = value.to_string();
        assert!(!text.contains("hunter2") && !text.contains("abc") && !text.contains("\"x\""));
        assert_eq!(value["session_ref"], "s-1");
        assert_eq!(value["code"], "ED-PRIV-002");
        assert_eq!(value["nested"]["access_token"], REDACTED);
    }

    #[test]
    fn display_ip_shows_truncated_prefix() {
        assert_eq!(
            display_ip(Some("192.0.2.7/32".parse().unwrap())),
            "192.0.2.7"
        );
        assert_eq!(
            display_ip(Some("192.0.2.0/24".parse().unwrap())),
            "192.0.2.0/24"
        );
        assert_eq!(display_ip(None), "—");
    }
}
