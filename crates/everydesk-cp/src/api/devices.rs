use axum::Json;
use axum::extract::{FromRequest, Path, Request, State};
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::VerifyingKey;
use everydesk_core::HostCapabilities;
use serde::{Deserialize, Serialize};
use sqlx::types::Json as SqlJson;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiJson, check_text};
use crate::AppState;
use crate::auth::UserAuth;
use crate::error::{ApiError, is_unique_violation};
use crate::keys::{fingerprint, sha256};
use crate::model::DeviceKind;

pub const ENROLLMENT_TOKEN_PREFIX: &str = "edt_";

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    /// Token de cadastro emitido pelo administrador: vale para um só dispositivo.
    pub token: String,
    /// Chave pública Ed25519 (32 bytes) em base64; a privada nunca sai do dispositivo.
    pub public_key: String,
    pub kind: DeviceKind,
    pub os: String,
    pub os_version: String,
    #[serde(default)]
    pub logical_hostname: Option<String>,
    #[serde(default)]
    pub agent_version: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EnrollResponse {
    pub device_id: Uuid,
    pub kind: DeviceKind,
    pub status: &'static str,
    /// Chave pública do CP (base64) para verificar políticas e tokens.
    pub cp_public_key: String,
    pub cp_key_id: String,
}

/// Cadastro do dispositivo com o token emitido pelo administrador (um só uso).
#[utoipa::path(post, path = "/v1/devices/enroll", tag = "devices",
    request_body = EnrollRequest,
    responses(
        (status = 201, body = EnrollResponse),
        (status = 401, description = "Token inválido, usado, revogado ou expirado", body = crate::error::ErrorBody),
        (status = 409, description = "Chave pública já registrada", body = crate::error::ErrorBody),
        (status = 429, description = "Limite de tentativas por origem", body = crate::error::ErrorBody)))]
pub async fn enroll(
    State(state): State<AppState>,
    request: Request,
) -> Result<(StatusCode, Json<EnrollResponse>), ApiError> {
    let client_ip = crate::web::client_ip(
        request.headers(),
        request.extensions(),
        &state.config.trusted_proxies,
    );
    if !state.enroll_limiter.try_acquire(client_ip) {
        return Err(ApiError::TooManyRequests);
    }
    let ApiJson(req) = ApiJson::<EnrollRequest>::from_request(request, &state).await?;
    check_text("os", &req.os, 64)?;
    check_text("os_version", &req.os_version, 64)?;
    if let Some(hostname) = &req.logical_hostname {
        check_hostname(hostname)?;
    }
    if let Some(version) = &req.agent_version {
        check_version(version)?;
    }
    let public_key = parse_public_key(&req.public_key)?;
    if !req.token.starts_with(ENROLLMENT_TOKEN_PREFIX) || req.token.len() > 128 {
        return Err(enroll_failure(&state, client_ip).await);
    }
    let token_hash = sha256(req.token.as_bytes());

    let mut tx = state.db.begin().await?;
    let token: Option<(Uuid, Option<Uuid>, Option<String>)> = sqlx::query_as(
        "UPDATE enrollment_tokens SET used_at = now() \
         WHERE token_hash = $1 AND kind = $2 AND used_at IS NULL AND revoked_at IS NULL \
           AND (expires_at IS NULL OR expires_at > now()) \
         RETURNING id, owner_user_id, label",
    )
    .bind(token_hash.as_slice())
    .bind(req.kind.as_str())
    .fetch_optional(&mut *tx)
    .await?;
    let Some((token_id, owner_user_id, label)) = token else {
        drop(tx);
        return Err(enroll_failure(&state, client_ip).await);
    };
    let device_id: Uuid = sqlx::query_scalar(
        "INSERT INTO devices (owner_user_id, kind, os, os_version, logical_hostname, pubkey, \
             pubkey_fingerprint, status, agent_version, label) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $9) RETURNING id",
    )
    .bind(owner_user_id)
    .bind(req.kind.as_str())
    .bind(&req.os)
    .bind(&req.os_version)
    .bind(&req.logical_hostname)
    .bind(public_key.as_slice())
    .bind(fingerprint(&public_key))
    .bind(&req.agent_version)
    .bind(&label)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| {
        if is_unique_violation(&err) {
            ApiError::Conflict("chave pública já registrada em outro dispositivo".into())
        } else {
            err.into()
        }
    })?;
    sqlx::query("UPDATE enrollment_tokens SET used_by_device = $2 WHERE id = $1")
        .bind(token_id)
        .bind(device_id)
        .execute(&mut *tx)
        .await?;
    crate::audit::record(
        &mut *tx,
        &format!("device:{device_id}"),
        "device.enrolled",
        Some(&format!("device:{device_id}")),
        serde_json::json!({ "kind": req.kind, "enrollment_token": token_id, "label": label }),
        Some(client_ip),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(EnrollResponse {
            device_id,
            kind: req.kind,
            status: "active",
            cp_public_key: state.keys.public_key_b64(),
            cp_key_id: state.keys.key_id().to_owned(),
        }),
    ))
}

async fn enroll_failure(state: &AppState, client_ip: std::net::IpAddr) -> ApiError {
    crate::auth::reject_credentials(
        state,
        client_ip,
        "device.enroll_failed",
        None,
        serde_json::json!({}),
    )
    .await
}

fn parse_public_key(text: &str) -> Result<[u8; 32], ApiError> {
    let invalid = || {
        ApiError::Unprocessable(
            "public_key deve ser uma chave Ed25519 de 32 bytes em base64".into(),
        )
    };
    let bytes: [u8; 32] = STANDARD
        .decode(text.trim())
        .ok()
        .and_then(|raw| raw.try_into().ok())
        .ok_or_else(invalid)?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| invalid())?;
    // Chaves de ordem pequena aceitariam assinaturas forjadas.
    if key.is_weak() {
        return Err(invalid());
    }
    Ok(bytes)
}

pub fn check_hostname(value: &str) -> Result<(), ApiError> {
    let valid = !value.is_empty()
        && value.len() <= 253
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'));
    if valid {
        Ok(())
    } else {
        Err(ApiError::Unprocessable("logical_hostname inválido".into()))
    }
}

pub fn check_version(value: &str) -> Result<(), ApiError> {
    let valid = !value.is_empty()
        && value.len() <= 64
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '~' | '_'));
    if valid {
        Ok(())
    } else {
        Err(ApiError::Unprocessable("versão inválida".into()))
    }
}

/// Usuário comum só enxerga hosts para os quais tem grant vigente; para os demais a resposta é a
/// mesma de host inexistente, para não permitir enumeração.
pub async fn ensure_host_visible(
    state: &AppState,
    user: &UserAuth,
    host_id: Uuid,
) -> Result<(), ApiError> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM devices WHERE id = $1 AND kind = 'host')")
            .bind(host_id)
            .fetch_one(&state.db)
            .await?;
    if !exists {
        return Err(ApiError::NotFound);
    }
    if user.is_staff() {
        return Ok(());
    }
    let granted: bool = sqlx::query_scalar(concat!(
        "SELECT EXISTS (SELECT 1 FROM access_grants g WHERE ",
        grant_match_sql!(),
        ")"
    ))
    .bind(host_id)
    .bind(user.user_id)
    .bind(&user.groups)
    .bind(Option::<Uuid>::None)
    .fetch_one(&state.db)
    .await?;
    if granted {
        Ok(())
    } else {
        Err(ApiError::NotFound)
    }
}

/// Capacidades reportadas pelo agente do host (`HostCapabilities` do core).
#[utoipa::path(get, path = "/v1/devices/{id}/capabilities", tag = "devices",
    params(("id" = Uuid, Path, description = "Id do host")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "HostCapabilities", body = Object),
        (status = 404, description = "Host inexistente, sem grant ou ainda sem heartbeat", body = crate::error::ErrorBody)))]
pub async fn capabilities(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
) -> Result<Json<HostCapabilities>, ApiError> {
    ensure_host_visible(&state, &user, id).await?;
    let caps: Option<SqlJson<HostCapabilities>> = sqlx::query_scalar(
        "SELECT capabilities FROM devices WHERE id = $1 AND capabilities IS NOT NULL",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    caps.map(|caps| Json(caps.0)).ok_or(ApiError::NotFound)
}

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct EndpointView {
    pub id: Uuid,
    pub local_id: String,
    pub backend: String,
    pub address: String,
    pub port: i32,
    pub protocol: String,
    /// Impressão SHA-256 que o agente anunciou no último heartbeat.
    pub cert_sha256: Option<String>,
    /// Impressão fixada no CP e entregue ao cliente na autorização. Quando difere da anunciada,
    /// a autorização é negada com `ED-CERT-001` até um administrador aprovar a troca.
    pub pinned_cert_sha256: Option<String>,
    pub allowed_modes: Vec<String>,
    pub realm: Option<String>,
    pub audio_out_status: Option<String>,
    pub audio_in_status: Option<String>,
    pub private_existing_capability: Option<String>,
    pub curtain_mechanism: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub curtain_verified_at: Option<OffsetDateTime>,
    pub enabled: bool,
}

/// Endpoints do host (um endpoint = um modo, ADR-022) com impressões de certificado.
#[utoipa::path(get, path = "/v1/devices/{id}/endpoints", tag = "devices",
    params(("id" = Uuid, Path, description = "Id do host")),
    security(("bearer" = [])),
    responses((status = 200, body = Vec<EndpointView>), (status = 404, body = crate::error::ErrorBody)))]
pub async fn endpoints(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<EndpointView>>, ApiError> {
    ensure_host_visible(&state, &user, id).await?;
    let rows: Vec<EndpointView> = sqlx::query_as(concat!(
        "SELECT ",
        endpoint_columns_sql!(),
        " FROM host_endpoints WHERE device_id = $1 ORDER BY port, local_id"
    ))
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_must_be_32_bytes_and_not_weak() {
        let good = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(parse_public_key(&STANDARD.encode(good)).is_ok());
        assert!(parse_public_key(&STANDARD.encode([1u8; 16])).is_err());
        // Identidade do grupo (ordem pequena).
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(parse_public_key(&STANDARD.encode(identity)).is_err());
        assert!(parse_public_key("não é base64").is_err());
    }

    #[test]
    fn hostname_and_version_validation() {
        assert!(check_hostname("ws-01.corp.example").is_ok());
        assert!(check_hostname("<script>").is_err());
        assert!(check_version("0.1.0+fc44").is_ok());
        assert!(check_version("1.0; rm -rf").is_err());
    }
}
