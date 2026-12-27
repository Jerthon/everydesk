//! Fixação de certificados dos endpoints: a primeira impressão anunciada pelo host
//! fica fixada e vai ao cliente na autorização; uma troca só vale depois de aprovada aqui.

use axum::Json;
use axum::extract::{Path, State};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::ApiJson;
use super::gateways::parse_fingerprint;
use crate::AppState;
use crate::auth::{ADMIN, UserAuth};
use crate::error::ApiError;

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PinCertificate {
    /// Impressão a fixar (pré-fixação, com ou sem `:`). Ausente aprova a impressão que o host
    /// anunciou por último, depois de conferida fora de banda.
    #[serde(default)]
    pub cert_sha256: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PinnedCertificate {
    pub endpoint_id: Uuid,
    pub pinned_cert_sha256: String,
    /// `false` enquanto o host ainda anuncia outra impressão: a autorização segue negada com
    /// `ED-CERT-001` até o certificado do host coincidir.
    pub matches_announced: bool,
}

pub async fn pin_endpoint_certificate(
    state: &AppState,
    actor: Uuid,
    endpoint_id: Uuid,
    fingerprint: Option<&str>,
) -> Result<PinnedCertificate, ApiError> {
    let pinned = fingerprint.map(parse_fingerprint).transpose()?;
    let mut tx = state.db.begin().await?;
    let current: Option<(Uuid, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT device_id, local_id, cert_sha256, pinned_cert_sha256 FROM host_endpoints \
         WHERE id = $1 FOR UPDATE",
    )
    .bind(endpoint_id)
    .fetch_optional(&mut *tx)
    .await?;
    let (device_id, local_id, announced, before) = current.ok_or(ApiError::NotFound)?;
    let after = match (pinned, &announced) {
        (Some(value), _) => value,
        (None, Some(value)) => value.clone(),
        (None, None) => {
            return Err(ApiError::Conflict(
                "o host ainda não anunciou certificado neste endpoint; informe a impressão a fixar"
                    .into(),
            ));
        }
    };
    sqlx::query(
        "UPDATE host_endpoints SET pinned_cert_sha256 = $2, cert_pinned_at = now(), cert_pinned_by = $3 \
         WHERE id = $1",
    )
    .bind(endpoint_id)
    .bind(&after)
    .bind(actor)
    .execute(&mut *tx)
    .await?;
    crate::audit::record(
        &mut *tx,
        &format!("user:{actor}"),
        "endpoint.cert_pinned",
        Some(&format!("endpoint:{device_id}/{local_id}")),
        serde_json::json!({ "before": before, "after": after, "announced": announced }),
        None,
    )
    .await?;
    tx.commit().await?;
    Ok(PinnedCertificate {
        endpoint_id,
        matches_announced: announced.as_deref() == Some(after.as_str()),
        pinned_cert_sha256: after,
    })
}

/// Fixa a impressão do certificado de um endpoint (admin, MFA).
#[utoipa::path(put, path = "/v1/admin/endpoints/{id}/pin", tag = "admin",
    params(("id" = Uuid, Path, description = "Id do endpoint (`EndpointView.id`)")),
    request_body = PinCertificate,
    security(("bearer" = [])),
    responses(
        (status = 200, body = PinnedCertificate),
        (status = 404, body = crate::error::ErrorBody),
        (status = 409, description = "Nada anunciado para aprovar", body = crate::error::ErrorBody),
        (status = 422, body = crate::error::ErrorBody)))]
pub async fn pin(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
    ApiJson(body): ApiJson<PinCertificate>,
) -> Result<Json<PinnedCertificate>, ApiError> {
    user.require(ADMIN)?;
    let fingerprint = body
        .cert_sha256
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    Ok(Json(
        pin_endpoint_certificate(&state, user.user_id, id, fingerprint).await?,
    ))
}
