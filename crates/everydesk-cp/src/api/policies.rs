use axum::Json;
use axum::extract::{Path, State};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::ApiJson;
use crate::AppState;
use crate::auth::{ADMIN, STAFF, UserAuth};
use crate::error::ApiError;
use crate::policy::{PolicyRow, SavedPolicy};

#[derive(Debug, Serialize, ToSchema)]
pub struct PolicyView {
    pub id: Uuid,
    pub name: String,
    pub profile: String,
    pub version: i32,
    pub is_default: bool,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub signed_at: OffsetDateTime,
    /// `PolicyDocument` do core.
    #[schema(value_type = Object)]
    pub document: serde_json::Value,
}

impl From<PolicyRow> for PolicyView {
    fn from(row: PolicyRow) -> Self {
        Self {
            id: row.id,
            name: row.name,
            profile: row.profile,
            version: row.version,
            is_default: row.is_default,
            signed_at: row.signed_at,
            document: row.document.0,
        }
    }
}

#[utoipa::path(get, path = "/v1/policies", tag = "policies",
    security(("bearer" = [])),
    responses((status = 200, body = Vec<PolicyView>), (status = 403, body = crate::error::ErrorBody)))]
pub async fn list(
    State(state): State<AppState>,
    user: UserAuth,
) -> Result<Json<Vec<PolicyView>>, ApiError> {
    user.require(STAFF)?;
    let rows: Vec<PolicyRow> = sqlx::query_as(concat!(
        "SELECT ",
        policy_columns_sql!(),
        " FROM policies ORDER BY name"
    ))
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows.into_iter().map(PolicyView::from).collect()))
}

#[utoipa::path(get, path = "/v1/policies/{id}", tag = "policies",
    params(("id" = Uuid, Path)),
    security(("bearer" = [])),
    responses((status = 200, body = PolicyView), (status = 404, body = crate::error::ErrorBody)))]
pub async fn get_one(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
) -> Result<Json<PolicyView>, ApiError> {
    user.require(STAFF)?;
    let row: PolicyRow = sqlx::query_as(concat!(
        "SELECT ",
        policy_columns_sql!(),
        " FROM policies WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound)?;
    Ok(Json(row.into()))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PutPolicy {
    /// Obrigatório ao criar; opcional para renomear.
    #[serde(default)]
    pub name: Option<String>,
    /// `PolicyDocument` validado pelo core (invariantes de privacidade são imutáveis).
    #[schema(value_type = Object)]
    pub document: serde_json::Value,
}

/// Grava nova versão da política (ou cria com o id informado) e notifica os agentes afetados.
#[utoipa::path(put, path = "/v1/policies/{id}", tag = "policies",
    params(("id" = Uuid, Path)),
    request_body = PutPolicy,
    security(("bearer" = [])),
    responses(
        (status = 200, body = SavedPolicy),
        (status = 403, body = crate::error::ErrorBody),
        (status = 409, body = crate::error::ErrorBody),
        (status = 422, description = "Política inválida segundo o core", body = crate::error::ErrorBody)))]
pub async fn put(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
    ApiJson(body): ApiJson<PutPolicy>,
) -> Result<Json<SavedPolicy>, ApiError> {
    user.require(ADMIN)?;
    let doc = crate::policy::parse_document(body.document)?;
    let saved =
        crate::policy::save_version(&state, id, body.name.as_deref(), doc, user.user_id).await?;
    Ok(Json(saved))
}
