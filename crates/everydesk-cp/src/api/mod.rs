//! API REST v1.

pub mod admin;
pub mod agents;
pub mod certificates;
pub mod devices;
pub mod gateways;
pub mod me;
pub mod policies;
pub mod sessions;

use axum::extract::{DefaultBodyLimit, FromRequest, Request, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde::de::DeserializeOwned;
use utoipa::ToSchema;

use crate::AppState;
use crate::error::ApiError;

/// Lote de eventos do agente: até 500 eventos de no máximo 4 KiB de dados cada.
pub const EVENTS_BODY_LIMIT: usize = 1024 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/devices/enroll", post(devices::enroll))
        .route("/v1/devices/{id}/capabilities", get(devices::capabilities))
        .route("/v1/devices/{id}/endpoints", get(devices::endpoints))
        .route("/v1/sessions", get(sessions::list))
        .route("/v1/sessions/authorize", post(sessions::authorize))
        .route("/v1/sessions/{id}", get(sessions::get_one))
        .route("/v1/sessions/{id}/revoke", post(sessions::revoke))
        .route(
            "/v1/sessions/{id}/share",
            post(sessions::share).delete(sessions::stop_share),
        )
        .route("/v1/policies", get(policies::list))
        .route(
            "/v1/policies/{id}",
            get(policies::get_one).put(policies::put),
        )
        .route("/v1/agents/me/policy", get(agents::policy))
        .route("/v1/agents/me/stream", get(agents::stream))
        .route("/v1/agents/me/heartbeat", post(agents::heartbeat))
        .route(
            "/v1/agents/me/events",
            post(agents::events).layer(DefaultBodyLimit::max(EVENTS_BODY_LIMIT)),
        )
        .route(
            "/v1/agents/me/sessions/{id}/ended",
            post(agents::session_ended),
        )
        .route("/v1/me/export", get(me::export))
        .route("/v1/me/hosts", get(me::hosts))
        .route("/v1/cp/oidc", get(me::oidc_discovery))
        .route(
            "/v1/admin/enrollment-tokens",
            post(admin::create_enrollment_token),
        )
        .route("/v1/admin/devices/{id}/revoke", post(admin::revoke_device))
        .route("/v1/admin/devices/{id}/policy", put(admin::assign_policy))
        .route("/v1/admin/grants", post(admin::create_grant))
        .route("/v1/admin/grants/{id}", delete(admin::revoke_grant))
        .route(
            "/v1/admin/users/{id}/anonymize",
            post(admin::anonymize_user),
        )
        .route(
            "/v1/admin/users/{id}/disable",
            post(admin::disable_user_route),
        )
        .route(
            "/v1/admin/users/{id}/enable",
            post(admin::enable_user_route),
        )
        .route(
            "/v1/admin/gateways",
            get(gateways::list).post(gateways::create),
        )
        .route(
            "/v1/admin/gateways/{id}",
            put(gateways::update).delete(gateways::delete),
        )
        .route("/v1/admin/devices/{id}/gateway", put(gateways::assign))
        .route("/v1/admin/endpoints/{id}/pin", put(certificates::pin))
        .route("/v1/channel", get(crate::channel::index))
        .route("/v1/channel/{file}", get(crate::channel::file))
        .route("/v1/cp/public-key", get(public_key))
        .route("/v1/openapi.json", get(openapi_json))
        .route("/healthz", get(healthz))
}

/// `Json` com rejeições no formato de erro da API.
#[derive(Debug)]
pub struct ApiJson<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for ApiJson<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(match rejection.status() {
                StatusCode::PAYLOAD_TOO_LARGE => ApiError::PayloadTooLarge,
                StatusCode::UNSUPPORTED_MEDIA_TYPE => {
                    ApiError::BadRequest("use Content-Type: application/json".into())
                }
                _ => ApiError::Unprocessable(format!("JSON inválido: {}", rejection.body_text())),
            }),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PublicKeyResponse {
    pub algorithm: &'static str,
    /// Chave pública Ed25519 (32 bytes) em base64.
    pub public_key: String,
    /// SHA-256 hex da chave pública; aparece como `kid` nos tokens de conexão.
    pub key_id: String,
    #[schema(value_type = Object)]
    pub jwk: serde_json::Value,
}

/// Chave pública do CP para verificar políticas assinadas e tokens de conexão.
#[utoipa::path(get, path = "/v1/cp/public-key", tag = "cp",
    responses((status = 200, body = PublicKeyResponse)))]
pub async fn public_key(State(state): State<AppState>) -> Json<PublicKeyResponse> {
    let public = state.keys.public_key();
    Json(PublicKeyResponse {
        algorithm: "Ed25519",
        public_key: state.keys.public_key_b64(),
        key_id: state.keys.key_id().to_owned(),
        jwk: serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": state.keys.key_id(),
            "x": URL_SAFE_NO_PAD.encode(public),
        }),
    })
}

pub async fn openapi_json() -> impl IntoResponse {
    Json(crate::openapi::document())
}

pub async fn healthz(State(state): State<AppState>) -> impl IntoResponse {
    match sqlx::query("SELECT 1").execute(&state.db).await {
        Ok(_) => (StatusCode::OK, "ok"),
        Err(err) => {
            tracing::warn!(error = %err, "healthcheck sem banco");
            (StatusCode::SERVICE_UNAVAILABLE, "banco indisponível")
        }
    }
}

pub fn check_text(field: &str, value: &str, max_chars: usize) -> Result<(), ApiError> {
    if value.is_empty() || value.chars().count() > max_chars || value.chars().any(char::is_control)
    {
        return Err(ApiError::Unprocessable(format!(
            "{field} inválido (1 a {max_chars} caracteres, sem caracteres de controle)"
        )));
    }
    Ok(())
}
