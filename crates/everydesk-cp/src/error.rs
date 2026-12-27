use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use everydesk_core::ReasonCode;
use serde::Serialize;
use utoipa::ToSchema;

/// Erro das rotas da API. Mensagens de autenticação são genéricas para não revelar se a conta,
/// o dispositivo ou o token existem.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Unprocessable(String),
    #[error("falha de autenticação")]
    Unauthorized,
    #[error("{0}")]
    Forbidden(String),
    #[error("recurso não encontrado")]
    NotFound,
    #[error("{0}")]
    Conflict(String),
    #[error("muitas tentativas; aguarde e tente novamente")]
    TooManyRequests,
    #[error("corpo da requisição excede o limite")]
    PayloadTooLarge,
    #[error("serviço dependente indisponível; tente novamente")]
    Unavailable(#[source] anyhow::Error),
    #[error("{}", .0.message())]
    Denied(ReasonCode),
    #[error("erro interno")]
    Internal(#[source] anyhow::Error),
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorBody {
    pub error: ErrorDetail,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorDetail {
    /// Código estável: `ED-*` do catálogo do core ou uma categoria HTTP.
    pub code: String,
    pub message: String,
}

impl ApiError {
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::Forbidden(message.into())
    }

    pub fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unprocessable(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) | Self::Denied(_) => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn code(&self) -> String {
        match self {
            Self::BadRequest(_) => "bad_request".into(),
            Self::Unprocessable(_) => "unprocessable".into(),
            Self::Unauthorized => "unauthorized".into(),
            Self::Forbidden(_) => "forbidden".into(),
            Self::NotFound => "not_found".into(),
            Self::Conflict(_) => "conflict".into(),
            Self::TooManyRequests => "too_many_requests".into(),
            Self::PayloadTooLarge => "payload_too_large".into(),
            Self::Unavailable(_) => "unavailable".into(),
            Self::Denied(reason) => reason.code().into(),
            Self::Internal(_) => "internal".into(),
        }
    }

    pub fn body(&self) -> ErrorBody {
        ErrorBody {
            error: ErrorDetail {
                code: self.code(),
                message: self.to_string(),
            },
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        Self::Internal(err.into())
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(err: anyhow::Error) -> Self {
        Self::Internal(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match &self {
            // O detalhe fica só no log do servidor; o cliente recebe mensagem genérica.
            Self::Internal(err) => {
                tracing::error!(error = %format!("{err:#}"), "erro interno na API")
            }
            Self::Unavailable(err) => {
                tracing::warn!(error = %format!("{err:#}"), "dependência indisponível")
            }
            _ => {}
        }
        let status = self.status();
        let mut response = (status, Json(self.body())).into_response();
        if status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                axum::http::header::WWW_AUTHENTICATE,
                axum::http::HeaderValue::from_static("Bearer"),
            );
        }
        response
    }
}

/// Erro de violação de unicidade do Postgres (23505), usado para devolver 409 em vez de 500.
pub fn is_unique_violation(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Database(db) if db.code().as_deref() == Some("23505"))
}

/// Violação de chave estrangeira (23503): registro ainda referenciado, como um gateway em uso.
pub fn is_foreign_key_violation(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Database(db) if db.code().as_deref() == Some("23503"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denied_uses_core_reason_code() {
        let body = ApiError::Denied(ReasonCode::PolDenied).body();
        assert_eq!(body.error.code, "ED-POL-001");
        assert_eq!(body.error.message, ReasonCode::PolDenied.message());
    }

    #[test]
    fn internal_error_hides_details() {
        let err = ApiError::Internal(anyhow::anyhow!("senha=segredo no banco"));
        assert!(!err.body().error.message.contains("segredo"));
    }
}
