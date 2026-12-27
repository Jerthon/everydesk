use std::collections::BTreeSet;
use std::net::IpAddr;

use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::AppState;
use crate::config::OidcConfig;
use crate::error::ApiError;
use crate::oidc::{OidcError, OidcIdentity};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    Operator,
    User,
}

impl Role {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Operator => "operator",
            Self::User => "user",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "admin" => Some(Self::Admin),
            "operator" => Some(Self::Operator),
            "user" => Some(Self::User),
            _ => None,
        }
    }
}

/// Separa os papéis em vigor dos que dependem de MFA ainda não comprovado no token.
pub fn effective_roles(
    identity: &OidcIdentity,
    config: &OidcConfig,
) -> (BTreeSet<Role>, BTreeSet<Role>) {
    identity
        .roles
        .iter()
        .partition(|role| identity.mfa || !config.mfa_required_roles.contains(role))
}

/// Verificação comum de API e console: papéis em vigor, com mensagem específica quando falta MFA.
pub fn require_role(
    roles: &BTreeSet<Role>,
    pending_mfa: &BTreeSet<Role>,
    allowed: &[Role],
) -> Result<(), ApiError> {
    if allowed.iter().any(|role| roles.contains(role)) {
        return Ok(());
    }
    if allowed.iter().any(|role| pending_mfa.contains(role)) {
        return Err(ApiError::forbidden(
            "esta operação exige autenticação multifator (MFA)",
        ));
    }
    Err(ApiError::forbidden("permissão insuficiente"))
}

pub const STAFF: &[Role] = &[Role::Admin, Role::Operator];
pub const ADMIN: &[Role] = &[Role::Admin];

#[derive(Debug, Clone)]
pub struct UserAuth {
    pub user_id: Uuid,
    pub roles: BTreeSet<Role>,
    pub roles_pending_mfa: BTreeSet<Role>,
    pub mfa: bool,
    pub groups: Vec<String>,
    pub client_ip: IpAddr,
}

impl UserAuth {
    pub fn require(&self, allowed: &[Role]) -> Result<(), ApiError> {
        require_role(&self.roles, &self.roles_pending_mfa, allowed)
    }

    pub fn is_staff(&self) -> bool {
        STAFF.iter().any(|role| self.roles.contains(role))
    }

    pub fn actor(&self) -> String {
        format!("user:{}", self.user_id)
    }
}

impl FromRequestParts<AppState> for UserAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let client_ip = crate::web::client_ip(
            &parts.headers,
            &parts.extensions,
            &state.config.trusted_proxies,
        );
        let token = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| {
                value
                    .strip_prefix("Bearer ")
                    .or_else(|| value.strip_prefix("bearer "))
            })
            .map(str::trim)
            .filter(|token| !token.is_empty() && token.len() <= 16 * 1024);
        let identity = match token {
            Some(token) => state.oidc.verify_access_token(token).await,
            None => Err(OidcError::InvalidToken),
        };
        let identity = match identity {
            Ok(identity) => identity,
            Err(OidcError::Unavailable(err)) => {
                return Err(ApiError::Unavailable(
                    err.context("validação de bearer sem acesso ao IdP"),
                ));
            }
            Err(OidcError::InvalidToken) => {
                return Err(reject_credentials(
                    state,
                    client_ip,
                    "auth.bearer_failed",
                    None,
                    serde_json::json!({}),
                )
                .await);
            }
        };
        let (user_id, status) = upsert_user(&state.db, &identity).await?;
        if status != "active" {
            return Err(ApiError::Unauthorized);
        }
        let (roles, roles_pending_mfa) = effective_roles(&identity, state.oidc.config());
        Ok(Self {
            user_id,
            roles,
            roles_pending_mfa,
            mfa: identity.mfa,
            groups: identity.groups,
            client_ip,
        })
    }
}

/// Contabiliza a falha por origem. Passado o limite, responde 429 sem gravar auditoria, para uma
/// origem insistente não encher `events`. O bloqueio só vale depois de a credencial falhar: quem
/// divide o IP com um atacante (NAT, proxy) continua entrando com credencial válida.
pub async fn reject_credentials(
    state: &AppState,
    client_ip: IpAddr,
    kind: &str,
    target: Option<&str>,
    data: serde_json::Value,
) -> ApiError {
    state.auth_failures.record(client_ip);
    if state.auth_failures.is_blocked(client_ip) {
        return ApiError::TooManyRequests;
    }
    crate::audit::record_quietly(&state.db, "anonymous", kind, target, data, Some(client_ip)).await;
    ApiError::Unauthorized
}

/// Provisiona o usuário no primeiro acesso e só escreve quando nome ou garantia de MFA mudam.
pub async fn upsert_user(
    db: &PgPool,
    identity: &OidcIdentity,
) -> Result<(Uuid, String), sqlx::Error> {
    const SQL: &str = "WITH upsert AS ( \
            INSERT INTO users (oidc_issuer, oidc_subject, display_name, mfa_assurance) \
            VALUES ($1, $2, $3, $4) \
            ON CONFLICT (oidc_issuer, oidc_subject) DO UPDATE \
                SET display_name = EXCLUDED.display_name, mfa_assurance = EXCLUDED.mfa_assurance, \
                    updated_at = now() \
                WHERE users.display_name IS DISTINCT FROM EXCLUDED.display_name \
                   OR users.mfa_assurance IS DISTINCT FROM EXCLUDED.mfa_assurance \
            RETURNING id, status) \
        SELECT id, status FROM upsert \
        UNION ALL \
        SELECT id, status FROM users WHERE oidc_issuer = $1 AND oidc_subject = $2 \
        LIMIT 1";
    // A segunda tentativa cobre a corrida de dois primeiros acessos simultâneos do mesmo usuário,
    // em que o snapshot do comando ainda não enxerga a linha inserida pela outra transação.
    for _ in 0..2 {
        let row: Option<(Uuid, String)> = sqlx::query_as(SQL)
            .bind(&identity.issuer)
            .bind(&identity.subject)
            .bind(&identity.display_name)
            .bind(&identity.assurance)
            .fetch_optional(db)
            .await?;
        if let Some(row) = row {
            return Ok(row);
        }
    }
    Err(sqlx::Error::RowNotFound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::tests::test_config;

    fn identity(roles: &[Role], mfa: bool) -> OidcIdentity {
        OidcIdentity {
            issuer: "i".into(),
            subject: "s".into(),
            display_name: None,
            roles: roles.iter().copied().collect(),
            groups: vec![],
            mfa,
            assurance: String::new(),
        }
    }

    #[test]
    fn admin_without_mfa_is_downgraded() {
        let config = test_config();
        let (roles, pending) =
            effective_roles(&identity(&[Role::Admin, Role::User], false), &config);
        assert!(!roles.contains(&Role::Admin));
        assert!(pending.contains(&Role::Admin));
        let err = require_role(&roles, &pending, ADMIN).unwrap_err();
        assert!(err.to_string().contains("MFA"));
        assert!(require_role(&roles, &pending, &[Role::User]).is_ok());
    }

    #[test]
    fn admin_with_mfa_is_allowed() {
        let config = test_config();
        let (roles, pending) =
            effective_roles(&identity(&[Role::Admin, Role::User], true), &config);
        assert!(pending.is_empty());
        assert!(require_role(&roles, &pending, ADMIN).is_ok());
        assert!(require_role(&roles, &pending, STAFF).is_ok());
    }

    #[test]
    fn plain_user_gets_generic_denial() {
        let config = test_config();
        let (roles, pending) = effective_roles(&identity(&[Role::User], true), &config);
        let err = require_role(&roles, &pending, STAFF).unwrap_err();
        assert_eq!(err.to_string(), "permissão insuficiente");
    }
}
