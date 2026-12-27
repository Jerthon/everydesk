use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::devices::ENROLLMENT_TOKEN_PREFIX;
use super::sessions::revoke_many;
use super::{ApiJson, check_text};
use crate::AppState;
use crate::auth::{ADMIN, UserAuth};
use crate::error::ApiError;
use crate::hub::AgentMessage;
use crate::keys::{random_token, sha256};
use crate::model::{DeviceKind, GrantScope, SubjectType};

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateEnrollmentToken {
    pub kind: DeviceKind,
    /// Dono do dispositivo cliente; só ele poderá autorizar sessões com o dispositivo.
    #[serde(default)]
    pub owner_user_id: Option<Uuid>,
    /// Validade em horas (1 a 8760). Sem o campo, o token não expira: vale até ser usado ou revogado.
    #[serde(default)]
    pub valid_hours: Option<u32>,
    /// Nome do cadastro (até 120 caracteres), para reconhecer o dispositivo na lista.
    #[serde(default)]
    pub label: Option<String>,
}

/// Teto de uma validade explícita: um ano.
pub const MAX_TOKEN_VALID_HOURS: u32 = 8760;

#[derive(Debug, Serialize, ToSchema)]
pub struct CreatedEnrollmentToken {
    pub id: Uuid,
    /// Valor em claro exibido uma única vez; o CP guarda só o SHA-256.
    pub token: String,
    pub kind: DeviceKind,
    /// Nulo quando o token não expira.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    pub label: Option<String>,
}

pub async fn issue_enrollment_token(
    state: &AppState,
    actor: Uuid,
    kind: DeviceKind,
    owner_user_id: Option<Uuid>,
    valid_hours: Option<u32>,
    label: Option<&str>,
) -> Result<CreatedEnrollmentToken, ApiError> {
    if valid_hours.is_some_and(|h| !(1..=MAX_TOKEN_VALID_HOURS).contains(&h)) {
        return Err(ApiError::Unprocessable(format!(
            "valid_hours deve estar entre 1 e {MAX_TOKEN_VALID_HOURS}"
        )));
    }
    let label = label.map(str::trim).filter(|l| !l.is_empty());
    if let Some(label) = label {
        check_text("label", label, 120)?;
    }
    let token = format!("{ENROLLMENT_TOKEN_PREFIX}{}", random_token());
    let mut tx = state.db.begin().await?;
    let row: Option<(Uuid, Option<OffsetDateTime>)> = sqlx::query_as(
        "INSERT INTO enrollment_tokens (token_hash, kind, owner_user_id, created_by, expires_at, label) \
         SELECT $1, $2, $3, $4, now() + make_interval(hours => $5), $6 \
         WHERE $3::uuid IS NULL OR EXISTS (SELECT 1 FROM users WHERE id = $3 AND status = 'active') \
         RETURNING id, expires_at",
    )
    .bind(sha256(token.as_bytes()).as_slice())
    .bind(kind.as_str())
    .bind(owner_user_id)
    .bind(actor)
    .bind(valid_hours.and_then(|h| i32::try_from(h).ok()))
    .bind(label)
    .fetch_optional(&mut *tx)
    .await?;
    let (id, expires_at) =
        row.ok_or_else(|| ApiError::Unprocessable("owner_user_id não é um usuário ativo".into()))?;
    crate::audit::record(
        &mut *tx,
        &format!("user:{actor}"),
        "enrollment_token.created",
        Some(&format!("enrollment_token:{id}")),
        serde_json::json!({
            "kind": kind, "owner_user_id": owner_user_id, "valid_hours": valid_hours, "label": label,
        }),
        None,
    )
    .await?;
    tx.commit().await?;
    Ok(CreatedEnrollmentToken {
        id,
        token,
        kind,
        expires_at,
        label: label.map(str::to_owned),
    })
}

/// Token de cadastro de dispositivo (admin, MFA): vale para um só dispositivo e, sem `valid_hours`, não expira.
#[utoipa::path(post, path = "/v1/admin/enrollment-tokens", tag = "admin",
    request_body = CreateEnrollmentToken,
    security(("bearer" = [])),
    responses((status = 201, body = CreatedEnrollmentToken), (status = 403, body = crate::error::ErrorBody)))]
pub async fn create_enrollment_token(
    State(state): State<AppState>,
    user: UserAuth,
    ApiJson(body): ApiJson<CreateEnrollmentToken>,
) -> Result<(StatusCode, Json<CreatedEnrollmentToken>), ApiError> {
    user.require(ADMIN)?;
    let created = issue_enrollment_token(
        &state,
        user.user_id,
        body.kind,
        body.owner_user_id,
        body.valid_hours,
        body.label.as_deref(),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// Revoga o dispositivo: a próxima requisição assinada dele é recusada e as sessões ligadas a ele
/// são revogadas nos hosts.
pub async fn revoke_device_by_id(
    state: &AppState,
    device_id: Uuid,
    actor: Uuid,
) -> Result<(), ApiError> {
    let kind: Option<String> = sqlx::query_scalar(
        "UPDATE devices SET status = 'revoked', revoked_at = now() \
         WHERE id = $1 AND status <> 'revoked' RETURNING kind",
    )
    .bind(device_id)
    .fetch_optional(&state.db)
    .await?;
    let Some(kind) = kind else {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM devices WHERE id = $1)")
                .bind(device_id)
                .fetch_one(&state.db)
                .await?;
        return Err(if exists {
            ApiError::Conflict("dispositivo já revogado".into())
        } else {
            ApiError::NotFound
        });
    };
    crate::audit::record(
        &state.db,
        &format!("user:{actor}"),
        "device.revoked",
        Some(&format!("device:{device_id}")),
        serde_json::json!({ "kind": kind }),
        None,
    )
    .await?;
    let is_host = kind == DeviceKind::Host.as_str();
    let link = if is_host {
        SessionLink::Host
    } else {
        SessionLink::Client
    };
    let sessions = revocable_sessions(state, link, device_id).await?;
    // Revogação por sessão antes do `device_revoked`: o agente só fecha o stream depois de
    // derrubar cada transporte e remover cada liberação do firewall, inclusive as ainda não usadas.
    revoke_many(state, &sessions, Some(actor), "device_revoked").await?;
    if is_host {
        state.hub.send(device_id, AgentMessage::DeviceRevoked);
    }
    Ok(())
}

/// Como a sessão se liga ao que está sendo revogado.
#[derive(Debug, Clone, Copy)]
enum SessionLink {
    Host,
    Client,
    Grant,
    User,
}

/// Sessões que a revogação de um host, cliente, grant ou usuário precisa alcançar.
async fn revocable_sessions(
    state: &AppState,
    link: SessionLink,
    id: Uuid,
) -> Result<Vec<Uuid>, ApiError> {
    let sql = match link {
        SessionLink::Host => concat!(
            "SELECT s.id FROM session_connections s WHERE s.host_device_id = $1 AND ",
            revocable_session_sql!()
        ),
        SessionLink::Client => concat!(
            "SELECT s.id FROM session_connections s WHERE s.client_device_id = $1 AND ",
            revocable_session_sql!()
        ),
        SessionLink::Grant => concat!(
            "SELECT s.id FROM session_connections s WHERE s.grant_id = $1 AND ",
            revocable_session_sql!()
        ),
        SessionLink::User => concat!(
            "SELECT s.id FROM session_connections s WHERE s.user_id = $1 AND ",
            revocable_session_sql!()
        ),
    };
    Ok(sqlx::query_scalar(sql)
        .bind(id)
        .fetch_all(&state.db)
        .await?)
}

#[utoipa::path(post, path = "/v1/admin/devices/{id}/revoke", tag = "admin",
    params(("id" = Uuid, Path)),
    security(("bearer" = [])),
    responses((status = 204), (status = 404, body = crate::error::ErrorBody), (status = 409, body = crate::error::ErrorBody)))]
pub async fn revoke_device(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    user.require(ADMIN)?;
    revoke_device_by_id(&state, id, user.user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AssignPolicy {
    /// `null` volta a usar a política padrão.
    pub policy_id: Option<Uuid>,
}

pub async fn assign_policy_to_device(
    state: &AppState,
    device_id: Uuid,
    policy_id: Option<Uuid>,
    actor: Uuid,
) -> Result<(), ApiError> {
    let row: Option<(Uuid, i32)> = sqlx::query_as(
        "WITH target AS (SELECT id, version FROM policies \
             WHERE id = COALESCE($2, (SELECT id FROM policies WHERE is_default))), \
         updated AS (UPDATE devices SET policy_id = $2 \
             WHERE id = $1 AND kind = 'host' AND ($2::uuid IS NULL OR EXISTS (SELECT 1 FROM target)) \
             RETURNING id) \
         SELECT target.id, target.version FROM target, updated",
    )
    .bind(device_id)
    .bind(policy_id)
    .fetch_optional(&state.db)
    .await?;
    let (effective_id, version) = row.ok_or(ApiError::NotFound)?;
    crate::audit::record(
        &state.db,
        &format!("user:{actor}"),
        "device.policy_assigned",
        Some(&format!("device:{device_id}")),
        serde_json::json!({ "policy_id": policy_id }),
        None,
    )
    .await?;
    state.hub.send(
        device_id,
        AgentMessage::PolicyChanged {
            policy_id: effective_id,
            version,
        },
    );
    Ok(())
}

#[utoipa::path(put, path = "/v1/admin/devices/{id}/policy", tag = "admin",
    params(("id" = Uuid, Path)),
    request_body = AssignPolicy,
    security(("bearer" = [])),
    responses((status = 204), (status = 404, body = crate::error::ErrorBody)))]
pub async fn assign_policy(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
    ApiJson(body): ApiJson<AssignPolicy>,
) -> Result<StatusCode, ApiError> {
    user.require(ADMIN)?;
    assign_policy_to_device(&state, id, body.policy_id, user.user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateGrant {
    pub subject_type: SubjectType,
    /// Id do usuário/dispositivo, ou do grupo já cadastrado.
    #[serde(default)]
    pub subject_id: Option<Uuid>,
    /// Alternativa a `subject_id` para grupos vindos da claim de grupos do OIDC.
    #[serde(default)]
    pub group_name: Option<String>,
    pub host_device_id: Uuid,
    pub scopes: Vec<GrantScope>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub valid_until: Option<OffsetDateTime>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CreatedGrant {
    pub id: Uuid,
}

pub async fn create_grant_record(
    state: &AppState,
    actor: Uuid,
    grant: CreateGrant,
) -> Result<Uuid, ApiError> {
    if grant.scopes.is_empty() {
        return Err(ApiError::Unprocessable("informe ao menos um escopo".into()));
    }
    if grant.scopes.contains(&GrantScope::HostMicrophone) {
        return Err(ApiError::Unprocessable(
            "microfone físico do host é recurso P2 e não pode ser concedido".into(),
        ));
    }
    if grant
        .valid_until
        .is_some_and(|until| until <= OffsetDateTime::now_utc())
    {
        return Err(ApiError::Unprocessable(
            "valid_until precisa estar no futuro".into(),
        ));
    }
    let mut tx = state.db.begin().await?;
    let subject_id = match (
        grant.subject_type,
        grant.subject_id,
        grant.group_name.as_deref(),
    ) {
        (SubjectType::Group, None, Some(name)) => {
            check_text("group_name", name, 256)?;
            sqlx::query_scalar(
                "INSERT INTO groups (name, source) VALUES ($1, 'oidc') \
                 ON CONFLICT (source, name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
            )
            .bind(name)
            .fetch_one(&mut *tx)
            .await?
        }
        (_, Some(id), None) => id,
        _ => {
            return Err(ApiError::Unprocessable(
                "informe subject_id, ou group_name para grupos".into(),
            ));
        }
    };
    let subject_ok: bool = sqlx::query_scalar(
        "SELECT CASE $1 \
             WHEN 'user' THEN EXISTS (SELECT 1 FROM users WHERE id = $2 AND status = 'active') \
             WHEN 'group' THEN EXISTS (SELECT 1 FROM groups WHERE id = $2) \
             ELSE EXISTS (SELECT 1 FROM devices WHERE id = $2 AND kind = 'client' AND status = 'active') END \
         AND EXISTS (SELECT 1 FROM devices WHERE id = $3 AND kind = 'host' AND status = 'active')",
    )
    .bind(grant.subject_type.as_str())
    .bind(subject_id)
    .bind(grant.host_device_id)
    .fetch_one(&mut *tx)
    .await?;
    if !subject_ok {
        return Err(ApiError::Unprocessable(
            "titular ou host inexistente ou inativo".into(),
        ));
    }
    let scopes: Vec<&str> = grant.scopes.iter().map(|scope| scope.as_str()).collect();
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO access_grants (subject_type, subject_id, host_device_id, scopes, valid_until, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(grant.subject_type.as_str())
    .bind(subject_id)
    .bind(grant.host_device_id)
    .bind(&scopes)
    .bind(grant.valid_until)
    .bind(actor)
    .fetch_one(&mut *tx)
    .await?;
    crate::audit::record(
        &mut *tx,
        &format!("user:{actor}"),
        "grant.created",
        Some(&format!("grant:{id}")),
        serde_json::json!({
            "subject_type": grant.subject_type, "subject_id": subject_id,
            "host": grant.host_device_id, "scopes": scopes
        }),
        None,
    )
    .await?;
    tx.commit().await?;
    Ok(id)
}

#[utoipa::path(post, path = "/v1/admin/grants", tag = "admin",
    request_body = CreateGrant,
    security(("bearer" = [])),
    responses((status = 201, body = CreatedGrant), (status = 422, body = crate::error::ErrorBody)))]
pub async fn create_grant(
    State(state): State<AppState>,
    user: UserAuth,
    ApiJson(body): ApiJson<CreateGrant>,
) -> Result<(StatusCode, Json<CreatedGrant>), ApiError> {
    user.require(ADMIN)?;
    let id = create_grant_record(&state, user.user_id, body).await?;
    Ok((StatusCode::CREATED, Json(CreatedGrant { id })))
}

/// Revoga o grant e as sessões ao vivo autorizadas por ele.
pub async fn revoke_grant_by_id(
    state: &AppState,
    grant_id: Uuid,
    actor: Uuid,
) -> Result<(), ApiError> {
    let revoked = sqlx::query(
        "UPDATE access_grants SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(grant_id)
    .execute(&state.db)
    .await?;
    if revoked.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    crate::audit::record(
        &state.db,
        &format!("user:{actor}"),
        "grant.revoked",
        Some(&format!("grant:{grant_id}")),
        serde_json::json!({}),
        None,
    )
    .await?;
    let sessions = revocable_sessions(state, SessionLink::Grant, grant_id).await?;
    revoke_many(state, &sessions, Some(actor), "grant_revoked").await
}

#[utoipa::path(delete, path = "/v1/admin/grants/{id}", tag = "admin",
    params(("id" = Uuid, Path)),
    security(("bearer" = [])),
    responses((status = 204), (status = 404, body = crate::error::ErrorBody)))]
pub async fn revoke_grant(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    user.require(ADMIN)?;
    revoke_grant_by_id(&state, id, user.user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Desativa o usuário sem apagar nada: bearer e console passam a ser recusados, e as sessões e
/// liberações dinâmicas dele são revogadas nos hosts. Grants continuam cadastrados para a
/// reativação devolver o mesmo acesso.
pub async fn disable_user(state: &AppState, user_id: Uuid, actor: Uuid) -> Result<(), ApiError> {
    if user_id == actor {
        return Err(ApiError::Conflict(
            "um administrador não pode desativar a própria conta".into(),
        ));
    }
    set_user_status(state, user_id, actor, "active", "disabled", "user.disabled").await?;
    sqlx::query("DELETE FROM console_sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(&state.db)
        .await?;
    let sessions = revocable_sessions(state, SessionLink::User, user_id).await?;
    revoke_many(state, &sessions, Some(actor), "user_disabled").await
}

pub async fn enable_user(state: &AppState, user_id: Uuid, actor: Uuid) -> Result<(), ApiError> {
    set_user_status(state, user_id, actor, "disabled", "active", "user.enabled").await
}

async fn set_user_status(
    state: &AppState,
    user_id: Uuid,
    actor: Uuid,
    from: &str,
    to: &str,
    event: &str,
) -> Result<(), ApiError> {
    let mut tx = state.db.begin().await?;
    let updated = sqlx::query(
        "UPDATE users SET status = $3, updated_at = now() WHERE id = $1 AND status = $2",
    )
    .bind(user_id)
    .bind(from)
    .bind(to)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        let status: Option<String> = sqlx::query_scalar("SELECT status FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
        return Err(match status {
            None => ApiError::NotFound,
            Some(status) => ApiError::Conflict(format!("usuário está '{status}', não '{from}'")),
        });
    }
    crate::audit::record(
        &mut *tx,
        &format!("user:{actor}"),
        event,
        Some(&format!("user:{user_id}")),
        serde_json::json!({}),
        None,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[utoipa::path(post, path = "/v1/admin/users/{id}/disable", tag = "admin",
    params(("id" = Uuid, Path)),
    security(("bearer" = [])),
    responses((status = 204), (status = 404, body = crate::error::ErrorBody), (status = 409, body = crate::error::ErrorBody)))]
pub async fn disable_user_route(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    user.require(ADMIN)?;
    disable_user(&state, id, user.user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/v1/admin/users/{id}/enable", tag = "admin",
    params(("id" = Uuid, Path)),
    security(("bearer" = [])),
    responses((status = 204), (status = 404, body = crate::error::ErrorBody), (status = 409, body = crate::error::ErrorBody)))]
pub async fn enable_user_route(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    user.require(ADMIN)?;
    enable_user(&state, id, user.user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Anonimização do titular (LGPD): remove identificadores e revoga acessos e sessões ao vivo.
pub async fn anonymize(state: &AppState, user_id: Uuid, actor: Uuid) -> Result<(), ApiError> {
    if user_id == actor {
        return Err(ApiError::Conflict(
            "um administrador não pode anonimizar a própria conta".into(),
        ));
    }
    let live = crate::audit::anonymize_user(state, user_id, actor).await?;
    revoke_many(state, &live, Some(actor), "user_anonymized").await
}

#[utoipa::path(post, path = "/v1/admin/users/{id}/anonymize", tag = "admin",
    params(("id" = Uuid, Path)),
    security(("bearer" = [])),
    responses((status = 204), (status = 404, body = crate::error::ErrorBody), (status = 409, body = crate::error::ErrorBody)))]
pub async fn anonymize_user(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    user.require(ADMIN)?;
    anonymize(&state, id, user.user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}
