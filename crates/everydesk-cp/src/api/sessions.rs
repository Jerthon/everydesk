use std::net::IpAddr;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use everydesk_core::{
    BackendId, CapabilityStatus, HostCapabilities, ReasonCode, SessionMode, ShareScope,
};
use serde::{Deserialize, Serialize};
use sqlx::types::Json as SqlJson;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::ApiJson;
use crate::AppState;
use crate::auth::UserAuth;
use crate::device_auth::DeviceRequest;
use crate::error::ApiError;
use crate::hub::AgentMessage;
use crate::model::{DeviceKind, GatewayRoute, GatewayTransport, GrantScope};
use crate::tokens::{ConnectionGrant, jwk_thumbprint};

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeRequest {
    pub host_device_id: Uuid,
    /// Endpoint escolhido (ADR-022).
    pub endpoint_id: Uuid,
    /// Modo da sessão entre os do endpoint (`allowed_modes`, T-255). Ausente: o padrão do endpoint, o
    /// primeiro da lista.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub mode: Option<SessionMode>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EndpointTarget {
    pub address: String,
    pub port: u16,
    /// Impressão fixada no CP (pré-fixação): o cliente compara antes de enviar credenciais.
    pub cert_sha256: Option<String>,
    /// Host KRdp em que o titular entra com a senha da conta: só negocia TLS, sem NLA. O cliente
    /// aceita TLS nesse endpoint e envia a credencial depois de conferir o certificado fixado.
    pub system_login: bool,
}

/// RD Gateway atribuído ao host. Só endereço e política de rota: a identidade do gateway é
/// separada da do host e fica no cofre do cliente (SEC-12).
#[derive(Debug, Serialize, ToSchema)]
pub struct GatewayTarget {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub transport: GatewayTransport,
    /// `gateway_always`: sem gateway configurado no cliente a conexão falha fechada
    /// (`ED-ROUTE-001`), nunca cai para a rota direta.
    pub route: GatewayRoute,
    pub cert_sha256: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuthorizeResponse {
    pub session_id: Uuid,
    /// JWT EdDSA de 5 minutos vinculado ao dispositivo cliente (`cnf.jkt`) e ao endpoint.
    pub connection_token: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
    #[schema(value_type = String)]
    pub mode: SessionMode,
    pub scopes: Vec<GrantScope>,
    /// Fim do acesso concedido (`valid_until` do grant); nulo quando o acesso não tem prazo. Ao
    /// contrário de `expires_at`, vale para a sessão inteira: o cliente avisa antes e encerra nele.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub access_valid_until: Option<OffsetDateTime>,
    /// Inatividade da política do host, em minutos: o cliente encerra a sessão sem input local.
    pub idle_timeout_minutes: Option<u32>,
    pub endpoint: EndpointTarget,
    pub gateway: Option<GatewayTarget>,
    /// `false` quando o agente do host está desconectado do CP: a liberação dinâmica só será
    /// aplicada se ele reconectar dentro da validade.
    pub host_notified: bool,
}

#[derive(sqlx::FromRow)]
struct TargetRow {
    host_status: String,
    policy_id: Option<Uuid>,
    capabilities: Option<SqlJson<HostCapabilities>>,
    local_id: String,
    backend: String,
    address: String,
    port: i32,
    cert_sha256: Option<String>,
    pinned_cert_sha256: Option<String>,
    allowed_modes: Vec<String>,
    enabled: bool,
    system_login: bool,
    gw_name: Option<String>,
    gw_host: Option<String>,
    gw_port: Option<i32>,
    gw_transport: Option<String>,
    gw_route: Option<String>,
    gw_cert: Option<String>,
}

impl TargetRow {
    fn gateway(&self) -> Result<Option<GatewayTarget>, ApiError> {
        let (Some(name), Some(host), Some(port), Some(transport), Some(route)) = (
            &self.gw_name,
            &self.gw_host,
            self.gw_port,
            &self.gw_transport,
            &self.gw_route,
        ) else {
            return Ok(None);
        };
        let invalid = |err: &dyn std::fmt::Display| {
            ApiError::Internal(anyhow::anyhow!("gateway '{name}' inválido no banco: {err}"))
        };
        Ok(Some(GatewayTarget {
            name: name.clone(),
            host: host.clone(),
            port: u16::try_from(port).map_err(|err| invalid(&err))?,
            transport: transport.parse().map_err(|err| invalid(&err))?,
            route: route.parse().map_err(|err| invalid(&err))?,
            cert_sha256: self.gw_cert.clone(),
        }))
    }
}

/// Autoriza a conexão de um cliente EveryDesk: exige bearer do usuário e assinatura do
/// dispositivo cliente; envia ao agente do host a liberação temporária do IP de origem.
#[utoipa::path(post, path = "/v1/sessions/authorize", tag = "sessions",
    request_body = AuthorizeRequest,
    security(("bearer" = [], "device_signature" = [])),
    responses(
        (status = 200, body = AuthorizeResponse),
        (status = 403, description = "Negado (código ED-* no corpo)", body = crate::error::ErrorBody),
        (status = 404, body = crate::error::ErrorBody)))]
pub async fn authorize(
    State(state): State<AppState>,
    user: UserAuth,
    request: DeviceRequest,
) -> Result<Json<AuthorizeResponse>, ApiError> {
    request.require_kind(DeviceKind::Client)?;
    let client = &request.device;
    if client
        .owner_user_id
        .is_some_and(|owner| owner != user.user_id)
    {
        return Err(ApiError::forbidden(
            "o dispositivo cliente pertence a outro usuário",
        ));
    }
    let req: AuthorizeRequest = request.json()?;
    let mut denial = Denial {
        state: &state,
        user: &user,
        client_device: client.id,
        host: req.host_device_id,
        endpoint: req.endpoint_id,
        mode: None,
        source_ip: request.client_ip,
    };
    // O grant vem antes de qualquer detalhe do host: sem ele a resposta é a mesma para host
    // existente ou não, e endpoints/capacidades não vazam para quem não tem acesso.
    let grant: Option<(Uuid, Vec<String>, Option<OffsetDateTime>)> = sqlx::query_as(concat!(
        "SELECT g.id, g.scopes, g.valid_until FROM access_grants g WHERE ",
        grant_match_sql!(),
        " AND g.scopes && ARRAY['view', 'control']::text[] \
         ORDER BY ('control' = ANY(g.scopes)) DESC, g.created_at LIMIT 1"
    ))
    .bind(req.host_device_id)
    .bind(user.user_id)
    .bind(&user.groups)
    .bind(client.id)
    .fetch_optional(&state.db)
    .await?;
    let Some((grant_id, scopes, access_valid_until)) = grant else {
        return Err(denial.deny(ReasonCode::PolDenied).await);
    };
    let target = sqlx::query_as::<_, TargetRow>(
        "SELECT d.status AS host_status, d.policy_id, d.capabilities, e.local_id, e.backend, \
                e.address, e.port, e.cert_sha256, e.pinned_cert_sha256, e.allowed_modes, e.enabled, \
                e.system_login, g.name AS gw_name, g.host AS gw_host, g.port AS gw_port, g.transport AS gw_transport, \
                g.route AS gw_route, g.cert_sha256 AS gw_cert \
         FROM host_endpoints e JOIN devices d ON d.id = e.device_id \
         LEFT JOIN gateways g ON g.id = d.gateway_id \
         WHERE e.id = $2 AND d.id = $1 AND d.kind = 'host'",
    )
    .bind(req.host_device_id)
    .bind(req.endpoint_id)
    .fetch_optional(&state.db)
    .await?
    .filter(|row| row.host_status == "active")
    .ok_or(ApiError::NotFound)?;
    let allowed: Vec<SessionMode> = target
        .allowed_modes
        .iter()
        .filter_map(|mode| mode.parse().ok())
        .collect();
    let Some(&default) = allowed.first() else {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "endpoint {} sem modo válido",
            req.endpoint_id
        )));
    };
    let mode = req.mode.unwrap_or(default);
    denial.mode = Some(mode);
    if !allowed.contains(&mode) {
        return Err(denial.deny(ReasonCode::BackendModeUnavailable).await);
    }
    if !target.enabled {
        return Err(denial.deny(ReasonCode::PolDenied).await);
    }
    let Some(policy) = crate::policy::effective(&state.db, target.policy_id).await? else {
        return Err(denial.deny(ReasonCode::PolInvalid).await);
    };
    let idle_timeout_minutes = policy.document()?.idle_timeout_minutes;
    let caps = target.capabilities.as_ref().map(|caps| &caps.0);
    // Sem capacidades reportadas não há como saber se o host serve o modo: falha fechada.
    let status = caps
        .zip(target.backend.parse::<BackendId>().ok())
        .map(|(caps, backend)| caps.status(backend, mode))
        .unwrap_or(CapabilityStatus::Unsupported {
            reason: ReasonCode::BackendMissing,
        });
    let capable = match mode {
        SessionMode::PrivateExisting => status.is_supported(),
        _ => status.is_available(),
    };
    if !capable {
        let reason = status.reason().unwrap_or(ReasonCode::PrivModeUnavailable);
        return Err(denial.deny(reason).await);
    }
    // O cliente recebe a impressão fixada; se o host passou a anunciar outra, a troca precisa de
    // aprovação no console antes de qualquer cliente confiar nela.
    if let (Some(pinned), Some(announced)) = (&target.pinned_cert_sha256, &target.cert_sha256)
        && pinned != announced
    {
        return Err(denial.deny(ReasonCode::CertPinMismatch).await);
    }
    let gateway = target.gateway()?;
    let cert_sha256 = target
        .pinned_cert_sha256
        .clone()
        .or_else(|| target.cert_sha256.clone());
    let scopes: Vec<GrantScope> = scopes
        .iter()
        .filter_map(|scope| scope.parse().ok())
        .collect();
    let port = u16::try_from(target.port).map_err(|err| ApiError::Internal(err.into()))?;
    let now = OffsetDateTime::now_utc();
    let grant_valid_until =
        now + time::Duration::minutes(i64::from(state.config.dynamic_grant_minutes));

    let mut tx = state.db.begin().await?;
    // FOR SHARE bloqueia o UPDATE de revogação concorrente até o commit: ou a revogação vê esta
    // sessão e a revoga, ou esta transação vê a revogação e nega.
    let devices: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM devices WHERE id = ANY($1) AND status = 'active' FOR SHARE",
    )
    .bind([client.id, req.host_device_id])
    .fetch_all(&mut *tx)
    .await?;
    let grant_alive: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM access_grants WHERE id = $1 AND revoked_at IS NULL \
           AND (valid_until IS NULL OR valid_until > now()) FOR SHARE",
    )
    .bind(grant_id)
    .fetch_optional(&mut *tx)
    .await?;
    let user_alive: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM users WHERE id = $1 AND status = 'active' FOR SHARE")
            .bind(user.user_id)
            .fetch_optional(&mut *tx)
            .await?;
    if devices.len() != 2 || grant_alive.is_none() || user_alive.is_none() {
        drop(tx);
        return Err(denial.deny(ReasonCode::PolDenied).await);
    }
    let session_id: Uuid = sqlx::query_scalar(
        "INSERT INTO session_connections (user_id, host_device_id, client_device_id, endpoint_id, grant_id, \
             client_kind, mode, result, source_ip, grant_valid_until) \
         VALUES ($1, $2, $3, $4, $5, 'everydesk', $6, 'authorized', $7, $8) RETURNING id",
    )
    .bind(user.user_id)
    .bind(req.host_device_id)
    .bind(client.id)
    .bind(req.endpoint_id)
    .bind(grant_id)
    .bind(mode.as_str())
    .bind(request.client_ip)
    .bind(grant_valid_until)
    .fetch_one(&mut *tx)
    .await?;
    crate::audit::record(
        &mut *tx,
        &user.actor(),
        "session.authorized",
        Some(&format!("session:{session_id}")),
        serde_json::json!({
            "host": req.host_device_id, "endpoint": req.endpoint_id,
            "client_device": client.id, "mode": mode, "grant": grant_id
        }),
        Some(request.client_ip),
    )
    .await?;
    tx.commit().await?;

    let grant = ConnectionGrant {
        user_id: user.user_id,
        client_device_id: client.id,
        client_public_key: client.pubkey,
        host_id: req.host_device_id,
        endpoint_id: req.endpoint_id,
        session_id,
        mode,
        scopes: scopes.clone(),
    };
    let (connection_token, expires_at) =
        crate::tokens::issue(&state.keys, state.config.issuer(), &grant, now)?;
    let host_notified = state.hub.send(
        req.host_device_id,
        AgentMessage::DynamicGrant {
            session_id,
            endpoint_id: req.endpoint_id,
            endpoint_local_id: target.local_id,
            port,
            source_ip: request.client_ip,
            valid_until: grant_valid_until,
            mode,
            client_device_id: client.id,
            client_key_thumbprint: jwk_thumbprint(&client.pubkey),
        },
    );
    if !host_notified {
        tracing::warn!(session = %session_id, host = %req.host_device_id, "agente do host desconectado; liberação dinâmica pendente");
    }
    Ok(Json(AuthorizeResponse {
        session_id,
        connection_token,
        expires_at,
        mode,
        scopes,
        access_valid_until,
        idle_timeout_minutes,
        endpoint: EndpointTarget {
            address: target.address,
            port,
            cert_sha256,
            system_login: target.system_login,
        },
        gateway,
        host_notified,
    }))
}

struct Denial<'a> {
    state: &'a AppState,
    user: &'a UserAuth,
    client_device: Uuid,
    host: Uuid,
    endpoint: Uuid,
    mode: Option<SessionMode>,
    source_ip: IpAddr,
}

impl Denial<'_> {
    /// Registra a negação (resultado e motivo) e devolve o erro com o código `ED-*`.
    /// A linha em `session_connections` só existe quando o host existe; o evento, sempre.
    async fn deny(&self, reason: ReasonCode) -> ApiError {
        metrics::counter!("everydesk_connections_denied_total", "code" => reason.code())
            .increment(1);
        let recorded = async {
            let mut tx = self.state.db.begin().await?;
            let session_id: Option<Uuid> = sqlx::query_scalar(
                "INSERT INTO session_connections (user_id, host_device_id, client_device_id, endpoint_id, \
                     client_kind, ended_at, mode, result, deny_reason_code, source_ip) \
                 SELECT $1, $2, $3, e.id, 'everydesk', now(), $5, 'denied', $6, $7 \
                 FROM devices d LEFT JOIN host_endpoints e ON e.id = $4 AND e.device_id = d.id \
                 WHERE d.id = $2 AND d.kind = 'host' \
                 RETURNING id",
            )
            .bind(self.user.user_id)
            .bind(self.host)
            .bind(self.client_device)
            .bind(self.endpoint)
            .bind(self.mode.map(SessionMode::as_str))
            .bind(reason.code())
            .bind(self.source_ip)
            .fetch_optional(&mut *tx)
            .await?;
            crate::audit::record(
                &mut *tx,
                &self.user.actor(),
                "session.denied",
                session_id.map(|id| format!("session:{id}")).as_deref(),
                serde_json::json!({ "host": self.host, "endpoint": self.endpoint, "code": reason.code() }),
                Some(self.source_ip),
            )
            .await?;
            tx.commit().await
        };
        if let Err(err) = recorded.await {
            tracing::error!(error = %err, "falha ao registrar sessão negada");
        }
        ApiError::Denied(reason)
    }
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SessionQuery {
    /// Apenas sessões ao vivo.
    #[serde(default)]
    pub live: bool,
    pub host_device_id: Option<Uuid>,
    /// Filtro por usuário (somente admin/operador; para os demais vale sempre o próprio).
    pub user_id: Option<Uuid>,
    pub limit: Option<i64>,
}

/// Metadados de sessão; nunca há conteúdo de tela, áudio, teclas ou clipboard.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct SessionView {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    pub host_device_id: Uuid,
    pub client_device_id: Option<Uuid>,
    pub endpoint_id: Option<Uuid>,
    pub client_kind: String,
    pub mode: Option<String>,
    pub result: String,
    pub deny_reason_code: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub ended_at: Option<OffsetDateTime>,
    pub end_cause: Option<String>,
    /// Estado de privacidade mais recente reportado pelo agente.
    pub privacy_state: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub revoked_at: Option<OffsetDateTime>,
    pub revocation_propagation_ms: Option<i32>,
}

/// Sessões ao vivo e históricas sem conteúdo; usuários comuns veem só as próprias.
#[utoipa::path(get, path = "/v1/sessions", tag = "sessions",
    params(SessionQuery),
    security(("bearer" = [])),
    responses((status = 200, body = Vec<SessionView>)))]
pub async fn list(
    State(state): State<AppState>,
    user: UserAuth,
    Query(query): Query<SessionQuery>,
) -> Result<Json<Vec<SessionView>>, ApiError> {
    let user_filter = if user.is_staff() {
        query.user_id
    } else {
        Some(user.user_id)
    };
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let rows: Vec<SessionView> = sqlx::query_as(concat!(
        "SELECT ",
        session_columns_sql!(),
        " FROM session_connections s \
         WHERE ($1::uuid IS NULL OR s.user_id = $1) \
           AND ($2::uuid IS NULL OR s.host_device_id = $2) \
           AND (NOT $3 OR (",
        live_session_sql!(),
        ")) ORDER BY s.started_at DESC LIMIT $4"
    ))
    .bind(user_filter)
    .bind(query.host_device_id)
    .bind(query.live)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
}

/// Uma sessão, incluindo o `privacy_state` exibido pelo cliente EveryDesk.
#[utoipa::path(get, path = "/v1/sessions/{id}", tag = "sessions",
    params(("id" = Uuid, Path)),
    security(("bearer" = [])),
    responses((status = 200, body = SessionView), (status = 404, body = crate::error::ErrorBody)))]
pub async fn get_one(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
) -> Result<Json<SessionView>, ApiError> {
    let row: SessionView = sqlx::query_as(concat!(
        "SELECT ",
        session_columns_sql!(),
        " FROM session_connections s WHERE s.id = $1"
    ))
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound)?;
    if !user.is_staff() && row.user_id != Some(user.user_id) {
        return Err(ApiError::NotFound);
    }
    Ok(Json(row))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RevokeResponse {
    pub session_id: Uuid,
    /// `false` quando o host estava desconectado; a revogação é reenviada quando o agente reconectar.
    pub delivered: bool,
}

/// Revogação imediata; o agente encerra o transporte e confirma o encerramento.
#[utoipa::path(post, path = "/v1/sessions/{id}/revoke", tag = "sessions",
    params(("id" = Uuid, Path)),
    security(("bearer" = [])),
    responses(
        (status = 202, body = RevokeResponse),
        (status = 404, body = crate::error::ErrorBody),
        (status = 409, description = "Sessão já revogada, ou encerrada sem liberação dinâmica vigente", body = crate::error::ErrorBody)))]
pub async fn revoke(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
) -> Result<(StatusCode, Json<RevokeResponse>), ApiError> {
    let owner: Option<Option<Uuid>> =
        sqlx::query_scalar("SELECT user_id FROM session_connections WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await?;
    let owner = owner.ok_or(ApiError::NotFound)?;
    let is_owner = owner == Some(user.user_id);
    if !is_owner && !user.is_staff() {
        return Err(ApiError::NotFound);
    }
    let reason = if is_owner { "owner" } else { "admin" };
    let delivered =
        revoke_session(&state, id, Some(user.user_id), reason, Some(user.client_ip)).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(RevokeResponse {
            session_id: id,
            delivered,
        }),
    ))
}

/// Devolve `false` quando o host não tinha stream conectado; a entrega fica para a reconexão.
pub async fn revoke_session(
    state: &AppState,
    session_id: Uuid,
    actor: Option<Uuid>,
    reason: &str,
    source_ip: Option<IpAddr>,
) -> Result<bool, ApiError> {
    // `grant_valid_until` fica intacto: é por ele que o CP sabe até quando reenviar a revogação a
    // um agente que reconecte, já que o agente pode manter a liberação no firewall até lá.
    let row: Option<(Uuid, OffsetDateTime)> = sqlx::query_as(concat!(
        "UPDATE session_connections s SET revoked_at = now(), revoked_by = $2 \
         WHERE s.id = $1 AND ",
        revocable_session_sql!(),
        " RETURNING s.host_device_id, s.revoked_at"
    ))
    .bind(session_id)
    .bind(actor)
    .fetch_optional(&state.db)
    .await?;
    let Some((host, revoked_at)) = row else {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM session_connections WHERE id = $1)")
                .bind(session_id)
                .fetch_one(&state.db)
                .await?;
        return Err(if exists {
            ApiError::Conflict("sessão já encerrada ou revogada".into())
        } else {
            ApiError::NotFound
        });
    };
    let delivered = state.hub.send(
        host,
        AgentMessage::RevokeSession {
            session_id,
            reason: reason.to_owned(),
            revoked_at,
        },
    );
    if !delivered {
        tracing::warn!(session = %session_id, host = %host, "host desconectado; revogação entregue na reconexão");
    }
    let actor_text = actor.map_or_else(|| "system".to_owned(), |id| format!("user:{id}"));
    crate::audit::record_quietly(
        &state.db,
        &actor_text,
        "session.revoked",
        Some(&format!("session:{session_id}")),
        serde_json::json!({ "reason": reason, "delivered": delivered, "host": host }),
        source_ip,
    )
    .await;
    Ok(delivered)
}

/// Sessões já revogadas, ou encerradas sem liberação vigente, são ignoradas para a revogação em
/// lote ser idempotente.
pub async fn revoke_many(
    state: &AppState,
    sessions: &[Uuid],
    actor: Option<Uuid>,
    reason: &str,
) -> Result<(), ApiError> {
    for session in sessions {
        match revoke_session(state, *session, actor, reason, None).await {
            Ok(_) | Err(ApiError::Conflict(_) | ApiError::NotFound) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ShareRequestBody {
    #[schema(value_type = String, example = "view_only")]
    pub scope: ShareScope,
    pub duration_minutes: u32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ShareResponse {
    pub request_id: Uuid,
    /// O CP só repassa o pedido; a confirmação final acontece no host (polkit).
    pub status: &'static str,
    pub host_notified: bool,
}

/// Pedido de compartilhamento da tela física pelo titular (MFA obrigatório), repassado ao agente.
#[utoipa::path(post, path = "/v1/sessions/{id}/share", tag = "sessions",
    params(("id" = Uuid, Path)),
    request_body = ShareRequestBody,
    security(("bearer" = [])),
    responses(
        (status = 202, body = ShareResponse),
        (status = 403, body = crate::error::ErrorBody),
        (status = 404, body = crate::error::ErrorBody)))]
pub async fn share(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
    ApiJson(body): ApiJson<ShareRequestBody>,
) -> Result<(StatusCode, Json<ShareResponse>), ApiError> {
    if !user.mfa {
        return Err(ApiError::forbidden("compartilhar a tela física exige MFA"));
    }
    let (host, client_device, policy_id) = owned_live_session(&state, &user, id).await?;
    let policy = crate::policy::effective(&state.db, policy_id)
        .await?
        .ok_or(ApiError::Denied(ReasonCode::PolInvalid))?
        .document()?;
    if !policy.physical_share_allowed {
        return Err(ApiError::Denied(ReasonCode::PolDenied));
    }
    if body.duration_minutes == 0 || body.duration_minutes > policy.share_max_minutes {
        return Err(ApiError::Unprocessable(format!(
            "duration_minutes deve estar entre 1 e {}",
            policy.share_max_minutes
        )));
    }
    let granted: bool = sqlx::query_scalar(concat!(
        "SELECT EXISTS (SELECT 1 FROM access_grants g WHERE ",
        grant_match_sql!(),
        " AND 'physical_share' = ANY(g.scopes))"
    ))
    .bind(host)
    .bind(user.user_id)
    .bind(&user.groups)
    .bind(client_device)
    .fetch_one(&state.db)
    .await?;
    if !granted {
        return Err(ApiError::Denied(ReasonCode::PolDenied));
    }
    let request_id = Uuid::new_v4();
    let host_notified = state.hub.send(
        host,
        AgentMessage::ShareRequest {
            session_id: id,
            request_id,
            scope: body.scope,
            duration_minutes: body.duration_minutes,
        },
    );
    crate::audit::record_quietly(
        &state.db,
        &user.actor(),
        "session.share_requested",
        Some(&format!("session:{id}")),
        serde_json::json!({
            "request_id": request_id, "scope": body.scope,
            "duration_minutes": body.duration_minutes, "delivered": host_notified
        }),
        Some(user.client_ip),
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(ShareResponse {
            request_id,
            status: "pending_host_confirmation",
            host_notified,
        }),
    ))
}

/// Encerra o compartilhamento; sempre permitido ao titular, porque só reduz a exposição.
#[utoipa::path(delete, path = "/v1/sessions/{id}/share", tag = "sessions",
    params(("id" = Uuid, Path)),
    security(("bearer" = [])),
    responses((status = 202, body = ShareResponse), (status = 404, body = crate::error::ErrorBody)))]
pub async fn stop_share(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
) -> Result<(StatusCode, Json<ShareResponse>), ApiError> {
    let (host, _, _) = owned_live_session(&state, &user, id).await?;
    let host_notified = state
        .hub
        .send(host, AgentMessage::ShareStop { session_id: id });
    crate::audit::record_quietly(
        &state.db,
        &user.actor(),
        "session.share_stopped",
        Some(&format!("session:{id}")),
        serde_json::json!({ "delivered": host_notified }),
        Some(user.client_ip),
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(ShareResponse {
            request_id: Uuid::nil(),
            status: "stop_requested",
            host_notified,
        }),
    ))
}

#[derive(sqlx::FromRow)]
struct OwnedSession {
    user_id: Option<Uuid>,
    host_device_id: Uuid,
    client_device_id: Option<Uuid>,
    policy_id: Option<Uuid>,
}

async fn owned_live_session(
    state: &AppState,
    user: &UserAuth,
    id: Uuid,
) -> Result<(Uuid, Option<Uuid>, Option<Uuid>), ApiError> {
    let row: Option<OwnedSession> = sqlx::query_as(concat!(
        "SELECT s.user_id, s.host_device_id, s.client_device_id, d.policy_id \
         FROM session_connections s JOIN devices d ON d.id = s.host_device_id \
         WHERE s.id = $1 AND s.revoked_at IS NULL AND ",
        live_session_sql!()
    ))
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    match row {
        Some(row) if row.user_id == Some(user.user_id) => {
            Ok((row.host_device_id, row.client_device_id, row.policy_id))
        }
        _ => Err(ApiError::NotFound),
    }
}
