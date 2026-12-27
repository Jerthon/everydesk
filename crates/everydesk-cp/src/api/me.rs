use axum::Json;
use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::AppState;
use crate::audit::SubjectExport;
use crate::auth::UserAuth;
use crate::error::ApiError;

/// Exportação dos dados pessoais do próprio titular (LGPD), sem dados de terceiros.
#[utoipa::path(get, path = "/v1/me/export", tag = "me",
    security(("bearer" = [])),
    responses((status = 200, body = SubjectExport)))]
pub async fn export(
    State(state): State<AppState>,
    user: UserAuth,
) -> Result<impl IntoResponse, ApiError> {
    let export = crate::audit::export_subject(&state.db, user.user_id).await?;
    crate::audit::record_quietly(
        &state.db,
        &user.actor(),
        "subject.exported",
        Some(&user.actor()),
        serde_json::json!({}),
        Some(user.client_ip),
    )
    .await;
    Ok((
        [(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"everydesk-meus-dados.json\"",
        )],
        Json(export),
    ))
}

/// Endpoint visível ao cliente: sem estado de áudio nem dados do agente, só o necessário para conectar.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct MyEndpoint {
    #[serde(skip)]
    pub device_id: Uuid,
    pub id: Uuid,
    pub local_id: String,
    pub address: String,
    pub port: i32,
    pub allowed_modes: Vec<String>,
    /// Impressão fixada no CP; é a que o cliente exige na conexão.
    pub pinned_cert_sha256: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MyHost {
    pub host_device_id: Uuid,
    pub hostname: Option<String>,
    pub online: bool,
    pub endpoints: Vec<MyEndpoint>,
}

/// Hosts que o titular pode acessar agora (grant vigente para ele ou para um grupo dele). Staff não
/// ganha a lista inteira aqui: o console administrativo serve para isso.
#[utoipa::path(get, path = "/v1/me/hosts", tag = "me",
    security(("bearer" = [])),
    responses((status = 200, body = Vec<MyHost>)))]
pub async fn hosts(
    State(state): State<AppState>,
    user: UserAuth,
) -> Result<Json<Vec<MyHost>>, ApiError> {
    let rows: Vec<(Uuid, Option<String>, bool)> = sqlx::query_as(concat!(
        "SELECT d.id, d.logical_hostname, ",
        "COALESCE(d.last_seen_at > now() - make_interval(secs => $3), false) ",
        "FROM devices d WHERE d.kind = 'host' AND d.status = 'active' AND EXISTS (",
        "SELECT 1 FROM access_grants g WHERE ",
        "g.host_device_id = d.id AND g.revoked_at IS NULL AND g.valid_from <= now() ",
        "AND (g.valid_until IS NULL OR g.valid_until > now()) ",
        "AND ((g.subject_type = 'user' AND g.subject_id = $1) ",
        "OR (g.subject_type = 'group' AND g.subject_id IN (",
        "SELECT ug.group_id FROM user_groups ug WHERE ug.user_id = $1 ",
        "UNION SELECT gr.id FROM groups gr WHERE gr.source = 'oidc' AND gr.name = ANY($2))))",
        ") ORDER BY d.logical_hostname NULLS LAST LIMIT 500"
    ))
    .bind(user.user_id)
    .bind(&user.groups)
    .bind(f64::from(state.config.host_online_window_secs))
    .fetch_all(&state.db)
    .await?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.0).collect();
    // Uma consulta para todos os endpoints, em vez de uma por host.
    let endpoints: Vec<MyEndpoint> = sqlx::query_as(
        "SELECT device_id, id, local_id, address, port, allowed_modes, pinned_cert_sha256 \
         FROM host_endpoints WHERE device_id = ANY($1) AND enabled ORDER BY port, local_id",
    )
    .bind(&ids)
    .fetch_all(&state.db)
    .await?;
    let mut by_host: std::collections::HashMap<Uuid, Vec<MyEndpoint>> =
        std::collections::HashMap::new();
    for ep in endpoints {
        by_host.entry(ep.device_id).or_default().push(ep);
    }
    Ok(Json(
        rows.into_iter()
            .map(|(id, hostname, online)| MyHost {
                host_device_id: id,
                hostname,
                online,
                endpoints: by_host.remove(&id).unwrap_or_default(),
            })
            .collect(),
    ))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OidcDiscovery {
    pub issuer: String,
    pub client_id: String,
    pub audience: String,
    pub scopes: Vec<String>,
}

/// Onde o app EveryDesk faz login (cliente público, sem segredo). 404 quando o CP não tem cliente nativo.
#[utoipa::path(get, path = "/v1/cp/oidc", tag = "me",
    responses((status = 200, body = OidcDiscovery), (status = 404)))]
pub async fn oidc_discovery(
    State(state): State<AppState>,
) -> Result<Json<OidcDiscovery>, ApiError> {
    let oidc = &state.config.oidc;
    let client_id = oidc.native_client_id.clone().ok_or(ApiError::NotFound)?;
    Ok(Json(OidcDiscovery {
        issuer: oidc.issuer.clone(),
        client_id,
        audience: oidc.audience.clone(),
        scopes: oidc.scopes.clone(),
    }))
}
