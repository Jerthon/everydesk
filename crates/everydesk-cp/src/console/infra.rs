//! Telas de infraestrutura do console: RD Gateways, certificados dos endpoints e monitoramento
//! dos hosts com o inventário de versões × matriz.

use std::collections::{BTreeMap, HashMap};

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use everydesk_core::HostCapabilities;
use everydesk_core::cert::format_fingerprint;
use everydesk_core::matrix::Matrix;
use serde::Deserialize;
use sqlx::types::Json as SqlJson;
use time::OffsetDateTime;
use uuid::Uuid;

use super::auth::Empty;
use super::{
    ConsoleSession, CsrfForm, Lang, Layout, PageError, age, device_status, fmt_opt_ts, fmt_ts,
    health_badge, hosts_note, privacy_label, private_session_badge, render, short_id,
    validation_message,
};
use crate::AppState;
use crate::api::gateways::{GatewayInput, GatewayView};
use crate::auth::{ADMIN, STAFF};
use crate::error::ApiError;
use crate::model::{GatewayRoute, GatewayTransport};

fn route_label(t: Lang, route: GatewayRoute) -> &'static str {
    match route {
        GatewayRoute::GatewayAlways => t.route_gateway_always(),
        GatewayRoute::ExternalOnly => t.route_external_only(),
    }
}

fn transport_label(t: Lang, transport: GatewayTransport) -> &'static str {
    match transport {
        GatewayTransport::Auto => t.transport_auto(),
        GatewayTransport::Http => "HTTP",
        GatewayTransport::Websocket => "WebSocket",
    }
}

/// Pares (valor do formulário, rótulo) dos `<select>` de gateway.
type Options = Vec<(&'static str, &'static str)>;

fn gateway_options(t: Lang) -> (Options, Options) {
    (
        GatewayTransport::ALL
            .iter()
            .map(|transport| (transport.as_str(), transport_label(t, *transport)))
            .collect(),
        GatewayRoute::ALL
            .iter()
            .map(|route| (route.as_str(), route_label(t, *route)))
            .collect(),
    )
}

/// Impressão `AA:BB:…` em blocos de 4 bytes; cada bloco mantém o `:` final para que copiar e
/// colar devolva a impressão exata, e a quebra de linha só acontece entre blocos.
fn fingerprint_groups(value: Option<&str>) -> Vec<String> {
    let Some(value) = value else {
        return Vec::new();
    };
    let formatted = format_fingerprint(value);
    let pairs: Vec<&str> = formatted.split(':').collect();
    let last = pairs.len().div_ceil(4);
    pairs
        .chunks(4)
        .enumerate()
        .map(|(index, chunk)| {
            let group = chunk.join(":");
            if index + 1 < last {
                format!("{group}:")
            } else {
                group
            }
        })
        .collect()
}

struct GatewayRowView {
    id: Uuid,
    name: String,
    target: String,
    transport: &'static str,
    route: &'static str,
    cert: Vec<String>,
    hosts: i64,
    updated: String,
}

fn gateway_row(t: Lang, g: GatewayView) -> GatewayRowView {
    GatewayRowView {
        id: g.id,
        target: format!("{}:{}", g.host, g.port),
        transport: transport_label(t, g.transport),
        route: route_label(t, g.route),
        cert: fingerprint_groups(g.cert_sha256.as_deref()),
        hosts: g.hosts,
        updated: fmt_ts(g.updated_at),
        name: g.name,
    }
}

#[derive(Template)]
#[template(path = "gateways.html")]
struct GatewaysPage {
    layout: Layout,
    gateways: Vec<GatewayRowView>,
}

pub async fn gateways(
    State(state): State<AppState>,
    session: ConsoleSession,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    let t = session.t();
    let gateways = crate::api::gateways::list_gateways(&state).await?;
    render(&GatewaysPage {
        layout: session.layout(Lang::title_gateways, "gateways"),
        gateways: gateways.into_iter().map(|g| gateway_row(t, g)).collect(),
    })
}

#[derive(Debug, Deserialize)]
pub struct GatewayForm {
    name: String,
    host: String,
    #[serde(default)]
    port: Option<String>,
    transport: GatewayTransport,
    route: GatewayRoute,
    #[serde(default)]
    cert_sha256: Option<String>,
}

impl GatewayForm {
    fn to_input(&self) -> Result<GatewayInput, ApiError> {
        let port =
            match self.port.as_deref().map(str::trim) {
                None | Some("") => None,
                Some(text) => Some(text.parse::<u16>().map_err(|_| {
                    ApiError::Unprocessable("port deve estar entre 1 e 65535".into())
                })?),
            };
        Ok(GatewayInput {
            name: self.name.clone(),
            host: self.host.clone(),
            port,
            transport: Some(self.transport),
            route: Some(self.route),
            cert_sha256: self.cert_sha256.clone(),
        })
    }
}

#[derive(Template)]
#[template(path = "gateway_new.html")]
struct GatewayNewPage {
    layout: Layout,
    name: String,
    host: String,
    port: String,
    /// Vazio quando nada foi enviado ainda: o navegador marca a primeira opção.
    transport: &'static str,
    route: &'static str,
    cert: String,
    transports: Options,
    routes: Options,
    error: Option<String>,
}

/// Formulário vazio ou, depois de um erro de validação, com o que foi digitado.
fn gateway_new_page(
    session: &ConsoleSession,
    sent: Option<&GatewayForm>,
    error: Option<String>,
) -> GatewayNewPage {
    let (transports, routes) = gateway_options(session.t());
    let layout = session.layout(Lang::gw_new_title, "gateways");
    match sent {
        None => GatewayNewPage {
            layout,
            name: String::new(),
            host: String::new(),
            port: "443".into(),
            transport: "",
            route: "",
            cert: String::new(),
            transports,
            routes,
            error,
        },
        Some(form) => GatewayNewPage {
            layout,
            name: form.name.clone(),
            host: form.host.clone(),
            port: form.port.clone().unwrap_or_default(),
            transport: form.transport.as_str(),
            route: form.route.as_str(),
            cert: form.cert_sha256.clone().unwrap_or_default(),
            transports,
            routes,
            error,
        },
    }
}

pub async fn gateway_new(session: ConsoleSession) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    render(&gateway_new_page(&session, None, None))
}

pub async fn gateway_create(
    State(state): State<AppState>,
    CsrfForm { session, form }: CsrfForm<GatewayForm>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    let result = async {
        let gateway = form.to_input()?.validate()?;
        crate::api::gateways::create_gateway(&state, session.user_id, gateway).await
    }
    .await;
    match result {
        Ok(id) => Ok(Redirect::to(&format!("/console/gateways/{id}")).into_response()),
        Err(err) => {
            let message = validation_message(session.t(), err)?;
            let page = gateway_new_page(&session, Some(&form), Some(message));
            Ok((StatusCode::UNPROCESSABLE_ENTITY, render(&page)?).into_response())
        }
    }
}

struct AssignedHostView {
    id: Uuid,
    name: String,
    status: &'static str,
    status_css: &'static str,
}

#[derive(Template)]
#[template(path = "gateway_edit.html")]
struct GatewayEditPage {
    layout: Layout,
    id: Uuid,
    name: String,
    host: String,
    port: u16,
    transport: &'static str,
    route: &'static str,
    cert: String,
    cert_display: Vec<String>,
    hosts: Vec<AssignedHostView>,
    transports: Options,
    routes: Options,
    error: Option<String>,
    saved: bool,
}

#[derive(Debug, Deserialize)]
pub struct SavedQuery {
    #[serde(default)]
    saved: Option<u8>,
}

async fn gateway_edit_page(
    state: &AppState,
    session: &ConsoleSession,
    id: Uuid,
    error: Option<String>,
    saved: bool,
) -> Result<GatewayEditPage, PageError> {
    let t = session.t();
    let gateway = crate::api::gateways::get_gateway(state, id)
        .await
        .map_err(|err| match err {
            ApiError::NotFound => {
                PageError::new(StatusCode::NOT_FOUND, Lang::err_gateway_not_found)
            }
            other => other.into(),
        })?;
    let hosts: Vec<(Uuid, Option<String>, String)> = sqlx::query_as(
        "SELECT id, logical_hostname, status FROM devices WHERE gateway_id = $1 \
         ORDER BY logical_hostname NULLS LAST LIMIT 1000",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let (transports, routes) = gateway_options(t);
    Ok(GatewayEditPage {
        layout: session
            .layout(Lang::title_gateways, "gateways")
            .titled(gateway.name.clone()),
        id: gateway.id,
        host: gateway.host,
        port: gateway.port,
        transport: gateway.transport.as_str(),
        route: gateway.route.as_str(),
        cert: gateway.cert_sha256.clone().unwrap_or_default(),
        cert_display: fingerprint_groups(gateway.cert_sha256.as_deref()),
        name: gateway.name,
        hosts: hosts
            .into_iter()
            .map(|(id, name, status)| {
                let (status, status_css) = device_status(t, &status);
                AssignedHostView {
                    id,
                    name: name.unwrap_or_else(|| short_id(id)),
                    status,
                    status_css,
                }
            })
            .collect(),
        transports,
        routes,
        error,
        saved,
    })
}

pub async fn gateway_edit(
    State(state): State<AppState>,
    session: ConsoleSession,
    Path(id): Path<Uuid>,
    Query(query): Query<SavedQuery>,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    render(&gateway_edit_page(&state, &session, id, None, query.saved.is_some()).await?)
}

pub async fn gateway_save(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    CsrfForm { session, form }: CsrfForm<GatewayForm>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    let result = async {
        let gateway = form.to_input()?.validate()?;
        crate::api::gateways::update_gateway(&state, session.user_id, id, gateway).await
    }
    .await;
    match result {
        Ok(()) => Ok(Redirect::to(&format!("/console/gateways/{id}?saved=1")).into_response()),
        Err(ApiError::NotFound) => Err(PageError::new(
            StatusCode::NOT_FOUND,
            Lang::err_gateway_not_found,
        )),
        Err(err) => {
            let message = validation_message(session.t(), err)?;
            let page = gateway_edit_page(&state, &session, id, Some(message), false).await?;
            Ok((StatusCode::UNPROCESSABLE_ENTITY, render(&page)?).into_response())
        }
    }
}

pub async fn gateway_delete(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    CsrfForm { session, .. }: CsrfForm<Empty>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    crate::api::gateways::delete_gateway(&state, session.user_id, id).await?;
    Ok(Redirect::to("/console/gateways").into_response())
}

#[derive(Debug, Deserialize)]
pub struct HostGatewayForm {
    #[serde(default)]
    gateway_id: Option<String>,
}

pub async fn host_gateway(
    State(state): State<AppState>,
    Path(host_id): Path<Uuid>,
    CsrfForm { session, form }: CsrfForm<HostGatewayForm>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    let gateway_id = match form.gateway_id.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(text) => Some(text.parse::<Uuid>().map_err(|_| {
            PageError::new(StatusCode::UNPROCESSABLE_ENTITY, Lang::err_invalid_gateway)
        })?),
    };
    crate::api::gateways::assign_gateway(&state, session.user_id, host_id, gateway_id).await?;
    Ok(Redirect::to(&format!("/console/hosts/{host_id}")).into_response())
}

#[derive(sqlx::FromRow)]
struct CertRow {
    id: Uuid,
    device_id: Uuid,
    logical_hostname: Option<String>,
    local_id: String,
    address: String,
    port: i32,
    cert_sha256: Option<String>,
    pinned_cert_sha256: Option<String>,
    cert_pinned_at: Option<OffsetDateTime>,
    pinned_by: Option<String>,
    cert_pinned_by: Option<Uuid>,
    updated_at: OffsetDateTime,
}

struct CertRowView {
    id: Uuid,
    host_id: Uuid,
    host: String,
    local_id: String,
    target: String,
    announced: Vec<String>,
    pinned: Vec<String>,
    state: &'static str,
    detail: &'static str,
    css: &'static str,
    can_approve: bool,
    pinned_info: String,
    seen: String,
}

struct CertState {
    label: &'static str,
    detail: &'static str,
    css: &'static str,
}

/// Estado da fixação para o console; a mesma regra que a autorização aplica.
fn cert_state(t: Lang, announced: Option<&str>, pinned: Option<&str>) -> CertState {
    let (label, detail, css) = match (announced, pinned) {
        (Some(a), Some(p)) if a == p => (t.cert_state_pinned(), "", "ok"),
        (Some(_), Some(_)) => (t.cert_state_divergent(), t.cert_state_denied(), "bad"),
        (Some(_), None) => (t.cert_state_unpinned(), "", "warn"),
        (None, Some(_)) => (t.cert_state_not_announced(), "", "warn"),
        (None, None) => (t.cert_state_none(), "", "muted"),
    };
    CertState { label, detail, css }
}

struct GatewayCertView {
    id: Uuid,
    name: String,
    target: String,
    cert: Vec<String>,
}

#[derive(Template)]
#[template(path = "certificates.html")]
struct CertificatesPage {
    layout: Layout,
    rows: Vec<CertRowView>,
    divergent: usize,
    gateways: Vec<GatewayCertView>,
}

pub async fn certificates(
    State(state): State<AppState>,
    session: ConsoleSession,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    let t = session.t();
    let rows: Vec<CertRow> = sqlx::query_as(
        "SELECT e.id, e.device_id, d.logical_hostname, e.local_id, e.address, e.port, e.cert_sha256, \
                e.pinned_cert_sha256, e.cert_pinned_at, u.display_name AS pinned_by, e.cert_pinned_by, \
                e.updated_at \
         FROM host_endpoints e JOIN devices d ON d.id = e.device_id \
         LEFT JOIN users u ON u.id = e.cert_pinned_by \
         WHERE d.kind = 'host' AND d.status = 'active' \
         ORDER BY (e.cert_sha256 IS NOT NULL AND e.pinned_cert_sha256 IS DISTINCT FROM e.cert_sha256) DESC, \
                  d.logical_hostname NULLS LAST, e.port, e.local_id \
         LIMIT 2000",
    )
    .fetch_all(&state.db)
    .await?;
    let rows: Vec<CertRowView> = rows
        .into_iter()
        .map(|row| {
            let state = cert_state(
                t,
                row.cert_sha256.as_deref(),
                row.pinned_cert_sha256.as_deref(),
            );
            let pinned_info = row.cert_pinned_at.map_or_else(String::new, |at| {
                let at = fmt_ts(at);
                match (row.cert_pinned_by, &row.pinned_by) {
                    (None, _) => t.cert_pinned_auto(at),
                    (Some(_), Some(name)) => t.cert_pinned_by(at, name),
                    (Some(id), None) => t.cert_pinned_by(at, short_id(id)),
                }
            });
            CertRowView {
                id: row.id,
                host_id: row.device_id,
                host: row
                    .logical_hostname
                    .unwrap_or_else(|| short_id(row.device_id)),
                local_id: row.local_id,
                target: format!("{}:{}", row.address, row.port),
                announced: fingerprint_groups(row.cert_sha256.as_deref()),
                pinned: fingerprint_groups(row.pinned_cert_sha256.as_deref()),
                can_approve: row.cert_sha256.is_some() && row.cert_sha256 != row.pinned_cert_sha256,
                state: state.label,
                detail: state.detail,
                css: state.css,
                pinned_info,
                seen: fmt_ts(row.updated_at),
            }
        })
        .collect();
    let divergent = rows.iter().filter(|row| row.css == "bad").count();
    let gateways = crate::api::gateways::list_gateways(&state)
        .await?
        .into_iter()
        .map(|g| GatewayCertView {
            id: g.id,
            target: format!("{}:{}", g.host, g.port),
            cert: fingerprint_groups(g.cert_sha256.as_deref()),
            name: g.name,
        })
        .collect();
    render(&CertificatesPage {
        layout: session.layout(Lang::nav_certificates, "certificates"),
        rows,
        divergent,
        gateways,
    })
}

pub async fn certificate_approve(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    CsrfForm { session, .. }: CsrfForm<Empty>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    crate::api::certificates::pin_endpoint_certificate(&state, session.user_id, id, None).await?;
    Ok(Redirect::to("/console/certificates").into_response())
}

#[derive(Debug, Deserialize)]
pub struct PinForm {
    cert_sha256: String,
}

pub async fn certificate_pin(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    CsrfForm { session, form }: CsrfForm<PinForm>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    let value = form.cert_sha256.trim();
    if value.is_empty() {
        return Err(PageError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            Lang::err_fingerprint_required,
        ));
    }
    crate::api::certificates::pin_endpoint_certificate(&state, session.user_id, id, Some(value))
        .await?;
    Ok(Redirect::to("/console/certificates").into_response())
}

#[derive(sqlx::FromRow)]
struct MonitorRow {
    id: Uuid,
    logical_hostname: Option<String>,
    os: String,
    os_version: String,
    agent_version: Option<String>,
    health: Option<String>,
    last_seen_at: Option<OffsetDateTime>,
    private_existing_status: Option<String>,
    capabilities: Option<SqlJson<HostCapabilities>>,
    live_sessions: i64,
    privacy: SqlJson<BTreeMap<String, i64>>,
    cert_alerts: i64,
}

struct BackendInventory {
    label: String,
    agent_entry: String,
    cp_entry: String,
    diverges: bool,
}

struct MonitorHostView {
    id: Uuid,
    name: String,
    online: bool,
    last_seen: String,
    age: String,
    health: &'static str,
    health_css: &'static str,
    agent_version: String,
    os: String,
    desktop: String,
    backends: Vec<BackendInventory>,
    private_existing: String,
    private_label: &'static str,
    private_css: &'static str,
    private_raw: String,
    live_sessions: i64,
    privacy: String,
    cert_alerts: i64,
}

struct InventoryRow {
    combination: String,
    private_existing: String,
    hosts: i64,
}

struct VersionRow {
    version: String,
    hosts: i64,
}

struct MonitorSummary {
    total: usize,
    online: usize,
    degraded: usize,
    fail_closed: usize,
    cert_alerts: usize,
    divergent: usize,
}

#[derive(Template)]
#[template(path = "monitoring.html")]
struct MonitoringPage {
    layout: Layout,
    summary: MonitorSummary,
    hosts_note: String,
    matrix_status: String,
    matrix_css: &'static str,
    hosts: Vec<MonitorHostView>,
    inventory: Vec<InventoryRow>,
    versions: Vec<VersionRow>,
}

#[derive(Template)]
#[template(path = "monitoring_rows.html")]
struct MonitoringRows {
    t: Lang,
    hosts: Vec<MonitorHostView>,
}

fn desktop_label(caps: &HostCapabilities) -> String {
    let env = &caps.environment;
    let compositor = env.compositor.as_ref().map(|c| {
        format!("{} {}", c.name, c.version.as_deref().unwrap_or(""))
            .trim()
            .to_owned()
    });
    match (&env.desktop, compositor, &env.session_type) {
        (desktop, Some(comp), session) => format!(
            "{} ({comp}{})",
            desktop.as_deref().unwrap_or("—"),
            session
                .as_deref()
                .map(|s| format!(", {s}"))
                .unwrap_or_default()
        ),
        (desktop, None, _) => desktop.clone().unwrap_or_else(|| "—".into()),
    }
}

fn backend_inventory(
    t: Lang,
    caps: &HostCapabilities,
    matrix: Option<&Matrix>,
) -> Vec<BackendInventory> {
    caps.backends
        .iter()
        .map(|b| {
            let cp_entry = matrix.map(|m| {
                m.matching_entry(&caps.environment, b.backend, b.version.as_deref())
                    .map(|e| e.id.clone())
            });
            BackendInventory {
                label: format!(
                    "{} {}",
                    b.backend.as_str(),
                    b.version.as_deref().unwrap_or("—")
                ),
                agent_entry: b.matrix_entry.clone().unwrap_or_else(|| "—".into()),
                diverges: cp_entry
                    .as_ref()
                    .is_some_and(|entry| *entry != b.matrix_entry),
                cp_entry: match cp_entry {
                    None => "—".into(),
                    Some(None) => t.mon_entry_none().into(),
                    Some(Some(id)) => id,
                },
            }
        })
        .collect()
}

async fn monitor_hosts(
    state: &AppState,
    t: Lang,
    matrix: Option<&Matrix>,
) -> Result<Vec<MonitorHostView>, PageError> {
    let rows: Vec<MonitorRow> = sqlx::query_as(concat!(
        "SELECT d.id, d.logical_hostname, d.os, d.os_version, d.agent_version, d.health, d.last_seen_at, \
                d.private_existing_status, d.capabilities, \
                (SELECT count(*) FROM session_connections s WHERE s.host_device_id = d.id AND ",
        live_session_sql!(),
        ") AS live_sessions, \
                COALESCE((SELECT jsonb_object_agg(x.state, x.n) FROM ( \
                    SELECT COALESCE(s.privacy_state, 'UNKNOWN') AS state, count(*) AS n \
                    FROM session_connections s WHERE s.host_device_id = d.id AND ",
        live_session_sql!(),
        " GROUP BY 1) x), '{}'::jsonb) AS privacy, \
                (SELECT count(*) FROM host_endpoints e WHERE e.device_id = d.id \
                    AND e.cert_sha256 IS NOT NULL AND e.pinned_cert_sha256 IS DISTINCT FROM e.cert_sha256) AS cert_alerts \
         FROM devices d WHERE d.kind = 'host' AND d.status = 'active' \
         ORDER BY d.last_seen_at DESC NULLS LAST, d.enrolled_at LIMIT 1000"
    ))
    .fetch_all(&state.db)
    .await?;
    let now = OffsetDateTime::now_utc();
    let window = time::Duration::seconds(i64::from(state.config.host_online_window_secs));
    Ok(rows
        .into_iter()
        .map(|row| {
            let caps = row.capabilities.as_ref().map(|c| &c.0);
            let (health, health_css) = health_badge(t, row.health.as_deref());
            let (private_label, private_css, _) =
                private_session_badge(t, row.private_existing_status.as_deref());
            MonitorHostView {
                id: row.id,
                name: row.logical_hostname.unwrap_or_else(|| short_id(row.id)),
                online: row.last_seen_at.is_some_and(|at| now - at < window),
                last_seen: fmt_opt_ts(row.last_seen_at),
                age: age(t, now, row.last_seen_at),
                health,
                health_css,
                agent_version: row.agent_version.unwrap_or_else(|| "—".into()),
                os: format!("{} {}", row.os, row.os_version),
                desktop: caps.map_or_else(|| "—".into(), desktop_label),
                backends: caps.map_or_else(Vec::new, |c| backend_inventory(t, c, matrix)),
                private_label,
                private_css,
                private_raw: row.private_existing_status.clone().unwrap_or_default(),
                private_existing: row
                    .private_existing_status
                    .unwrap_or_else(|| t.pe_no_heartbeat().to_owned()),
                live_sessions: row.live_sessions,
                privacy: row
                    .privacy
                    .0
                    .iter()
                    .map(|(state, n)| format!("{} ×{n}", privacy_label(t, Some(state))))
                    .collect::<Vec<_>>()
                    .join(", "),
                cert_alerts: row.cert_alerts,
            }
        })
        .collect())
}

/// Situação da matriz publicada no canal do CP, usada para comparar com a avaliação dos agentes.
async fn channel_matrix(
    state: &AppState,
    t: Lang,
) -> (Option<std::sync::Arc<Matrix>>, String, &'static str) {
    let Some(channel) = &state.channel else {
        return (None, t.mon_channel_unconfigured().into(), "muted");
    };
    match channel.matrix().await {
        Ok(Some((sha, matrix))) => (
            Some(matrix.clone()),
            t.mon_matrix_verified(matrix.entries.len(), &sha[..16]),
            "ok",
        ),
        Ok(None) => (None, t.mon_matrix_missing().into(), "warn"),
        Err(err) => (None, t.mon_matrix_rejected(err), "bad"),
    }
}

pub async fn monitoring(
    State(state): State<AppState>,
    session: ConsoleSession,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    let t = session.t();
    let (matrix, matrix_status, matrix_css) = channel_matrix(&state, t).await;
    let hosts = monitor_hosts(&state, t, matrix.as_deref()).await?;
    let mut inventory: HashMap<(String, String), i64> = HashMap::new();
    let mut versions: BTreeMap<String, i64> = BTreeMap::new();
    for host in &hosts {
        let backends = host
            .backends
            .iter()
            .map(|b| format!("{} → {}", b.label, b.agent_entry))
            .collect::<Vec<_>>()
            .join("; ");
        let combination = format!("{} · {} · {}", host.os, host.desktop, backends);
        *inventory
            .entry((combination, host.private_existing.clone()))
            .or_default() += 1;
        *versions.entry(host.agent_version.clone()).or_default() += 1;
    }
    let mut inventory: Vec<InventoryRow> = inventory
        .into_iter()
        .map(|((combination, private_existing), hosts)| InventoryRow {
            combination,
            private_existing,
            hosts,
        })
        .collect();
    inventory.sort_by(|a, b| {
        b.hosts
            .cmp(&a.hosts)
            .then(a.combination.cmp(&b.combination))
    });
    let mut versions: Vec<VersionRow> = versions
        .into_iter()
        .map(|(version, hosts)| VersionRow { version, hosts })
        .collect();
    versions.sort_by_key(|v| std::cmp::Reverse(v.hosts));
    let summary = MonitorSummary {
        total: hosts.len(),
        online: hosts.iter().filter(|h| h.online).count(),
        degraded: hosts.iter().filter(|h| h.health_css == "warn").count(),
        fail_closed: hosts.iter().filter(|h| h.health_css == "bad").count(),
        cert_alerts: hosts.iter().filter(|h| h.cert_alerts > 0).count(),
        divergent: hosts
            .iter()
            .filter(|h| h.backends.iter().any(|b| b.diverges))
            .count(),
    };
    let hosts_note = hosts_note(t, summary.total, summary.online);
    render(&MonitoringPage {
        layout: session.layout(Lang::nav_monitoring, "monitoring"),
        summary,
        hosts_note,
        matrix_status,
        matrix_css,
        hosts,
        inventory,
        versions,
    })
}

/// Fragmento atualizado pelo htmx: só metadados de saúde e privacidade, nunca conteúdo.
pub async fn monitoring_hosts(
    State(state): State<AppState>,
    session: ConsoleSession,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    let t = session.t();
    let (matrix, _, _) = channel_matrix(&state, t).await;
    render(&MonitoringRows {
        t,
        hosts: monitor_hosts(&state, t, matrix.as_deref()).await?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_state_matches_authorization_rule() {
        let a = "ab".repeat(32);
        let b = "cd".repeat(32);
        let t = Lang::PtBr;
        assert_eq!(cert_state(t, Some(&a), Some(&a)).css, "ok");
        assert_eq!(cert_state(t, Some(&b), Some(&a)).css, "bad");
        assert_eq!(cert_state(t, None, Some(&a)).css, "warn");
        assert_eq!(cert_state(t, None, None).css, "muted");
        assert!(
            cert_state(Lang::En, Some(&b), Some(&a))
                .detail
                .contains("ED-CERT-001")
        );
    }

    #[test]
    fn heartbeat_age_is_human_readable() {
        let now = OffsetDateTime::now_utc();
        let t = Lang::PtBr;
        assert_eq!(age(t, now, None), "nunca");
        assert_eq!(
            age(t, now, Some(now - time::Duration::seconds(12))),
            "há 12\u{a0}s"
        );
        assert_eq!(
            age(t, now, Some(now - time::Duration::minutes(3))),
            "há 3\u{a0}min"
        );
        assert_eq!(
            age(t, now, Some(now - time::Duration::hours(5))),
            "há 5\u{a0}h"
        );
        assert_eq!(
            age(t, now, Some(now - time::Duration::days(2))),
            "há 2\u{a0}d"
        );
        assert_eq!(age(Lang::En, now, None), "never");
        assert_eq!(
            age(Lang::En, now, Some(now - time::Duration::minutes(3))),
            "3\u{a0}min ago"
        );
    }

    #[test]
    fn fingerprint_groups_keep_the_copyable_format() {
        let hex = "0123456789abcdef".repeat(4);
        let groups = fingerprint_groups(Some(&hex));
        assert_eq!(groups.len(), 8);
        assert_eq!(groups[0], "01:23:45:67:");
        assert_eq!(groups[7], "89:AB:CD:EF");
        assert_eq!(groups.concat(), format_fingerprint(&hex));
        assert!(fingerprint_groups(None).is_empty());
    }

    #[test]
    fn gateway_options_keep_values_and_translate_labels() {
        let (transports, routes) = gateway_options(Lang::En);
        assert_eq!(transports[0], ("auto", "Automatic"));
        assert_eq!(routes[0], ("gateway_always", "Always through the gateway"));
        let (_, routes) = gateway_options(Lang::PtBr);
        assert_eq!(routes[1], ("external_only", "Somente fora da rede interna"));
    }
}
