use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use everydesk_core::policy::{PolicyDocument, PolicyProfile};
use everydesk_core::{CapabilityStatus, HostCapabilities};
use serde::Deserialize;
use sqlx::types::Json as SqlJson;
use time::OffsetDateTime;
use uuid::Uuid;

use super::auth::Empty;
use super::{
    ConsoleSession, CsrfForm, Lang, Layout, PageError, age, device_kind, device_status, fmt_hm,
    fmt_opt_ts, fmt_ts, health_badge, hosts_note, i18n, privacy_css, privacy_label,
    private_session_badge, reason_label, reason_parts, render, short_id, validation_message,
};
use crate::AppState;
use crate::api::admin::{CreateGrant, CreatedEnrollmentToken};
use crate::audit::display_ip;
use crate::auth::{ADMIN, STAFF};
use crate::model::{DeviceKind, GrantScope, SubjectType};

#[derive(Default)]
struct CountRow {
    code: String,
    label: String,
    css: &'static str,
    detail: String,
    count: i64,
}

/// Linhas de uma contagem e o total, que é o máximo das barras.
struct CountList {
    rows: Vec<CountRow>,
    total: i64,
}

impl CountList {
    fn new(rows: Vec<CountRow>) -> Self {
        let total = rows.iter().map(|row| row.count).sum();
        Self { rows, total }
    }
}

struct Propagation {
    samples: i64,
    p95: String,
    p95_ms: Option<i64>,
    max: String,
    over_target: i64,
    /// p95 acima da meta: o indicador ganha o destaque de alerta.
    over: bool,
}

/// Meta de propagação da revogação até o agente.
const REVOCATION_TARGET_MS: f64 = 5000.0;

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardPage {
    layout: Layout,
    updated_at: String,
    hosts_total: i64,
    hosts_online: i64,
    hosts_note: String,
    clients_total: i64,
    live_sessions: i64,
    sessions_note: String,
    privacy: CountList,
    denied: CountList,
    private_existing: CountList,
    versions: CountList,
    propagation: Propagation,
}

pub async fn dashboard(
    State(state): State<AppState>,
    session: ConsoleSession,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    let t = session.t();
    let (hosts_total, hosts_online, clients_total): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE kind = 'host'), \
                count(*) FILTER (WHERE kind = 'host' AND last_seen_at > now() - make_interval(secs => $1)), \
                count(*) FILTER (WHERE kind = 'client') \
         FROM devices WHERE status = 'active'",
    )
    .bind(f64::from(state.config.host_online_window_secs))
    .fetch_one(&state.db)
    .await?;
    let live_sessions: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM session_connections s WHERE ",
        live_session_sql!()
    ))
    .fetch_one(&state.db)
    .await?;
    let privacy: Vec<(Option<String>, i64)> = sqlx::query_as(concat!(
        "SELECT s.privacy_state, count(*) FROM session_connections s WHERE ",
        live_session_sql!(),
        " GROUP BY 1 ORDER BY 2 DESC"
    ))
    .fetch_all(&state.db)
    .await?;
    let denied: Vec<(Option<String>, i64)> = sqlx::query_as(
        "SELECT deny_reason_code, count(*) FROM session_connections \
         WHERE result = 'denied' AND started_at > now() - interval '24 hours' GROUP BY 1 ORDER BY 2 DESC",
    )
    .fetch_all(&state.db)
    .await?;
    let private_existing: Vec<(Option<String>, i64)> = sqlx::query_as(
        "SELECT private_existing_status, count(*) FROM devices \
         WHERE kind = 'host' AND status = 'active' GROUP BY 1 ORDER BY 2 DESC",
    )
    .fetch_all(&state.db)
    .await?;
    let versions: Vec<(Option<String>, i64)> = sqlx::query_as(
        "SELECT agent_version, count(*) FROM devices WHERE status = 'active' GROUP BY 1 ORDER BY 2 DESC",
    )
    .fetch_all(&state.db)
    .await?;
    let (samples, p95, max, over_target): (i64, Option<f64>, Option<i32>, i64) = sqlx::query_as(
        "SELECT count(*), percentile_cont(0.95) WITHIN GROUP (ORDER BY revocation_propagation_ms), \
                max(revocation_propagation_ms), count(*) FILTER (WHERE revocation_propagation_ms > 5000) \
         FROM session_connections \
         WHERE revocation_propagation_ms IS NOT NULL AND ended_at > now() - interval '24 hours'",
    )
    .fetch_one(&state.db)
    .await?;
    let in_state = |states: &[&str]| -> i64 {
        privacy
            .iter()
            .filter(|(state, _)| state.as_deref().is_some_and(|s| states.contains(&s)))
            .map(|(_, count)| count)
            .sum()
    };
    let sessions_note = t.sessions_split(
        in_state(&["PRIVATE_ACTIVE", "LOCKED_DISCONNECTED"]),
        in_state(&["SHARED_EXPLICIT"]),
    );
    let page = DashboardPage {
        layout: session.layout(Lang::nav_dashboard, "dashboard"),
        updated_at: fmt_hm(OffsetDateTime::now_utc()),
        hosts_total,
        hosts_online,
        hosts_note: hosts_note(t, hosts_total, hosts_online),
        clients_total,
        live_sessions,
        sessions_note,
        privacy: CountList::new(
            privacy
                .into_iter()
                .map(|(state, count)| CountRow {
                    label: privacy_label(t, state.as_deref()),
                    css: privacy_css(state.as_deref()),
                    count,
                    ..CountRow::default()
                })
                .collect(),
        ),
        denied: CountList::new(
            denied
                .into_iter()
                .map(|(code, count)| {
                    let (code, label) = reason_parts(t, code.as_deref());
                    CountRow {
                        code,
                        label,
                        count,
                        ..CountRow::default()
                    }
                })
                .collect(),
        ),
        private_existing: CountList::new(
            private_existing
                .into_iter()
                .map(|(status, count)| {
                    let (label, css, detail) = private_session_badge(t, status.as_deref());
                    CountRow {
                        code: status.unwrap_or_default(),
                        label: label.to_owned(),
                        css,
                        detail,
                        count,
                    }
                })
                .collect(),
        ),
        versions: CountList::new(
            versions
                .into_iter()
                .map(|(version, count)| CountRow {
                    label: version.unwrap_or_else(|| t.version_unknown().to_owned()),
                    count,
                    ..CountRow::default()
                })
                .collect(),
        ),
        propagation: Propagation {
            samples,
            p95: p95.map_or_else(|| "—".into(), |v| format!("{v:.0} ms")),
            p95_ms: p95.map(|v| v.round() as i64),
            max: max.map_or_else(|| "—".into(), |v| format!("{v} ms")),
            over_target,
            over: p95.is_some_and(|ms| ms > REVOCATION_TARGET_MS),
        },
    };
    render(&page)
}

#[derive(sqlx::FromRow)]
struct HostRow {
    id: Uuid,
    logical_hostname: Option<String>,
    os: String,
    os_version: String,
    agent_version: Option<String>,
    status: String,
    health: Option<String>,
    private_existing_status: Option<String>,
    last_seen_at: Option<OffsetDateTime>,
    live_sessions: i64,
}

struct HostView {
    id: Uuid,
    name: String,
    os: String,
    agent_version: String,
    active: bool,
    status: &'static str,
    status_css: &'static str,
    health: &'static str,
    health_css: &'static str,
    private_label: &'static str,
    private_css: &'static str,
    private_raw: String,
    last_seen: String,
    age: String,
    online: bool,
    live_sessions: i64,
}

#[derive(Template)]
#[template(path = "hosts.html")]
struct HostsPage {
    layout: Layout,
    summary: String,
    hosts: Vec<HostView>,
}

pub async fn hosts(
    State(state): State<AppState>,
    session: ConsoleSession,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    let t = session.t();
    let rows: Vec<HostRow> = sqlx::query_as(concat!(
        "SELECT d.id, d.logical_hostname, d.os, d.os_version, d.agent_version, d.status, d.health, \
                d.private_existing_status, d.last_seen_at, count(s.id) AS live_sessions \
         FROM devices d LEFT JOIN session_connections s ON s.host_device_id = d.id AND ",
        live_session_sql!(),
        " WHERE d.kind = 'host' GROUP BY d.id \
         ORDER BY d.status, d.logical_hostname NULLS LAST, d.enrolled_at"
    ))
    .fetch_all(&state.db)
    .await?;
    let window = time::Duration::seconds(i64::from(state.config.host_online_window_secs));
    let now = OffsetDateTime::now_utc();
    let hosts: Vec<HostView> = rows
        .into_iter()
        .map(|row| {
            let (status, status_css) = device_status(t, &row.status);
            let (health, health_css) = health_badge(t, row.health.as_deref());
            let (private_label, private_css, _) =
                private_session_badge(t, row.private_existing_status.as_deref());
            HostView {
                id: row.id,
                name: row.logical_hostname.unwrap_or_else(|| short_id(row.id)),
                os: format!("{} {}", row.os, row.os_version),
                agent_version: row.agent_version.unwrap_or_else(|| "—".into()),
                active: row.status == "active",
                status,
                status_css,
                health,
                health_css,
                private_label,
                private_css,
                private_raw: row.private_existing_status.unwrap_or_default(),
                last_seen: fmt_opt_ts(row.last_seen_at),
                age: age(t, now, row.last_seen_at),
                online: row.last_seen_at.is_some_and(|at| now - at < window),
                live_sessions: row.live_sessions,
            }
        })
        .collect();
    let online = hosts.iter().filter(|h| h.online).count();
    let live: i64 = hosts.iter().map(|h| h.live_sessions).sum();
    render(&HostsPage {
        layout: session.layout(Lang::nav_hosts, "hosts"),
        summary: t.hosts_summary(
            i64::try_from(hosts.len()).unwrap_or(i64::MAX),
            i64::try_from(online).unwrap_or(i64::MAX),
            live,
        ),
        hosts,
    })
}

struct StatusView {
    label: String,
    status: &'static str,
    css: &'static str,
    reason: String,
}

fn status_view(t: Lang, label: &str, status: CapabilityStatus) -> StatusView {
    let (text, css) = match status {
        CapabilityStatus::Supported => (t.cap_supported(), "ok"),
        CapabilityStatus::Partial { .. } => (t.cap_partial(), "warn"),
        CapabilityStatus::Unsupported { .. } => (t.cap_unsupported(), "bad"),
    };
    StatusView {
        label: label.to_owned(),
        status: text,
        css,
        reason: status
            .reason()
            .map(|reason| reason_label(t, Some(reason.code())))
            .unwrap_or_default(),
    }
}

struct BackendView {
    name: String,
    version: String,
    matrix_entry: String,
    curtain: String,
    modes: Vec<StatusView>,
    features: Vec<StatusView>,
}

struct CapabilitiesView {
    environment: Vec<(&'static str, String)>,
    backends: Vec<BackendView>,
    remediation: Vec<String>,
}

fn capabilities_view(t: Lang, caps: &HostCapabilities) -> CapabilitiesView {
    let env = &caps.environment;
    let component = |c: &Option<everydesk_core::environment::Component>| {
        c.as_ref().map_or_else(
            || "—".to_owned(),
            |c| format!("{} {}", c.name, c.version.as_deref().unwrap_or("")),
        )
    };
    CapabilitiesView {
        environment: vec![
            (
                t.env_distro(),
                format!("{} {}", env.distro_id, env.distro_version),
            ),
            (t.env_kernel(), env.kernel.clone()),
            (
                t.env_desktop(),
                env.desktop.clone().unwrap_or_else(|| "—".into()),
            ),
            (
                t.env_session(),
                env.session_type.clone().unwrap_or_else(|| "—".into()),
            ),
            (t.env_compositor(), component(&env.compositor)),
            (t.env_display_manager(), component(&env.display_manager)),
        ],
        backends: caps
            .backends
            .iter()
            .map(|b| BackendView {
                name: b.backend.as_str().to_owned(),
                version: b.version.clone().unwrap_or_else(|| "—".into()),
                matrix_entry: b.matrix_entry.clone().unwrap_or_else(|| "—".into()),
                curtain: b
                    .curtain_mechanism
                    .map_or_else(|| "—".into(), |m| format!("{m:?}")),
                modes: b
                    .modes
                    .iter()
                    .map(|(mode, status)| status_view(t, mode.as_str(), *status))
                    .collect(),
                features: b
                    .features
                    .iter()
                    .map(|(feature, status)| status_view(t, feature.as_str(), *status))
                    .collect(),
            })
            .collect(),
        remediation: caps
            .remediation
            .iter()
            .map(|r| t.remediation(r.code, &r.message))
            .collect(),
    }
}

#[derive(sqlx::FromRow)]
struct HostDetailRow {
    id: Uuid,
    logical_hostname: Option<String>,
    os: String,
    os_version: String,
    agent_version: Option<String>,
    status: String,
    health: Option<String>,
    last_seen_at: Option<OffsetDateTime>,
    enrolled_at: OffsetDateTime,
    policy_id: Option<Uuid>,
    gateway_id: Option<Uuid>,
    capabilities: Option<SqlJson<HostCapabilities>>,
}

#[derive(sqlx::FromRow)]
struct EndpointRow {
    local_id: String,
    backend: String,
    address: String,
    port: i32,
    cert_sha256: Option<String>,
    pinned_cert_sha256: Option<String>,
    allowed_modes: Vec<String>,
    audio_out_status: Option<String>,
    audio_in_status: Option<String>,
    private_existing_capability: Option<String>,
    curtain_mechanism: Option<String>,
    curtain_verified_at: Option<OffsetDateTime>,
    physical_seat: Option<String>,
    session_id: Option<String>,
    enabled: bool,
}

struct EndpointView {
    local_id: String,
    backend: String,
    target: String,
    mode: String,
    cert: String,
    cert_pinned: bool,
    audio: String,
    private_existing: String,
    curtain: String,
    seat: String,
    enabled: bool,
}

#[derive(sqlx::FromRow)]
struct LiveRow {
    id: Uuid,
    user_name: Option<String>,
    host_name: Option<String>,
    host_device_id: Uuid,
    client_kind: String,
    mode: Option<String>,
    privacy_state: Option<String>,
    started_at: OffsetDateTime,
    revoked_at: Option<OffsetDateTime>,
}

struct LiveView {
    id: Uuid,
    short: String,
    user: String,
    host: String,
    host_id: Uuid,
    client_kind: &'static str,
    mode: String,
    privacy: String,
    privacy_css: &'static str,
    started: String,
    revoking: bool,
}

fn client_kind_label(t: Lang, kind: &str) -> &'static str {
    match kind {
        "everydesk" => "EveryDesk",
        "mstsc" => "mstsc",
        "windows_app" => "Windows App",
        "other" => t.client_other(),
        _ => t.unknown(),
    }
}

fn live_view(t: Lang, row: LiveRow) -> LiveView {
    LiveView {
        id: row.id,
        short: short_id(row.id),
        user: row.user_name.unwrap_or_else(|| "—".into()),
        host: row
            .host_name
            .unwrap_or_else(|| short_id(row.host_device_id)),
        host_id: row.host_device_id,
        client_kind: client_kind_label(t, &row.client_kind),
        mode: row.mode.unwrap_or_else(|| "—".into()),
        privacy: privacy_label(t, row.privacy_state.as_deref()),
        privacy_css: privacy_css(row.privacy_state.as_deref()),
        started: fmt_ts(row.started_at),
        revoking: row.revoked_at.is_some(),
    }
}

macro_rules! live_rows_sql {
    () => {
        "SELECT s.id, u.display_name AS user_name, h.logical_hostname AS host_name, \
            s.host_device_id, s.client_kind, s.mode, s.privacy_state, s.started_at, s.revoked_at \
         FROM session_connections s \
         LEFT JOIN users u ON u.id = s.user_id \
         JOIN devices h ON h.id = s.host_device_id"
    };
}

#[derive(sqlx::FromRow)]
struct GrantRow {
    id: Uuid,
    subject_type: String,
    subject_label: Option<String>,
    scopes: Vec<String>,
    valid_until: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
}

struct GrantView {
    id: Uuid,
    subject_type: &'static str,
    subject: String,
    scopes: String,
    valid_until: String,
    created: String,
}

fn subject_type_label(t: Lang, subject_type: &str) -> &'static str {
    match subject_type {
        "user" => t.subject_user(),
        "group" => t.subject_group(),
        "device" => t.subject_device(),
        _ => t.unknown(),
    }
}

struct OptionView {
    id: String,
    label: String,
    selected: bool,
}

#[derive(Template)]
#[template(path = "host_detail.html")]
struct HostDetailPage {
    layout: Layout,
    id: Uuid,
    name: String,
    os: String,
    agent_version: String,
    status: &'static str,
    status_css: &'static str,
    is_active: bool,
    health: &'static str,
    health_css: &'static str,
    last_seen: String,
    enrolled: String,
    caps: Option<CapabilitiesView>,
    endpoints: Vec<EndpointView>,
    sessions: Vec<LiveView>,
    grants: Vec<GrantView>,
    users: Vec<OptionView>,
    policies: Vec<OptionView>,
    gateways: Vec<OptionView>,
    scopes: Vec<&'static str>,
}

pub async fn host_detail(
    State(state): State<AppState>,
    session: ConsoleSession,
    Path(id): Path<Uuid>,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    let t = session.t();
    let host: HostDetailRow = sqlx::query_as(
        "SELECT id, logical_hostname, os, os_version, agent_version, status, health, last_seen_at, \
                enrolled_at, policy_id, gateway_id, capabilities \
         FROM devices WHERE id = $1 AND kind = 'host'",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| PageError::new(StatusCode::NOT_FOUND, Lang::err_host_not_found))?;
    let endpoints: Vec<EndpointRow> = sqlx::query_as(
        "SELECT local_id, backend, address, port, cert_sha256, pinned_cert_sha256, allowed_modes, audio_out_status, audio_in_status, \
                private_existing_capability, curtain_mechanism, curtain_verified_at, physical_seat, session_id, enabled \
         FROM host_endpoints WHERE device_id = $1 ORDER BY port, local_id",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let sessions: Vec<LiveRow> = sqlx::query_as(concat!(
        live_rows_sql!(),
        " WHERE s.host_device_id = $1 AND ",
        live_session_sql!(),
        " ORDER BY s.started_at DESC"
    ))
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let grants: Vec<GrantRow> = sqlx::query_as(
        "SELECT g.id, g.subject_type, \
                COALESCE(u.display_name, gr.name, d.logical_hostname, g.subject_id::text) AS subject_label, \
                g.scopes, g.valid_until, g.created_at \
         FROM access_grants g \
         LEFT JOIN users u ON g.subject_type = 'user' AND u.id = g.subject_id \
         LEFT JOIN groups gr ON g.subject_type = 'group' AND gr.id = g.subject_id \
         LEFT JOIN devices d ON g.subject_type = 'device' AND d.id = g.subject_id \
         WHERE g.host_device_id = $1 AND g.revoked_at IS NULL \
           AND (g.valid_until IS NULL OR g.valid_until > now()) \
         ORDER BY g.created_at",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let users: Vec<(Uuid, Option<String>)> =
        sqlx::query_as("SELECT id, display_name FROM users WHERE status = 'active' ORDER BY display_name LIMIT 1000")
            .fetch_all(&state.db)
            .await?;
    let policies: Vec<(Uuid, String, bool)> =
        sqlx::query_as("SELECT id, name, is_default FROM policies ORDER BY name")
            .fetch_all(&state.db)
            .await?;
    let gateways: Vec<(Uuid, String, String, i32)> =
        sqlx::query_as("SELECT id, name, host, port FROM gateways ORDER BY name LIMIT 500")
            .fetch_all(&state.db)
            .await?;
    let name = host.logical_hostname.unwrap_or_else(|| short_id(host.id));
    let (status, status_css) = device_status(t, &host.status);
    let (health, health_css) = health_badge(t, host.health.as_deref());
    let page = HostDetailPage {
        layout: session
            .layout(Lang::nav_hosts, "hosts")
            .titled(name.clone()),
        id: host.id,
        name,
        os: format!("{} {}", host.os, host.os_version),
        agent_version: host.agent_version.unwrap_or_else(|| "—".into()),
        status,
        status_css,
        is_active: host.status == "active",
        health,
        health_css,
        last_seen: fmt_opt_ts(host.last_seen_at),
        enrolled: fmt_ts(host.enrolled_at),
        caps: host
            .capabilities
            .as_ref()
            .map(|caps| capabilities_view(t, &caps.0)),
        endpoints: endpoints
            .into_iter()
            .map(|ep| EndpointView {
                local_id: ep.local_id,
                backend: ep.backend,
                target: format!("{}:{}", ep.address, ep.port),
                mode: ep.allowed_modes.join(", "),
                cert_pinned: ep.cert_sha256.is_none() || ep.cert_sha256 == ep.pinned_cert_sha256,
                cert: ep
                    .cert_sha256
                    .map_or_else(|| "—".into(), |c| format!("{}…", &c[..c.len().min(16)])),
                audio: t.ep_audio(
                    ep.audio_out_status.as_deref().unwrap_or("—"),
                    ep.audio_in_status.as_deref().unwrap_or("—"),
                ),
                private_existing: ep.private_existing_capability.unwrap_or_else(|| "—".into()),
                curtain: t.ep_curtain(
                    ep.curtain_mechanism.as_deref().unwrap_or("—"),
                    fmt_opt_ts(ep.curtain_verified_at),
                ),
                seat: t.ep_seat(
                    ep.physical_seat.as_deref().unwrap_or("—"),
                    ep.session_id.as_deref().unwrap_or("—"),
                ),
                enabled: ep.enabled,
            })
            .collect(),
        sessions: sessions.into_iter().map(|row| live_view(t, row)).collect(),
        grants: grants
            .into_iter()
            .map(|g| GrantView {
                id: g.id,
                subject_type: subject_type_label(t, &g.subject_type),
                subject: g.subject_label.unwrap_or_default(),
                scopes: g.scopes.join(", "),
                valid_until: fmt_opt_ts(g.valid_until),
                created: fmt_ts(g.created_at),
            })
            .collect(),
        users: users
            .into_iter()
            .map(|(id, name)| OptionView {
                id: id.to_string(),
                label: name.unwrap_or_else(|| id.to_string()),
                selected: false,
            })
            .collect(),
        policies: policies
            .into_iter()
            .map(|(pid, name, is_default)| OptionView {
                id: pid.to_string(),
                label: if is_default {
                    t.policy_default_option(name)
                } else {
                    name
                },
                selected: host.policy_id == Some(pid),
            })
            .collect(),
        gateways: gateways
            .into_iter()
            .map(|(gid, name, gw_host, port)| OptionView {
                id: gid.to_string(),
                label: format!("{name} ({gw_host}:{port})"),
                selected: host.gateway_id == Some(gid),
            })
            .collect(),
        scopes: GrantScope::ALL
            .iter()
            .filter(|scope| **scope != GrantScope::HostMicrophone)
            .map(|scope| scope.as_str())
            .collect(),
    };
    render(&page)
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

fn parse_uuid(
    value: Option<String>,
    invalid: fn(Lang) -> &'static str,
) -> Result<Option<Uuid>, PageError> {
    non_empty(value)
        .map(|v| {
            v.parse::<Uuid>()
                .map_err(|_| PageError::new(StatusCode::UNPROCESSABLE_ENTITY, invalid))
        })
        .transpose()
}

#[derive(Debug, Deserialize)]
pub struct GrantForm {
    subject_type: SubjectType,
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    group_name: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    scopes: Vec<GrantScope>,
    #[serde(default)]
    valid_days: Option<String>,
}

pub async fn grant_create(
    State(state): State<AppState>,
    Path(host_id): Path<Uuid>,
    CsrfForm { session, form }: CsrfForm<GrantForm>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    let valid_until = match non_empty(form.valid_days) {
        None => None,
        Some(days) => {
            let days: i64 = days
                .parse()
                .ok()
                .filter(|d| (1..=3650).contains(d))
                .ok_or_else(|| {
                    PageError::new(StatusCode::UNPROCESSABLE_ENTITY, Lang::err_valid_days)
                })?;
            Some(OffsetDateTime::now_utc() + time::Duration::days(days))
        }
    };
    let (subject_id, group_name) = match form.subject_type {
        SubjectType::User => (parse_uuid(form.user_id, Lang::err_invalid_user)?, None),
        SubjectType::Device => (parse_uuid(form.device_id, Lang::err_invalid_device)?, None),
        SubjectType::Group => (None, non_empty(form.group_name)),
    };
    crate::api::admin::create_grant_record(
        &state,
        session.user_id,
        CreateGrant {
            subject_type: form.subject_type,
            subject_id,
            group_name,
            host_device_id: host_id,
            scopes: form.scopes,
            valid_until,
        },
    )
    .await?;
    Ok(Redirect::to(&format!("/console/hosts/{host_id}")).into_response())
}

pub async fn grant_revoke(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    CsrfForm { session, .. }: CsrfForm<Empty>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    let host: Option<Uuid> =
        sqlx::query_scalar("SELECT host_device_id FROM access_grants WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await?;
    crate::api::admin::revoke_grant_by_id(&state, id, session.user_id).await?;
    let target = host.map_or_else(
        || "/console/hosts".to_owned(),
        |h| format!("/console/hosts/{h}"),
    );
    Ok(Redirect::to(&target).into_response())
}

#[derive(Debug, Deserialize)]
pub struct HostPolicyForm {
    #[serde(default)]
    policy_id: Option<String>,
}

pub async fn host_policy(
    State(state): State<AppState>,
    Path(host_id): Path<Uuid>,
    CsrfForm { session, form }: CsrfForm<HostPolicyForm>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    let policy_id = parse_uuid(form.policy_id, Lang::err_invalid_policy)?;
    crate::api::admin::assign_policy_to_device(&state, host_id, policy_id, session.user_id).await?;
    Ok(Redirect::to(&format!("/console/hosts/{host_id}")).into_response())
}

#[derive(Template)]
#[template(path = "sessions.html")]
struct SessionsPage {
    layout: Layout,
    rows: Vec<LiveView>,
    csrf_token: String,
}

#[derive(Template)]
#[template(path = "sessions_rows.html")]
struct SessionRows {
    t: Lang,
    rows: Vec<LiveView>,
    csrf_token: String,
}

async fn live_rows(state: &AppState, t: Lang) -> Result<Vec<LiveView>, PageError> {
    let rows: Vec<LiveRow> = sqlx::query_as(concat!(
        live_rows_sql!(),
        " WHERE ",
        live_session_sql!(),
        " ORDER BY s.started_at DESC LIMIT 500"
    ))
    .fetch_all(&state.db)
    .await?;
    Ok(rows.into_iter().map(|row| live_view(t, row)).collect())
}

pub async fn sessions(
    State(state): State<AppState>,
    session: ConsoleSession,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    let rows = live_rows(&state, session.t()).await?;
    render(&SessionsPage {
        layout: session.layout(Lang::title_sessions, "sessions"),
        rows,
        csrf_token: session.csrf_token.clone(),
    })
}

/// Fragmento atualizado pelo htmx a cada poucos segundos (apenas metadados, nunca conteúdo).
pub async fn sessions_live(
    State(state): State<AppState>,
    session: ConsoleSession,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    render(&SessionRows {
        t: session.t(),
        rows: live_rows(&state, session.t()).await?,
        csrf_token: session.csrf_token.clone(),
    })
}

pub async fn session_revoke(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    CsrfForm { session, .. }: CsrfForm<Empty>,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    crate::api::sessions::revoke_session(&state, id, Some(session.user_id), "admin", None).await?;
    Ok(Redirect::to("/console/sessions").into_response())
}

fn profile_label(t: Lang, profile: &str) -> String {
    match profile {
        "corporate" => t.profile_corporate().to_owned(),
        "personal" => t.profile_personal().to_owned(),
        other => other.to_owned(),
    }
}

#[derive(sqlx::FromRow)]
struct PolicyListRow {
    id: Uuid,
    name: String,
    profile: String,
    version: i32,
    is_default: bool,
    signed_at: OffsetDateTime,
    hosts: i64,
}

struct PolicyListView {
    id: Uuid,
    name: String,
    profile: String,
    version: i32,
    is_default: bool,
    signed_at: String,
    hosts: i64,
}

#[derive(Template)]
#[template(path = "policies.html")]
struct PoliciesPage {
    layout: Layout,
    policies: Vec<PolicyListView>,
}

pub async fn policies(
    State(state): State<AppState>,
    session: ConsoleSession,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    let t = session.t();
    let rows: Vec<PolicyListRow> = sqlx::query_as(
        "SELECT p.id, p.name, p.profile, p.version, p.is_default, p.signed_at, \
                (SELECT count(*) FROM devices d WHERE d.kind = 'host' AND d.status = 'active' \
                    AND (d.policy_id = p.id OR (d.policy_id IS NULL AND p.is_default))) AS hosts \
         FROM policies p ORDER BY p.name",
    )
    .fetch_all(&state.db)
    .await?;
    let policies = rows
        .into_iter()
        .map(|row| PolicyListView {
            id: row.id,
            name: row.name,
            profile: profile_label(t, &row.profile),
            version: row.version,
            is_default: row.is_default,
            signed_at: fmt_ts(row.signed_at),
            hosts: row.hosts,
        })
        .collect();
    render(&PoliciesPage {
        layout: session.layout(Lang::nav_policies, "policies"),
        policies,
    })
}

#[derive(Template)]
#[template(path = "policy_new.html")]
struct PolicyNewPage {
    layout: Layout,
    name: String,
    personal: bool,
    error: Option<String>,
}

pub async fn policy_new(session: ConsoleSession) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    render(&PolicyNewPage {
        layout: session.layout(Lang::pol_new_title, "policies"),
        name: String::new(),
        personal: false,
        error: None,
    })
}

#[derive(Debug, Deserialize)]
pub struct NewPolicyForm {
    name: String,
    profile: PolicyProfile,
}

pub async fn policy_create(
    State(state): State<AppState>,
    CsrfForm { session, form }: CsrfForm<NewPolicyForm>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    let result = crate::policy::save_version(
        &state,
        Uuid::new_v4(),
        Some(form.name.trim()),
        PolicyDocument::defaults(form.profile),
        session.user_id,
    )
    .await;
    match result {
        Ok(saved) => Ok(Redirect::to(&format!("/console/policies/{}", saved.id)).into_response()),
        Err(err) => {
            let page = PolicyNewPage {
                layout: session.layout(Lang::pol_new_title, "policies"),
                error: Some(validation_message(session.t(), err)?),
                personal: form.profile == PolicyProfile::Personal,
                name: form.name,
            };
            Ok((StatusCode::UNPROCESSABLE_ENTITY, render(&page)?).into_response())
        }
    }
}

struct VersionView {
    version: i32,
    created: String,
    author: String,
}

#[derive(Template)]
#[template(path = "policy_edit.html")]
struct PolicyEditPage {
    layout: Layout,
    id: Uuid,
    name: String,
    profile: String,
    version: i32,
    is_default: bool,
    document: String,
    error: Option<String>,
    saved: Option<i32>,
    versions: Vec<VersionView>,
}

#[derive(Debug, Deserialize)]
pub struct PolicyEditQuery {
    saved: Option<i32>,
}

async fn policy_page(
    state: &AppState,
    session: &ConsoleSession,
    id: Uuid,
    override_document: Option<String>,
    error: Option<String>,
    saved: Option<i32>,
) -> Result<PolicyEditPage, PageError> {
    let t = session.t();
    let row: crate::policy::PolicyRow = sqlx::query_as(concat!(
        "SELECT ",
        policy_columns_sql!(),
        " FROM policies WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| PageError::new(StatusCode::NOT_FOUND, Lang::err_policy_not_found))?;
    let versions: Vec<(i32, OffsetDateTime, Option<String>)> = sqlx::query_as(
        "SELECT pv.version, pv.created_at, u.display_name FROM policy_versions pv \
         LEFT JOIN users u ON u.id = pv.created_by WHERE pv.policy_id = $1 ORDER BY pv.version DESC LIMIT 20",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let document = match override_document {
        Some(text) => text,
        None => serde_json::to_string_pretty(&row.document.0)
            .map_err(|err| PageError::from(crate::error::ApiError::Internal(err.into())))?,
    };
    Ok(PolicyEditPage {
        layout: session
            .layout(Lang::nav_policies, "policies")
            .titled(row.name.clone()),
        id: row.id,
        name: row.name,
        profile: profile_label(t, &row.profile),
        version: row.version,
        is_default: row.is_default,
        document,
        error,
        saved,
        versions: versions
            .into_iter()
            .map(|(version, created_at, author)| VersionView {
                version,
                created: fmt_ts(created_at),
                author: author.unwrap_or_else(|| t.author_system().to_owned()),
            })
            .collect(),
    })
}

pub async fn policy_edit(
    State(state): State<AppState>,
    session: ConsoleSession,
    Path(id): Path<Uuid>,
    Query(query): Query<PolicyEditQuery>,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    render(&policy_page(&state, &session, id, None, None, query.saved).await?)
}

#[derive(Debug, Deserialize)]
pub struct PolicyForm {
    document: String,
}

pub async fn policy_save(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    CsrfForm { session, form }: CsrfForm<PolicyForm>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    let t = session.t();
    let parsed = serde_json::from_str::<serde_json::Value>(&form.document)
        .map_err(|err| t.err_invalid_json(err))
        .and_then(|value| {
            crate::policy::parse_document(value)
                .map_err(|err| i18n::api_message(t, &err.to_string()).into_owned())
        });
    let doc = match parsed {
        Ok(doc) => doc,
        Err(message) => {
            let page = policy_page(
                &state,
                &session,
                id,
                Some(form.document),
                Some(message),
                None,
            )
            .await?;
            return Ok((StatusCode::UNPROCESSABLE_ENTITY, render(&page)?).into_response());
        }
    };
    let saved = crate::policy::save_version(&state, id, None, doc, session.user_id).await?;
    Ok(Redirect::to(&format!("/console/policies/{id}?saved={}", saved.version)).into_response())
}

pub async fn policy_default(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    CsrfForm { session, .. }: CsrfForm<Empty>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    let mut tx = state.db.begin().await?;
    // Dois comandos porque o índice único parcial é verificado linha a linha.
    sqlx::query("UPDATE policies SET is_default = false WHERE is_default AND id <> $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let version: Option<i32> =
        sqlx::query_scalar("UPDATE policies SET is_default = true WHERE id = $1 RETURNING version")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let version =
        version.ok_or_else(|| PageError::new(StatusCode::NOT_FOUND, Lang::err_policy_not_found))?;
    crate::audit::record(
        &mut *tx,
        &session.actor(),
        "policy.default_changed",
        Some(&format!("policy:{id}")),
        serde_json::json!({}),
        None,
    )
    .await?;
    tx.commit().await?;
    crate::policy::notify_change(&state, id, version, true).await?;
    Ok(Redirect::to("/console/policies").into_response())
}

#[derive(sqlx::FromRow)]
struct DeviceRow {
    id: Uuid,
    kind: String,
    logical_hostname: Option<String>,
    label: Option<String>,
    os: String,
    os_version: String,
    status: String,
    agent_version: Option<String>,
    enrolled_at: OffsetDateTime,
    last_seen_at: Option<OffsetDateTime>,
    owner: Option<String>,
}

struct DeviceView {
    id: Uuid,
    short: String,
    kind: &'static str,
    name: String,
    os: String,
    status: &'static str,
    status_css: &'static str,
    is_active: bool,
    agent_version: String,
    enrolled: String,
    last_seen: String,
    owner: String,
    is_host: bool,
}

#[derive(sqlx::FromRow)]
struct TokenRow {
    id: Uuid,
    kind: String,
    created_at: OffsetDateTime,
    expires_at: Option<OffsetDateTime>,
    used_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
    owner: Option<String>,
    label: Option<String>,
}

struct TokenView {
    id: Uuid,
    short: String,
    kind: &'static str,
    label: String,
    owner: String,
    created: String,
    expires: String,
    state: &'static str,
    state_css: &'static str,
    revocable: bool,
}

struct CreatedTokenView {
    token: String,
    kind: &'static str,
    /// Ausente quando o token não expira.
    expires: Option<String>,
}

#[derive(Template)]
#[template(path = "devices.html")]
struct DevicesPage {
    layout: Layout,
    devices: Vec<DeviceView>,
    tokens: Vec<TokenView>,
    created: Option<CreatedTokenView>,
}

async fn devices_page(
    state: &AppState,
    session: &ConsoleSession,
    created: Option<CreatedEnrollmentToken>,
) -> Result<DevicesPage, PageError> {
    let t = session.t();
    let devices: Vec<DeviceRow> = sqlx::query_as(
        "SELECT d.id, d.kind, d.logical_hostname, d.label, d.os, d.os_version, d.status, d.agent_version, \
                d.enrolled_at, d.last_seen_at, u.display_name AS owner \
         FROM devices d LEFT JOIN users u ON u.id = d.owner_user_id \
         ORDER BY d.status, d.kind, d.enrolled_at DESC LIMIT 1000",
    )
    .fetch_all(&state.db)
    .await?;
    let tokens: Vec<TokenRow> = sqlx::query_as(
        "SELECT t.id, t.kind, t.created_at, t.expires_at, t.used_at, t.revoked_at, t.label, \
                u.display_name AS owner \
         FROM enrollment_tokens t LEFT JOIN users u ON u.id = t.owner_user_id \
         ORDER BY t.created_at DESC LIMIT 100",
    )
    .fetch_all(&state.db)
    .await?;
    let now = OffsetDateTime::now_utc();
    Ok(DevicesPage {
        layout: session.layout(Lang::nav_devices, "devices"),
        devices: devices
            .into_iter()
            .map(|d| {
                let (status, status_css) = device_status(t, &d.status);
                DeviceView {
                    id: d.id,
                    short: short_id(d.id),
                    is_host: d.kind == DeviceKind::Host.as_str(),
                    kind: device_kind(t, &d.kind),
                    name: match (d.label, d.logical_hostname) {
                        (Some(label), Some(host)) => format!("{label} ({host})"),
                        (Some(name), None) | (None, Some(name)) => name,
                        (None, None) => "—".into(),
                    },
                    os: format!("{} {}", d.os, d.os_version),
                    status,
                    status_css,
                    is_active: d.status == "active",
                    agent_version: d.agent_version.unwrap_or_else(|| "—".into()),
                    enrolled: fmt_ts(d.enrolled_at),
                    last_seen: fmt_opt_ts(d.last_seen_at),
                    owner: d.owner.unwrap_or_else(|| "—".into()),
                }
            })
            .collect(),
        tokens: tokens
            .into_iter()
            .map(|token| {
                let (state, state_css) = if token.revoked_at.is_some() {
                    (t.status_revoked(), "muted")
                } else if token.used_at.is_some() {
                    (t.token_used(), "info")
                } else if token.expires_at.is_some_and(|at| at <= now) {
                    (t.token_expired(), "muted")
                } else {
                    (t.token_available(), "ok")
                };
                TokenView {
                    id: token.id,
                    short: short_id(token.id),
                    kind: device_kind(t, &token.kind),
                    label: token.label.unwrap_or_else(|| "—".into()),
                    owner: token.owner.unwrap_or_else(|| "—".into()),
                    created: fmt_ts(token.created_at),
                    expires: token
                        .expires_at
                        .map_or_else(|| t.token_no_expiry().to_owned(), fmt_ts),
                    revocable: state_css == "ok",
                    state,
                    state_css,
                }
            })
            .collect(),
        created: created.map(|c| CreatedTokenView {
            token: c.token,
            kind: device_kind(t, c.kind.as_str()),
            expires: c.expires_at.map(fmt_ts),
        }),
    })
}

pub async fn devices(
    State(state): State<AppState>,
    session: ConsoleSession,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    render(&devices_page(&state, &session, None).await?)
}

#[derive(Template)]
#[template(path = "token_new.html")]
struct TokenNewPage {
    layout: Layout,
    users: Vec<OptionView>,
}

pub async fn token_new(
    State(state): State<AppState>,
    session: ConsoleSession,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    let users: Vec<(Uuid, Option<String>)> =
        sqlx::query_as("SELECT id, display_name FROM users WHERE status = 'active' ORDER BY display_name LIMIT 1000")
            .fetch_all(&state.db)
            .await?;
    render(&TokenNewPage {
        layout: session.layout(Lang::dev_new_token_title, "devices"),
        users: users
            .into_iter()
            .map(|(id, name)| OptionView {
                id: id.to_string(),
                label: name.unwrap_or_else(|| id.to_string()),
                selected: false,
            })
            .collect(),
    })
}

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    kind: DeviceKind,
    #[serde(default)]
    owner_user_id: Option<String>,
    #[serde(default)]
    valid_hours: Option<String>,
    #[serde(default)]
    label: Option<String>,
}

pub async fn token_create(
    State(state): State<AppState>,
    CsrfForm { session, form }: CsrfForm<TokenForm>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    let owner = parse_uuid(form.owner_user_id, Lang::err_invalid_owner)?;
    let hours = match non_empty(form.valid_hours) {
        None => None,
        Some(text) => Some(text.parse().map_err(|_| {
            PageError::new(StatusCode::UNPROCESSABLE_ENTITY, Lang::err_valid_hours)
        })?),
    };
    let label = non_empty(form.label);
    let created = crate::api::admin::issue_enrollment_token(
        &state,
        session.user_id,
        form.kind,
        owner,
        hours,
        label.as_deref(),
    )
    .await?;
    // O token em claro aparece só nesta resposta (sem cache) e nunca vai para log.
    let page = devices_page(&state, &session, Some(created)).await?;
    Ok((StatusCode::CREATED, render(&page)?).into_response())
}

pub async fn token_revoke(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    CsrfForm { session, .. }: CsrfForm<Empty>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    let revoked = sqlx::query(
        "UPDATE enrollment_tokens SET revoked_at = now() WHERE id = $1 AND used_at IS NULL AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(&state.db)
    .await?;
    if revoked.rows_affected() > 0 {
        crate::audit::record(
            &state.db,
            &session.actor(),
            "enrollment_token.revoked",
            Some(&format!("enrollment_token:{id}")),
            serde_json::json!({}),
            None,
        )
        .await?;
    }
    Ok(Redirect::to("/console/devices").into_response())
}

pub async fn device_revoke(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    CsrfForm { session, .. }: CsrfForm<Empty>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    crate::api::admin::revoke_device_by_id(&state, id, session.user_id).await?;
    Ok(Redirect::to("/console/devices").into_response())
}

#[derive(sqlx::FromRow)]
struct UserRow {
    id: Uuid,
    display_name: Option<String>,
    status: String,
    mfa_assurance: Option<String>,
    created_at: OffsetDateTime,
    devices: i64,
}

struct UserView {
    id: Uuid,
    name: String,
    status: &'static str,
    status_css: &'static str,
    status_raw: String,
    mfa: String,
    created: String,
    devices: i64,
    is_self: bool,
}

fn user_status(t: Lang, status: &str) -> (&'static str, &'static str) {
    match status {
        "active" => (t.status_active(), "ok"),
        "disabled" => (t.status_disabled(), "warn"),
        "anonymized" => (t.status_anonymized(), "muted"),
        _ => (t.unknown(), "muted"),
    }
}

#[derive(Template)]
#[template(path = "users.html")]
struct UsersPage {
    layout: Layout,
    users: Vec<UserView>,
}

pub async fn users(
    State(state): State<AppState>,
    session: ConsoleSession,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    let t = session.t();
    let rows: Vec<UserRow> = sqlx::query_as(
        "SELECT u.id, u.display_name, u.status, u.mfa_assurance, u.created_at, \
                (SELECT count(*) FROM devices d WHERE d.owner_user_id = u.id AND d.status = 'active') AS devices \
         FROM users u ORDER BY u.created_at DESC LIMIT 1000",
    )
    .fetch_all(&state.db)
    .await?;
    let users = rows
        .into_iter()
        .map(|row| {
            let (status, status_css) = user_status(t, &row.status);
            UserView {
                id: row.id,
                name: row.display_name.unwrap_or_else(|| "—".into()),
                status,
                status_css,
                status_raw: row.status,
                mfa: row.mfa_assurance.unwrap_or_else(|| "—".into()),
                created: fmt_ts(row.created_at),
                devices: row.devices,
                is_self: row.id == session.user_id,
            }
        })
        .collect();
    render(&UsersPage {
        layout: session.layout(Lang::nav_users, "users"),
        users,
    })
}

#[derive(Debug, Deserialize)]
pub struct AnonymizeForm {
    #[serde(default)]
    confirm: Option<String>,
}

pub async fn user_anonymize(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    CsrfForm { session, form }: CsrfForm<AnonymizeForm>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    if form.confirm.as_deref() != Some("sim") {
        return Err(PageError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            Lang::err_anonymize_confirm,
        ));
    }
    crate::api::admin::anonymize(&state, id, session.user_id).await?;
    Ok(Redirect::to("/console/users").into_response())
}

pub async fn user_disable(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    CsrfForm { session, .. }: CsrfForm<Empty>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    crate::api::admin::disable_user(&state, id, session.user_id).await?;
    Ok(Redirect::to("/console/users").into_response())
}

pub async fn user_enable(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    CsrfForm { session, .. }: CsrfForm<Empty>,
) -> Result<Response, PageError> {
    session.require(ADMIN)?;
    crate::api::admin::enable_user(&state, id, session.user_id).await?;
    Ok(Redirect::to("/console/users").into_response())
}

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    before: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct EventRow {
    id: i64,
    ts: OffsetDateTime,
    actor: String,
    #[sqlx(rename = "type")]
    kind: String,
    target: Option<String>,
    data: SqlJson<serde_json::Value>,
    source_ip: Option<ipnet::IpNet>,
}

struct EventView {
    ts: String,
    actor: String,
    kind: String,
    target: String,
    data: String,
    source_ip: String,
}

#[derive(Template)]
#[template(path = "audit.html")]
struct AuditPage {
    layout: Layout,
    events: Vec<EventView>,
    filter_kind: String,
    filter_actor: String,
    filter_target: String,
    next_before: Option<i64>,
}

const AUDIT_PAGE_SIZE: i64 = 100;

pub async fn audit(
    State(state): State<AppState>,
    session: ConsoleSession,
    Query(query): Query<AuditQuery>,
) -> Result<Response, PageError> {
    session.require(STAFF)?;
    let kind = non_empty(query.kind);
    let actor = non_empty(query.actor);
    let target = non_empty(query.target);
    let rows: Vec<EventRow> = sqlx::query_as(
        "SELECT id, ts, actor, type, target, data, source_ip FROM events \
         WHERE ($1::text IS NULL OR starts_with(type, $1)) \
           AND ($2::text IS NULL OR actor = $2) \
           AND ($3::text IS NULL OR target = $3) \
           AND ($4::bigint IS NULL OR id < $4) \
         ORDER BY id DESC LIMIT $5",
    )
    .bind(&kind)
    .bind(&actor)
    .bind(&target)
    .bind(query.before)
    .bind(AUDIT_PAGE_SIZE)
    .fetch_all(&state.db)
    .await?;
    let next_before = (rows.len() as i64 == AUDIT_PAGE_SIZE)
        .then(|| rows.last().map(|row| row.id))
        .flatten();
    let events = rows
        .into_iter()
        .map(|row| EventView {
            ts: fmt_ts(row.ts),
            actor: row.actor,
            kind: row.kind,
            target: row.target.unwrap_or_default(),
            data: row.data.0.to_string(),
            source_ip: display_ip(row.source_ip),
        })
        .collect();
    render(&AuditPage {
        layout: session.layout(Lang::nav_audit, "audit"),
        events,
        filter_kind: kind.unwrap_or_default(),
        filter_actor: actor.unwrap_or_default(),
        filter_target: target.unwrap_or_default(),
        next_before,
    })
}
