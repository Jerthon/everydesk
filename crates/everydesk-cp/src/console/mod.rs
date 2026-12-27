//! Console administrativo SSR (askama + htmx): CSRF em todo formulário, CSP restritiva, cookies
//! `Secure; HttpOnly; SameSite=Strict` e MFA obrigatório para papéis administrativos.

mod auth;
mod i18n;
mod infra;
#[cfg(test)]
mod page_tests;
mod pages;
mod prefs;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum_extra::extract::cookie::CookieJar;
use everydesk_core::{PrivacyState, ReasonCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use time::macros::format_description;
use uuid::Uuid;

pub use self::auth::create_session;
pub use self::i18n::Lang;
pub use self::prefs::{LANG_COOKIE, Prefs, THEME_COOKIE, Theme};
use crate::AppState;
use crate::auth::{Role, require_role};
use crate::error::ApiError;
use crate::keys::sha256;

/// Prefixo `__Host-`: o navegador só aceita o cookie com `Secure`, `Path=/` e sem `Domain`.
pub const SESSION_COOKIE: &str = "__Host-everydesk_session";
pub const LOGIN_COOKIE: &str = "__Host-everydesk_login";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/console", get(|| async { Redirect::to("/console/") }))
        .route("/console/", get(pages::dashboard))
        .route("/console/login", get(auth::login))
        .route("/console/callback", get(auth::callback))
        .route("/console/logout", post(auth::logout))
        .route("/console/preferences", post(prefs::save))
        .route("/console/hosts", get(pages::hosts))
        .route("/console/hosts/{id}", get(pages::host_detail))
        .route("/console/hosts/{id}/grants", post(pages::grant_create))
        .route("/console/hosts/{id}/policy", post(pages::host_policy))
        .route("/console/grants/{id}/revoke", post(pages::grant_revoke))
        .route("/console/sessions", get(pages::sessions))
        .route("/console/sessions/live", get(pages::sessions_live))
        .route("/console/sessions/{id}/revoke", post(pages::session_revoke))
        .route(
            "/console/policies",
            get(pages::policies).post(pages::policy_create),
        )
        .route("/console/policies/new", get(pages::policy_new))
        .route(
            "/console/policies/{id}",
            get(pages::policy_edit).post(pages::policy_save),
        )
        .route(
            "/console/policies/{id}/default",
            post(pages::policy_default),
        )
        .route("/console/devices", get(pages::devices))
        .route("/console/devices/tokens", post(pages::token_create))
        .route("/console/devices/tokens/new", get(pages::token_new))
        .route(
            "/console/devices/tokens/{id}/revoke",
            post(pages::token_revoke),
        )
        .route("/console/devices/{id}/revoke", post(pages::device_revoke))
        .route("/console/hosts/{id}/gateway", post(infra::host_gateway))
        .route("/console/users", get(pages::users))
        .route("/console/users/{id}/anonymize", post(pages::user_anonymize))
        .route("/console/users/{id}/disable", post(pages::user_disable))
        .route("/console/users/{id}/enable", post(pages::user_enable))
        .route(
            "/console/gateways",
            get(infra::gateways).post(infra::gateway_create),
        )
        .route("/console/gateways/new", get(infra::gateway_new))
        .route(
            "/console/gateways/{id}",
            get(infra::gateway_edit).post(infra::gateway_save),
        )
        .route("/console/gateways/{id}/delete", post(infra::gateway_delete))
        .route("/console/certificates", get(infra::certificates))
        .route(
            "/console/certificates/{id}/approve",
            post(infra::certificate_approve),
        )
        .route(
            "/console/certificates/{id}/pin",
            post(infra::certificate_pin),
        )
        .route("/console/monitoring", get(infra::monitoring))
        .route("/console/monitoring/hosts", get(infra::monitoring_hosts))
        .route("/console/audit", get(pages::audit))
        .route(
            "/console/static/htmx-2.0.11.min.js",
            get(crate::web::htmx_js),
        )
        .route("/console/static/console.css", get(crate::web::console_css))
        .route("/console/static/app-icon.png", get(crate::web::app_icon))
        .layer(middleware::from_fn(render_error_pages))
}

/// Sessão do console; papéis já filtrados pela exigência de MFA no login.
#[derive(Debug, Clone)]
pub struct ConsoleSession {
    pub user_id: Uuid,
    pub display_name: Option<String>,
    pub roles: BTreeSet<Role>,
    pub csrf_token: String,
    pub prefs: Prefs,
    /// Página atual (só em GET) para onde o formulário de preferências volta.
    pub here: Option<String>,
}

impl ConsoleSession {
    pub fn t(&self) -> Lang {
        self.prefs.lang
    }

    pub fn is_admin(&self) -> bool {
        self.roles.contains(&Role::Admin)
    }

    pub fn require(&self, allowed: &[Role]) -> Result<(), PageError> {
        require_role(&self.roles, &BTreeSet::new(), allowed)
            .map_err(|_| PageError::new(StatusCode::FORBIDDEN, Lang::err_forbidden))
    }

    pub fn check_csrf(&self, token: &str) -> Result<(), PageError> {
        if bool::from(token.as_bytes().ct_eq(self.csrf_token.as_bytes())) {
            Ok(())
        } else {
            Err(PageError::new(
                StatusCode::FORBIDDEN,
                Lang::err_csrf_invalid,
            ))
        }
    }

    pub fn actor(&self) -> String {
        format!("user:{}", self.user_id)
    }

    pub fn layout(&self, title: fn(Lang) -> &'static str, nav: &'static str) -> Layout {
        let t = self.t();
        let user_label = self
            .display_name
            .clone()
            .unwrap_or_else(|| self.user_id.to_string());
        Layout {
            t,
            theme: self.prefs.theme,
            lang_choice: self.prefs.lang_choice,
            title: title(t).to_owned(),
            nav,
            section: section_label(t, nav),
            csrf_token: self.csrf_token.clone(),
            user_initials: initials(&user_label),
            user_label,
            roles: self
                .roles
                .iter()
                .filter_map(|role| role_label(t, *role))
                .collect::<Vec<_>>()
                .join(", "),
            is_admin: self.is_admin(),
            return_to: self
                .here
                .clone()
                .unwrap_or_else(|| section_home(nav).to_owned()),
        }
    }
}

fn role_label(t: Lang, role: Role) -> Option<&'static str> {
    match role {
        Role::Admin => Some(t.role_admin()),
        Role::Operator => Some(t.role_operator()),
        Role::User => None,
    }
}

fn initials(label: &str) -> String {
    let mut words = label
        .split_whitespace()
        .filter_map(|word| word.chars().find(|c| c.is_alphanumeric()));
    let first = words.next();
    let last = words.next_back();
    first
        .into_iter()
        .chain(last)
        .flat_map(char::to_uppercase)
        .collect()
}

fn section_label(t: Lang, nav: &str) -> &'static str {
    match nav {
        "monitoring" | "hosts" | "sessions" | "devices" => t.section_operations(),
        "policies" | "gateways" | "certificates" => t.section_configuration(),
        "users" | "audit" => t.section_administration(),
        _ => "Control Plane",
    }
}

/// Página de listagem de cada seção: destino das preferências quando a página atual veio de um
/// POST (reenviá-lo por GET daria 405).
fn section_home(nav: &str) -> &'static str {
    match nav {
        "monitoring" => "/console/monitoring",
        "hosts" => "/console/hosts",
        "sessions" => "/console/sessions",
        "devices" => "/console/devices",
        "policies" => "/console/policies",
        "gateways" => "/console/gateways",
        "certificates" => "/console/certificates",
        "users" => "/console/users",
        "audit" => "/console/audit",
        _ => "/console/",
    }
}

fn current_page(parts: &Parts) -> Option<String> {
    if parts.method != Method::GET || parts.headers.contains_key("hx-request") {
        return None;
    }
    parts
        .uri
        .path_and_query()
        .and_then(|target| prefs::return_target(target.as_str()))
        .map(str::to_owned)
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    user_id: Uuid,
    roles: Vec<String>,
    csrf_token: String,
    last_seen_at: OffsetDateTime,
    display_name: Option<String>,
    status: String,
}

impl FromRequestParts<AppState> for ConsoleSession {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        let Some(cookie) = jar.get(SESSION_COOKIE) else {
            return Err(login_redirect(parts));
        };
        let id_hash = sha256(cookie.value().as_bytes());
        let row: Option<SessionRow> = sqlx::query_as(
            "SELECT s.user_id, s.roles, s.csrf_token, s.last_seen_at, u.display_name, u.status \
             FROM console_sessions s JOIN users u ON u.id = s.user_id \
             WHERE s.id_hash = $1 AND s.expires_at > now() \
               AND s.last_seen_at > now() - make_interval(mins => $2)",
        )
        .bind(id_hash.as_slice())
        .bind(i32::try_from(state.config.console.idle_minutes).unwrap_or(30))
        .fetch_optional(&state.db)
        .await
        .map_err(|err| PageError::from(ApiError::from(err)).into_response())?;
        let Some(row) = row.filter(|row| row.status == "active") else {
            return Err(login_redirect(parts));
        };
        // Atualiza o último acesso no máximo uma vez por minuto para não escrever a cada clique.
        if OffsetDateTime::now_utc() - row.last_seen_at > time::Duration::minutes(1) {
            let touched =
                sqlx::query("UPDATE console_sessions SET last_seen_at = now() WHERE id_hash = $1")
                    .bind(id_hash.as_slice())
                    .execute(&state.db)
                    .await;
            if let Err(err) = touched {
                tracing::warn!(error = %err, "falha ao atualizar sessão do console");
            }
        }
        Ok(Self {
            user_id: row.user_id,
            display_name: row.display_name,
            roles: row
                .roles
                .iter()
                .filter_map(|role| Role::parse(role))
                .collect(),
            csrf_token: row.csrf_token,
            prefs: Prefs::from_headers(&parts.headers),
            here: current_page(parts),
        })
    }
}

fn login_redirect(parts: &Parts) -> Response {
    if parts.headers.contains_key("hx-request") {
        let mut response = StatusCode::UNAUTHORIZED.into_response();
        response
            .headers_mut()
            .insert("hx-redirect", HeaderValue::from_static("/console/login"));
        response
    } else {
        Redirect::to("/console/login").into_response()
    }
}

/// Formulário de console que só é aceito com o token CSRF da sessão.
#[derive(Debug)]
pub struct CsrfForm<T> {
    pub session: ConsoleSession,
    pub form: T,
}

#[derive(Deserialize)]
struct CsrfField {
    csrf_token: String,
}

impl<T: DeserializeOwned> FromRequest<AppState> for CsrfForm<T> {
    type Rejection = Response;

    async fn from_request(req: Request, state: &AppState) -> Result<Self, Self::Rejection> {
        let (mut parts, body) = req.into_parts();
        let session = ConsoleSession::from_request_parts(&mut parts, state).await?;
        let bytes = Bytes::from_request(Request::from_parts(parts, body), state)
            .await
            .map_err(IntoResponse::into_response)?;
        let csrf: CsrfField = serde_html_form::from_bytes(&bytes).map_err(|_| {
            PageError::new(StatusCode::FORBIDDEN, Lang::err_csrf_missing).into_response()
        })?;
        session
            .check_csrf(&csrf.csrf_token)
            .map_err(IntoResponse::into_response)?;
        let form = serde_html_form::from_bytes(&bytes).map_err(|err| {
            let detail = err.to_string();
            PageError::localized(StatusCode::UNPROCESSABLE_ENTITY, move |t| {
                t.err_invalid_form(&detail)
            })
            .into_response()
        })?;
        Ok(Self { session, form })
    }
}

#[derive(Debug, Clone)]
pub struct Layout {
    pub t: Lang,
    pub theme: Theme,
    pub lang_choice: Option<Lang>,
    pub title: String,
    pub nav: &'static str,
    /// Grupo da página, mostrado acima do título.
    pub section: &'static str,
    pub csrf_token: String,
    pub user_label: String,
    pub user_initials: String,
    pub roles: String,
    pub is_admin: bool,
    pub return_to: String,
}

impl Layout {
    /// Páginas de detalhe usam o nome do item como título.
    pub fn titled(mut self, title: impl Into<String>) -> Self {
        self.title = title.into();
        self
    }

    pub fn theme_pressed(&self, choice: &str) -> &'static str {
        if self.theme.choice() == choice {
            "true"
        } else {
            "false"
        }
    }

    pub fn lang_pressed(&self, choice: &str) -> &'static str {
        let current = self.lang_choice.map_or("auto", Lang::tag);
        if current == choice { "true" } else { "false" }
    }
}

#[derive(Template)]
#[template(path = "message.html")]
struct MessagePage<'a> {
    t: Lang,
    theme: Theme,
    title: &'a str,
    message: &'a str,
    link_href: &'a str,
    link_text: &'a str,
    /// `bad`, `ok` ou `info`: escolhe o ícone e o destaque do cartão.
    tone: &'a str,
}

type Localized = Arc<dyn Fn(Lang) -> String + Send + Sync>;

/// Erro renderizado como página; detalhes internos ficam só no log. O texto é resolvido no
/// idioma do pedido por `render_error_pages`, porque quem cria o erro nem sempre conhece o
/// pedido (conversões de `ApiError`, rejeições de extratores).
#[derive(Clone)]
pub struct PageError {
    status: StatusCode,
    message: Localized,
    link: (&'static str, fn(Lang) -> &'static str),
}

impl fmt::Debug for PageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageError")
            .field("status", &self.status)
            .field("message", &(self.message)(Lang::default()))
            .finish_non_exhaustive()
    }
}

impl PageError {
    pub fn new(status: StatusCode, message: fn(Lang) -> &'static str) -> Self {
        Self::localized(status, move |t| message(t).to_owned())
    }

    pub fn localized(
        status: StatusCode,
        message: impl Fn(Lang) -> String + Send + Sync + 'static,
    ) -> Self {
        Self {
            status,
            message: Arc::new(message),
            link: ("/console/", Lang::back_to_console),
        }
    }

    /// Texto vindo da API, que só existe em português; traduzido quando reconhecido.
    pub fn api_text(status: StatusCode, message: String) -> Self {
        Self::localized(status, move |t| i18n::api_message(t, &message).into_owned())
    }

    pub fn with_link(mut self, href: &'static str, text: fn(Lang) -> &'static str) -> Self {
        self.link = (href, text);
        self
    }

    fn render(&self, prefs: Prefs) -> Result<String, askama::Error> {
        let t = prefs.lang;
        let message = (self.message)(t);
        MessagePage {
            t,
            theme: prefs.theme,
            title: if self.status.is_server_error() {
                t.err_title_server()
            } else {
                t.err_title_client()
            },
            message: &message,
            link_href: self.link.0,
            link_text: (self.link.1)(t),
            tone: "bad",
        }
        .render()
    }
}

impl From<ApiError> for PageError {
    fn from(err: ApiError) -> Self {
        let status = err.status();
        match err {
            ApiError::BadRequest(message)
            | ApiError::Unprocessable(message)
            | ApiError::Forbidden(message)
            | ApiError::Conflict(message) => Self::api_text(status, message),
            ApiError::Unauthorized => Self::new(status, Lang::err_unauthorized),
            ApiError::NotFound => Self::new(status, Lang::err_not_found),
            ApiError::TooManyRequests => Self::new(status, Lang::err_too_many_requests),
            ApiError::PayloadTooLarge => Self::new(status, Lang::err_payload_too_large),
            ApiError::Denied(reason) => Self::localized(status, move |t| {
                format!("{}: {}", reason.code(), t.reason_message(reason))
            }),
            ApiError::Unavailable(inner) => {
                tracing::warn!(error = %format!("{inner:#}"), "dependência indisponível no console");
                Self::new(status, Lang::err_unavailable)
            }
            ApiError::Internal(inner) => {
                tracing::error!(error = %format!("{inner:#}"), "erro interno no console");
                Self::new(status, Lang::err_internal)
            }
        }
    }
}

impl From<sqlx::Error> for PageError {
    fn from(err: sqlx::Error) -> Self {
        ApiError::from(err).into()
    }
}

impl From<askama::Error> for PageError {
    fn from(err: askama::Error) -> Self {
        ApiError::Internal(err.into()).into()
    }
}

/// A página em si é montada por `render_error_pages`, que conhece idioma e tema do pedido.
impl IntoResponse for PageError {
    fn into_response(self) -> Response {
        let mut response = self.status.into_response();
        response.extensions_mut().insert(self);
        response
    }
}

/// Troca o `PageError` deixado na resposta pela página de erro no idioma e tema do pedido,
/// preservando status e cabeçalhos (como a remoção de cookie no login negado).
async fn render_error_pages(request: Request, next: Next) -> Response {
    let prefs = Prefs::from_headers(request.headers());
    let mut response = next.run(request).await;
    let Some(error) = response.extensions_mut().remove::<PageError>() else {
        return response;
    };
    let (mut parts, _) = response.into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    let body = match error.render(prefs) {
        Ok(html) => {
            parts.headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            html
        }
        Err(_) => {
            parts.headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            (error.message)(prefs.lang)
        }
    };
    Response::from_parts(parts, Body::from(body))
}

/// Erro de validação volta para a própria tela com a mensagem; os demais viram página de erro.
pub fn validation_message(t: Lang, err: ApiError) -> Result<String, PageError> {
    match err {
        ApiError::Unprocessable(message) | ApiError::Conflict(message) => {
            Ok(i18n::api_message(t, &message).into_owned())
        }
        other => Err(other.into()),
    }
}

pub fn render<T: Template>(template: &T) -> Result<Response, PageError> {
    Ok(Html(template.render()?).into_response())
}

/// Espaço não separável antes de `UTC`: em coluna estreita a hora quebra inteira para a linha
/// de baixo, sem deixar o fuso sozinho.
pub fn fmt_ts(ts: OffsetDateTime) -> String {
    ts.to_offset(time::UtcOffset::UTC)
        .format(format_description!(
            "[year]-[month]-[day] [hour]:[minute]:[second]\u{a0}UTC"
        ))
        .unwrap_or_default()
}

pub fn fmt_opt_ts(ts: Option<OffsetDateTime>) -> String {
    ts.map(fmt_ts).unwrap_or_else(|| "—".into())
}

pub fn fmt_hm(ts: OffsetDateTime) -> String {
    ts.to_offset(time::UtcOffset::UTC)
        .format(format_description!("[hour]:[minute]\u{a0}UTC"))
        .unwrap_or_default()
}

/// Idade legível de um contato (último heartbeat).
pub fn age(t: Lang, now: OffsetDateTime, at: Option<OffsetDateTime>) -> String {
    let Some(at) = at else {
        return t.age_never().into();
    };
    let secs = (now - at).whole_seconds().max(0);
    match secs {
        0..=59 => t.age_seconds(secs),
        60..=3599 => t.age_minutes(secs / 60),
        3600..=86_399 => t.age_hours(secs / 3600),
        _ => t.age_days(secs / 86_400),
    }
}

/// Legenda do indicador de hosts online.
pub fn hosts_note(t: Lang, total: impl TryInto<i64>, online: impl TryInto<i64>) -> String {
    let total = total.try_into().unwrap_or(0);
    let offline = total - online.try_into().unwrap_or(0);
    match (total, offline) {
        (0, _) => t.dash_no_hosts().to_owned(),
        (_, 0) => t.dash_all_online().to_owned(),
        _ => t.dash_offline(offline),
    }
}

/// Selo da sessão privada (`PRIVATE_EXISTING`) a partir do texto gravado pelo heartbeat
/// (`SUPPORTED`, `PARTIAL:ED-…`, `UNSUPPORTED:ED-…`): rótulo, classe e o código do motivo.
pub fn private_session_badge(
    t: Lang,
    status: Option<&str>,
) -> (&'static str, &'static str, String) {
    let (kind, reason) = match status {
        Some(text) => text.split_once(':').unwrap_or((text, "")),
        None => ("", ""),
    };
    let (label, css) = match kind {
        "SUPPORTED" => (t.pe_supported(), "ok"),
        "PARTIAL" => (t.pe_partial(), "warn"),
        "UNSUPPORTED" => (t.pe_unsupported(), "bad"),
        _ => (t.pe_unknown(), "muted"),
    };
    (label, css, reason.to_owned())
}

pub fn privacy_label(t: Lang, state: Option<&str>) -> String {
    state
        .and_then(|text| {
            serde_json::from_value::<PrivacyState>(serde_json::Value::String(text.into())).ok()
        })
        .map_or_else(
            || t.privacy_no_data().to_owned(),
            |state| t.privacy_state(state).to_owned(),
        )
}

pub fn privacy_css(state: Option<&str>) -> &'static str {
    match state {
        Some("PRIVATE_ACTIVE" | "LOCKED_DISCONNECTED") => "ok",
        Some("SHARED_EXPLICIT" | "PREPARING" | "LOCAL_RECLAIM") => "warn",
        Some("ERROR_FAIL_CLOSED" | "UNSUPPORTED") => "bad",
        _ => "muted",
    }
}

/// Código e mensagem separados, para a tela destacar o código.
pub fn reason_parts(t: Lang, code: Option<&str>) -> (String, String) {
    match code {
        None => (String::new(), "—".into()),
        Some(code) => match ReasonCode::from_code(code) {
            Some(reason) => (code.to_owned(), t.reason_message(reason).to_owned()),
            None => (code.to_owned(), String::new()),
        },
    }
}

pub fn reason_label(t: Lang, code: Option<&str>) -> String {
    match reason_parts(t, code) {
        (code, message) if code.is_empty() => message,
        (code, message) if message.is_empty() => code,
        (code, message) => format!("{code}: {message}"),
    }
}

/// Rótulo e classe do selo de estado de um dispositivo.
pub fn device_status(t: Lang, status: &str) -> (&'static str, &'static str) {
    match status {
        "active" => (t.status_active(), "ok"),
        "pending" => (t.status_pending(), "warn"),
        "revoked" => (t.status_revoked(), "muted"),
        _ => (t.unknown(), "muted"),
    }
}

pub fn health_badge(t: Lang, health: Option<&str>) -> (&'static str, &'static str) {
    match health {
        Some("ok") => (t.health_ok(), "ok"),
        Some("degraded") => (t.health_degraded(), "warn"),
        Some("fail_closed") => (t.health_fail_closed(), "bad"),
        None => (t.health_none(), "muted"),
        Some(_) => (t.unknown(), "muted"),
    }
}

pub fn device_kind(t: Lang, kind: &str) -> &'static str {
    match kind {
        "host" => t.kind_host(),
        "client" => t.kind_client(),
        _ => t.unknown(),
    }
}

pub fn short_id(id: Uuid) -> String {
    id.simple().to_string()[..8].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> ConsoleSession {
        ConsoleSession {
            user_id: Uuid::nil(),
            display_name: Some("Maria da Silva".into()),
            roles: BTreeSet::from([Role::Operator, Role::User]),
            csrf_token: "token-da-sessao".into(),
            prefs: Prefs::default(),
            here: None,
        }
    }

    #[test]
    fn csrf_requires_exact_session_token() {
        let session = session();
        assert!(session.check_csrf("token-da-sessao").is_ok());
        assert!(session.check_csrf("token-da-sessaO").is_err());
        assert!(session.check_csrf("").is_err());
    }

    #[test]
    fn operator_cannot_run_admin_actions() {
        let session = session();
        assert!(session.require(crate::auth::STAFF).is_ok());
        assert!(session.require(crate::auth::ADMIN).is_err());
    }

    #[test]
    fn labels_come_from_core_catalog() {
        assert_eq!(
            privacy_label(Lang::PtBr, Some("PRIVATE_ACTIVE")),
            PrivacyState::PrivateActive.label_pt()
        );
        assert_eq!(privacy_label(Lang::PtBr, Some("???")), "sem dados");
        assert_eq!(privacy_label(Lang::En, Some("???")), "no data");
        assert!(reason_label(Lang::PtBr, Some("ED-POL-001")).starts_with("ED-POL-001: "));
        assert_eq!(
            reason_label(Lang::En, Some("ED-CERT-001")),
            "ED-CERT-001: The pinned certificate changed."
        );
        assert_eq!(reason_label(Lang::En, Some("ED-NOVO-001")), "ED-NOVO-001");
        assert_eq!(reason_label(Lang::En, None), "—");
    }

    #[test]
    fn layout_follows_session_preferences() {
        let mut session = session();
        let layout = session.layout(Lang::nav_hosts, "hosts");
        assert_eq!(layout.title, "Hosts");
        assert_eq!(layout.roles, "Operador");
        assert_eq!(layout.user_initials, "MS");
        assert_eq!(layout.return_to, "/console/hosts");
        assert_eq!(layout.theme_pressed("auto"), "true");
        assert_eq!(layout.lang_pressed("auto"), "true");

        session.prefs = Prefs {
            lang: Lang::En,
            lang_choice: Some(Lang::En),
            theme: Theme::Dark,
        };
        session.here = Some("/console/hosts?x=1".into());
        let layout = session.layout(Lang::nav_audit, "audit");
        assert_eq!(layout.title, "Audit log");
        assert_eq!(layout.roles, "Operator");
        assert_eq!(layout.return_to, "/console/hosts?x=1");
        assert_eq!(layout.theme_pressed("dark"), "true");
        assert_eq!(layout.theme_pressed("auto"), "false");
        assert_eq!(layout.lang_pressed("en"), "true");
    }

    #[test]
    fn initials_use_first_and_last_word() {
        assert_eq!(initials("maria da silva"), "MS");
        assert_eq!(initials("Admin"), "A");
        assert_eq!(initials("  "), "");
        assert_eq!(initials("Élvio (TI)"), "ÉT");
    }

    #[test]
    fn page_errors_render_in_the_request_language() {
        let error = PageError::new(StatusCode::NOT_FOUND, Lang::err_host_not_found);
        let pt = error.render(Prefs::default()).unwrap();
        assert!(pt.contains("lang=\"pt-BR\"") && pt.contains("Host não encontrado."));
        let en = error
            .render(Prefs {
                lang: Lang::En,
                lang_choice: Some(Lang::En),
                theme: Theme::Dark,
            })
            .unwrap();
        assert!(en.contains("lang=\"en\"") && en.contains("data-theme=\"dark\""));
        assert!(en.contains("Host not found.") && en.contains("Back to the console"));

        let api = PageError::from(ApiError::Unprocessable("dispositivo já revogado".into()));
        assert!(
            api.render(Prefs::default())
                .unwrap()
                .contains("dispositivo já revogado")
        );
        let english = Prefs {
            lang: Lang::En,
            ..Prefs::default()
        };
        assert!(
            api.render(english)
                .unwrap()
                .contains("Device already revoked.")
        );

        let internal = PageError::from(ApiError::Internal(anyhow::anyhow!("senha=segredo")));
        assert!(!internal.render(english).unwrap().contains("segredo"));
    }
}
