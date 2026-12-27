//! Login do console por OIDC Authorization Code + PKCE.

use std::collections::BTreeSet;

use askama::Template;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use sqlx::PgPool;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::{
    CsrfForm, LOGIN_COOKIE, Lang, MessagePage, PageError, Prefs, SESSION_COOKIE, Theme, render,
};
use crate::AppState;
use crate::auth::{Role, STAFF, effective_roles, require_role, upsert_user};
use crate::error::ApiError;
use crate::keys::{random_token, sha256};
use crate::oidc::OidcError;
use crate::web::ClientIp;

const LOGIN_TTL_MINUTES: i64 = 10;

#[derive(Template)]
#[template(path = "redirect.html")]
struct RedirectPage<'a> {
    t: Lang,
    theme: Theme,
    target: &'a str,
}

impl From<OidcError> for PageError {
    fn from(err: OidcError) -> Self {
        match err {
            OidcError::InvalidToken => {
                PageError::new(StatusCode::UNAUTHORIZED, Lang::auth_validate_failed)
            }
            OidcError::Unavailable(inner) => ApiError::Unavailable(inner).into(),
        }
    }
}

fn too_many_attempts() -> PageError {
    PageError::new(StatusCode::TOO_MANY_REQUESTS, Lang::auth_too_many)
}

#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    reauth: Option<String>,
}

pub async fn login(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    jar: CookieJar,
    Query(query): Query<LoginQuery>,
) -> Result<(CookieJar, Redirect), PageError> {
    if !state.login_limiter.try_acquire(client_ip) {
        return Err(too_many_attempts());
    }
    let login_state = random_token();
    let nonce = random_token();
    let verifier = random_token();
    let challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));
    sqlx::query(
        "INSERT INTO console_login_states (state_hash, pkce_verifier, nonce, expires_at) \
         VALUES ($1, $2, $3, now() + make_interval(mins => $4))",
    )
    .bind(sha256(login_state.as_bytes()).as_slice())
    .bind(&verifier)
    .bind(&nonce)
    .bind(LOGIN_TTL_MINUTES as i32)
    .execute(&state.db)
    .await?;
    let url = state
        .oidc
        .authorization_url(
            &state.config.redirect_uri(),
            &login_state,
            &nonce,
            &challenge,
            // Depois de um 403 por falta de MFA, a sessão SSO ainda aberta devolveria o mesmo token:
            // `prompt=login` faz o IdP autenticar de novo (visto com Keycloak no kit do CP).
            query.reauth.is_some().then_some("login"),
        )
        .await?;
    // `Lax` é exceção necessária: o retorno do IdP é navegação entre sites e um cookie `Strict`
    // não chegaria ao callback. O cookie só amarra o `state` ao navegador (contra login CSRF).
    let cookie = Cookie::build((LOGIN_COOKIE, login_state))
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(time::Duration::minutes(LOGIN_TTL_MINUTES));
    Ok((jar.add(cookie), Redirect::to(&url)))
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

pub async fn callback(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    prefs: Prefs,
    jar: CookieJar,
    Query(query): Query<CallbackQuery>,
) -> Result<Response, PageError> {
    match complete_login(&state, jar, query, client_ip, prefs).await {
        Err(err) if err.status.is_client_error() => {
            state.auth_failures.record(client_ip);
            if state.auth_failures.is_blocked(client_ip) {
                Err(too_many_attempts())
            } else {
                Err(err)
            }
        }
        other => other,
    }
}

async fn complete_login(
    state: &AppState,
    jar: CookieJar,
    query: CallbackQuery,
    client_ip: std::net::IpAddr,
    prefs: Prefs,
) -> Result<Response, PageError> {
    let jar_without_login = jar
        .clone()
        .remove(Cookie::build(LOGIN_COOKIE).path("/").secure(true));
    if query.error.is_some() {
        return Err(PageError::new(
            StatusCode::UNAUTHORIZED,
            Lang::auth_idp_failed,
        ));
    }
    let expired = || PageError::new(StatusCode::BAD_REQUEST, Lang::auth_expired);
    let (Some(code), Some(returned_state)) = (query.code, query.state) else {
        return Err(expired());
    };
    let Some(bound_state) = jar
        .get(LOGIN_COOKIE)
        .map(|cookie| cookie.value().to_owned())
    else {
        return Err(expired());
    };
    if !bool::from(bound_state.as_bytes().ct_eq(returned_state.as_bytes())) {
        return Err(expired());
    }
    let pending: Option<(String, String)> = sqlx::query_as(
        "DELETE FROM console_login_states WHERE state_hash = $1 AND expires_at > now() \
         RETURNING pkce_verifier, nonce",
    )
    .bind(sha256(returned_state.as_bytes()).as_slice())
    .fetch_optional(&state.db)
    .await?;
    let Some((verifier, nonce)) = pending else {
        return Err(expired());
    };
    let id_token = state
        .oidc
        .exchange_code(&code, &verifier, &state.config.redirect_uri())
        .await?;
    let identity = state.oidc.verify_id_token(&id_token, &nonce).await?;
    let (user_id, status) = upsert_user(&state.db, &identity).await?;
    let (roles, pending_mfa) = effective_roles(&identity, state.oidc.config());
    if status != "active" || require_role(&roles, &pending_mfa, STAFF).is_err() {
        crate::audit::record_quietly(
            &state.db,
            &format!("user:{user_id}"),
            "console.login_denied",
            None,
            serde_json::json!({ "mfa": identity.mfa }),
            Some(client_ip),
        )
        .await;
        let page = if pending_mfa.iter().any(|role| STAFF.contains(role)) {
            PageError::new(StatusCode::FORBIDDEN, Lang::auth_mfa_required)
                .with_link("/console/login?reauth=1", Lang::auth_mfa_retry)
        } else {
            PageError::new(StatusCode::FORBIDDEN, Lang::auth_staff_only)
        };
        return Ok((jar_without_login, page).into_response());
    }
    let token = create_session(
        &state.db,
        user_id,
        &roles,
        identity.mfa,
        state.config.console.session_hours,
    )
    .await?;
    crate::audit::record_quietly(
        &state.db,
        &format!("user:{user_id}"),
        "console.login",
        None,
        serde_json::json!({ "roles": roles.iter().map(|r| r.as_str()).collect::<Vec<_>>() }),
        Some(client_ip),
    )
    .await;
    let cookie = Cookie::build((SESSION_COOKIE, token))
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Strict)
        .max_age(time::Duration::hours(i64::from(
            state.config.console.session_hours,
        )));
    // A navegação seguinte parte desta página (mesmo site), então o cookie `Strict` é enviado;
    // um 302 direto ainda estaria na cadeia iniciada pelo IdP e o navegador o omitiria.
    let page = render(&RedirectPage {
        t: prefs.lang,
        theme: prefs.theme,
        target: "/console/",
    })?;
    Ok((jar_without_login.add(cookie), page).into_response())
}

/// Cria a sessão do console e devolve o valor do cookie (o banco guarda só o SHA-256).
pub async fn create_session(
    db: &PgPool,
    user_id: Uuid,
    roles: &BTreeSet<Role>,
    mfa: bool,
    hours: u32,
) -> Result<String, sqlx::Error> {
    let token = random_token();
    let roles: Vec<&str> = roles.iter().map(|role| role.as_str()).collect();
    sqlx::query(
        "INSERT INTO console_sessions (id_hash, user_id, roles, mfa, csrf_token, expires_at) \
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(hours => $6))",
    )
    .bind(sha256(token.as_bytes()).as_slice())
    .bind(user_id)
    .bind(&roles)
    .bind(mfa)
    .bind(random_token())
    .bind(i32::try_from(hours).unwrap_or(8))
    .execute(db)
    .await?;
    Ok(token)
}

#[derive(Debug, Deserialize)]
pub struct Empty {}

pub async fn logout(
    State(state): State<AppState>,
    jar: CookieJar,
    CsrfForm { session, .. }: CsrfForm<Empty>,
) -> Result<Response, PageError> {
    if let Some(cookie) = jar.get(SESSION_COOKIE) {
        sqlx::query("DELETE FROM console_sessions WHERE id_hash = $1")
            .bind(sha256(cookie.value().as_bytes()).as_slice())
            .execute(&state.db)
            .await?;
    }
    crate::audit::record_quietly(
        &state.db,
        &session.actor(),
        "console.logout",
        None,
        serde_json::json!({}),
        None,
    )
    .await;
    let t = session.t();
    let page = render(&MessagePage {
        t,
        theme: session.prefs.theme,
        title: t.auth_logged_out_title(),
        message: t.auth_logged_out(),
        link_href: "/console/",
        link_text: t.auth_sign_in_again(),
        tone: "ok",
    })?;
    Ok((
        jar.remove(Cookie::build(SESSION_COOKIE).path("/").secure(true)),
        page,
    )
        .into_response())
}
