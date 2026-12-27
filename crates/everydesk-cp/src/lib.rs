//! Control Plane self-hosted do EveryDesk: inventário, enrollment, políticas assinadas,
//! autorização de sessões com liberação dinâmica, revogação, auditoria e console administrativo.

#[macro_use]
mod sql;

pub mod api;
pub mod audit;
pub mod auth;
pub mod channel;
pub mod config;
pub mod console;
pub mod device_auth;
pub mod error;
pub mod hub;
pub mod kcadmin;
pub mod keys;
pub mod model;
pub mod oidc;
pub mod openapi;
pub mod policy;
pub mod ratelimit;
pub mod retention;
pub mod tokens;
pub mod web;

use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{Request, StatusCode};
use sqlx::PgPool;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::{DefaultOnResponse, TraceLayer};
use tracing::Level;

use crate::channel::ChannelStore;
use crate::config::Config;
use crate::device_auth::NonceCache;
use crate::hub::AgentHub;
use crate::keys::CpKeys;
use crate::oidc::OidcVerifier;
use crate::ratelimit::RateLimiter;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

/// Limite padrão de corpo; rotas com lotes maiores (eventos do agente) ampliam localmente.
pub const DEFAULT_BODY_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct AppState(Arc<Inner>);

#[derive(Debug)]
pub struct Inner {
    pub db: PgPool,
    /// Pool com o papel de retenção, usado para expurgo e anonimização em `events`.
    pub maintenance_db: PgPool,
    pub config: Config,
    pub keys: CpKeys,
    pub oidc: OidcVerifier,
    pub hub: AgentHub,
    pub nonces: NonceCache,
    pub enroll_limiter: RateLimiter,
    pub auth_failures: RateLimiter,
    /// Inícios de login no console: cada um grava um `state` PKCE no banco.
    pub login_limiter: RateLimiter,
    /// Canal de arquivos assinados; `None` quando `[channel]` não está configurado.
    pub channel: Option<ChannelStore>,
}

impl Deref for AppState {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl AppState {
    pub fn new(
        config: Config,
        db: PgPool,
        maintenance_db: PgPool,
        keys: CpKeys,
        oidc: OidcVerifier,
    ) -> Self {
        let limits = &config.rate_limit;
        let enroll_limiter = RateLimiter::new(
            limits.enroll_max,
            Duration::from_secs(limits.enroll_window_secs),
        );
        let auth_failures = RateLimiter::new(
            limits.auth_failures_max,
            Duration::from_secs(limits.auth_failures_window_secs),
        );
        let login_limiter = RateLimiter::new(
            limits.auth_failures_max,
            Duration::from_secs(limits.auth_failures_window_secs),
        );
        let channel = config.channel.as_ref().map(ChannelStore::new);
        Self(Arc::new(Inner {
            db,
            maintenance_db,
            config,
            keys,
            oidc,
            hub: AgentHub::default(),
            nonces: NonceCache::default(),
            enroll_limiter,
            auth_failures,
            login_limiter,
            channel,
        }))
    }
}

pub fn router(state: AppState) -> Router {
    let hsts = state.config.public_url.starts_with("https://");
    let app = Router::new()
        .merge(api::router())
        .merge(console::router())
        .with_state(state);
    web::with_security_headers(app, hsts)
        .layer(DefaultBodyLimit::max(DEFAULT_BODY_LIMIT))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(30)))
        .layer(
            TraceLayer::new_for_http()
                // Só método e caminho: a query do callback OIDC carrega `code` e `state`.
                .make_span_with(|req: &Request<_>| {
                    tracing::info_span!("http", method = %req.method(), path = %req.uri().path())
                })
                .on_response(DefaultOnResponse::new().level(Level::INFO)),
        )
}

/// Instala o provedor criptográfico `ring` para rustls (sem aws-lc, que exige cmake/clang).
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
