//! Console de ponta a ponta com Postgres: preferências de tema e idioma, páginas nos dois idiomas
//! e marcação compatível com a CSP (nada de estilo ou script inline).

use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use everydesk_core::HostCapabilities;
use everydesk_core::policy::PolicyProfile;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

use super::{LANG_COOKIE, SESSION_COOKIE, THEME_COOKIE, create_session};
use crate::AppState;
use crate::auth::Role;
use crate::config::Config;
use crate::keys::{CpKeys, random_bytes};
use crate::oidc::OidcVerifier;

const CONFIG: &str = r#"
listen = "127.0.0.1:0"
public_url = "https://cp.test"
signing_key_path = "/inexistente"

[oidc]
issuer = "https://idp.test/realms/ed"
audience = "everydesk-cp"
client_id = "everydesk-console"
"#;

fn app(pool: PgPool) -> Router {
    crate::install_crypto_provider();
    let config: Config = toml::from_str(CONFIG).unwrap();
    let oidc = OidcVerifier::new(config.oidc.clone(), reqwest::Client::new());
    let state = AppState::new(
        config,
        pool.clone(),
        pool,
        CpKeys::generate().unwrap(),
        oidc,
    );
    crate::router(state)
}

struct Admin {
    id: Uuid,
    cookie: String,
    csrf: String,
}

async fn admin(pool: &PgPool) -> Admin {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (oidc_issuer, oidc_subject, display_name, mfa_assurance) \
         VALUES ('https://idp.test/realms/ed', 'ana', 'Ana Admin', 'amr:otp') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let roles = BTreeSet::from([Role::Admin, Role::User]);
    let token = create_session(pool, id, &roles, true, 8).await.unwrap();
    let csrf = sqlx::query_scalar("SELECT csrf_token FROM console_sessions WHERE user_id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap();
    Admin {
        id,
        cookie: format!("{SESSION_COOKIE}={token}"),
        csrf,
    }
}

async fn call(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
}

fn get(path: &str, cookie: &str, accept_language: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().uri(path).header(header::COOKIE, cookie);
    if let Some(value) = accept_language {
        builder = builder.header(header::ACCEPT_LANGUAGE, value);
    }
    builder.body(Body::empty()).unwrap()
}

fn post(path: &str, cookie: &str, body: String) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap()
}

fn set_cookies(headers: &HeaderMap) -> Vec<&str> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect()
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn preferences_require_csrf_and_stay_in_the_console(pool: PgPool) {
    let app = app(pool.clone());
    let admin = admin(&pool).await;
    let path = "/console/preferences";

    let (status, headers, _) = call(&app, post(path, "", "theme=dark".into())).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "sem sessão vai ao login");
    assert_eq!(headers[header::LOCATION], "/console/login");
    let (status, headers, _) = call(&app, post(path, &admin.cookie, "theme=dark".into())).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "sem token CSRF");
    assert!(set_cookies(&headers).is_empty());
    let body = "theme=dark&csrf_token=errado".to_owned();
    let (status, _, _) = call(&app, post(path, &admin.cookie, body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "token CSRF inválido");

    let body = format!(
        "theme=dark&return_to=%2Fconsole%2Fhosts&csrf_token={}",
        admin.csrf
    );
    let (status, headers, _) = call(&app, post(path, &admin.cookie, body)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers[header::LOCATION], "/console/hosts");
    let cookies = set_cookies(&headers);
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with(&format!("{THEME_COOKIE}=dark;"))
                && c.contains("Secure")
                && c.contains("HttpOnly")),
        "{cookies:?}"
    );

    for target in [
        "https%3A%2F%2Fevil.example%2F",
        "%2F%2Fevil.example",
        "%2Fconsole%2F..%2F..%2Fapi",
    ] {
        let body = format!("lang=en&return_to={target}&csrf_token={}", admin.csrf);
        let (status, headers, _) = call(&app, post(path, &admin.cookie, body)).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{target}");
        assert_eq!(headers[header::LOCATION], "/console/", "{target}");
        assert!(
            set_cookies(&headers)
                .iter()
                .any(|c| c.starts_with(&format!("{LANG_COOKIE}=en;")))
        );
    }
    let body = format!("lang=tlh&csrf_token={}", admin.csrf);
    let (status, _, _) = call(&app, post(path, &admin.cookie, body)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let chosen = format!("{}; {THEME_COOKIE}=dark; {LANG_COOKIE}=en", admin.cookie);
    let (status, _, html) = call(&app, get("/console/", &chosen, Some("pt-BR"))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("<html lang=\"en\" data-theme=\"dark\">"),
        "{html}"
    );
    assert!(html.contains("<h1>Dashboard</h1>"));
    assert!(html.contains("name=\"theme\" value=\"dark\" aria-pressed=\"true\""));
    assert!(html.contains("name=\"return_to\" value=\"/console/\""));

    let (_, _, html) = call(
        &app,
        get("/console/hosts?x=1", &admin.cookie, Some("en-US,en;q=0.9")),
    )
    .await;
    assert!(
        html.contains("<html lang=\"en\">"),
        "automático segue o navegador"
    );
    assert!(html.contains("name=\"return_to\" value=\"/console/hosts?x=1\""));
    let pinned_pt = format!("{}; {LANG_COOKIE}=pt-BR", admin.cookie);
    let (_, _, html) = call(&app, get("/console/", &pinned_pt, Some("en"))).await;
    assert!(
        html.contains("<html lang=\"pt-BR\">"),
        "escolha explícita vence o navegador"
    );

    let missing = format!("/console/hosts/{}", Uuid::new_v4());
    let english = format!("{}; {LANG_COOKIE}=en", admin.cookie);
    let (status, headers, html) = call(&app, get(&missing, &english, None)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
    assert!(
        html.contains("lang=\"en\"") && html.contains("Host not found."),
        "{html}"
    );
    let (_, _, html) = call(&app, get(&missing, &admin.cookie, None)).await;
    assert!(html.contains("lang=\"pt-BR\"") && html.contains("Host não encontrado."));
}

/// `old_agent`: relatório de agente de antes da T-139, com `lab_mode`, que o console ainda lê.
fn capabilities(old_agent: bool, private_existing: &str) -> Value {
    let mode = if private_existing == "SUPPORTED" {
        json!({ "status": "SUPPORTED" })
    } else {
        json!({ "status": private_existing, "reason": "ED-PRIV-001" })
    };
    let mut caps = json!({
        "schema_version": 1,
        "environment": {
            "distro_id": "fedora", "distro_version": "44", "kernel": "7.1.8",
            "desktop": "KDE", "session_type": "wayland",
            "compositor": { "name": "kwin", "version": "6.8" }, "display_manager": null
        },
        "backends": [{
            "backend": "krdp", "version": "6.8", "matrix_entry": "kde-fedora44",
            "curtain_mechanism": "CompositorOutputs",
            "modes": { "PRIVATE_EXISTING": mode },
            "features": {
                "AUDIO_OUT": { "status": "SUPPORTED" },
                "AUDIO_IN": { "status": "UNSUPPORTED", "reason": "ED-AUD-001" }
            }
        }],
        "remediation": if old_agent {
            json!([{ "code": "ED-PORT-004", "message": "A porta está aberta para toda a zona.", "detail": null }])
        } else {
            json!([])
        }
    });
    if old_agent {
        caps["lab_mode"] = json!(true);
    }
    serde_json::from_value::<HostCapabilities>(caps.clone()).unwrap();
    caps
}

async fn insert_host(
    pool: &PgPool,
    name: &str,
    health: &str,
    seen_secs_ago: f64,
    caps: Value,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO devices (kind, os, os_version, logical_hostname, pubkey, pubkey_fingerprint, \
             status, agent_version, capabilities, private_existing_status, health, last_seen_at) \
         VALUES ('host', 'fedora', '44', $1, $2, $3, 'active', '0.1.0', $4, 'SUPPORTED', $5, \
             now() - make_interval(secs => $6)) RETURNING id",
    )
    .bind(name)
    .bind(random_bytes::<32>().as_slice())
    .bind(format!("fp-{name}"))
    .bind(caps)
    .bind(health)
    .bind(seen_secs_ago)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn endpoint(
    pool: &PgPool,
    host: Uuid,
    local_id: &str,
    announced: &str,
    pinned: &str,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO host_endpoints (device_id, local_id, backend, address, port, cert_sha256, \
             pinned_cert_sha256, cert_pinned_at, allowed_modes, audio_out_status, audio_in_status, \
             private_existing_capability, curtain_mechanism, curtain_verified_at, physical_seat, session_id) \
         VALUES ($1, $2, 'krdp', '192.0.2.10', 3389, $3, $4, now(), '{PRIVATE_EXISTING}', 'SUPPORTED', \
             'UNSUPPORTED', 'SUPPORTED', 'CompositorOutputs', now(), 'seat0', '2') RETURNING id",
    )
    .bind(host)
    .bind(local_id)
    .bind(announced)
    .bind(pinned)
    .fetch_one(pool)
    .await
    .unwrap()
}

struct Seeded {
    host: Uuid,
    lab_host: Uuid,
    gateway: Uuid,
    policy: Uuid,
}

async fn seed(pool: &PgPool, admin: Uuid) -> Seeded {
    crate::policy::ensure_default(pool, PolicyProfile::Corporate)
        .await
        .unwrap();
    let policy = sqlx::query_scalar("SELECT id FROM policies WHERE is_default")
        .fetch_one(pool)
        .await
        .unwrap();
    let operator: Uuid = sqlx::query_scalar(
        "INSERT INTO users (oidc_issuer, oidc_subject, display_name, mfa_assurance) \
         VALUES ('https://idp.test/realms/ed', 'otavio', 'Otavio Operador', 'amr:otp') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO users (oidc_issuer, oidc_subject, display_name, status) VALUES \
         ('https://idp.test/realms/ed', 'dora', 'Dora Dias', 'disabled'), \
         ('https://idp.test/realms/ed', 'anon', NULL, 'anonymized')",
    )
    .execute(pool)
    .await
    .unwrap();
    let gateway: Uuid = sqlx::query_scalar(
        "INSERT INTO gateways (name, host, port, transport, route, cert_sha256) VALUES \
         ('Sede', 'gw.corp.example', 443, 'auto', 'gateway_always', repeat('ab', 32)) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gateways (name, host, port, transport, route) VALUES \
         ('Filial', 'gw2.corp.example', 8443, 'websocket', 'external_only')",
    )
    .execute(pool)
    .await
    .unwrap();
    let host = insert_host(pool, "host-01", "ok", 5.0, capabilities(false, "SUPPORTED")).await;
    let lab_host = insert_host(
        pool,
        "lab-02",
        "degraded",
        7200.0,
        capabilities(true, "UNSUPPORTED"),
    )
    .await;
    sqlx::query("UPDATE devices SET gateway_id = $1 WHERE id = $2")
        .bind(gateway)
        .bind(host)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO devices (kind, os, os_version, logical_hostname, pubkey, pubkey_fingerprint, \
             status, agent_version, owner_user_id, last_seen_at) \
         VALUES ('client', 'windows', '11', 'note-otavio', $1, 'fp-client', 'active', '0.1.0', $2, now())",
    )
    .bind(random_bytes::<32>().as_slice())
    .bind(operator)
    .execute(pool)
    .await
    .unwrap();
    let ab = "ab".repeat(32);
    let endpoint_id = endpoint(pool, host, "private-3389", &ab, &ab).await;
    endpoint(pool, lab_host, "shared-3390", &"cd".repeat(32), &ab).await;
    let group: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (name, source) VALUES ('suporte', 'oidc') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO access_grants (subject_type, subject_id, host_device_id, scopes, created_by) \
         VALUES ('group', $1, $2, '{view}', $3)",
    )
    .bind(group)
    .bind(host)
    .bind(admin)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO access_grants (subject_type, subject_id, host_device_id, scopes, created_by, valid_until) \
         VALUES ('user', $1, $2, '{view,control}', $3, now() + interval '30 days')",
    )
    .bind(operator)
    .bind(host)
    .bind(admin)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO session_connections (user_id, host_device_id, endpoint_id, client_kind, mode, result, \
             privacy_state, last_reported_at) \
         VALUES ($1, $2, $3, 'everydesk', 'PRIVATE_EXISTING', 'authorized', 'PRIVATE_ACTIVE', now())",
    )
    .bind(operator)
    .bind(host)
    .bind(endpoint_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO session_connections (user_id, host_device_id, client_kind, mode, result, privacy_state, \
             last_reported_at, revoked_at) \
         VALUES ($1, $2, 'mstsc', 'SHARED', 'authorized', 'SHARED_EXPLICIT', now(), now())",
    )
    .bind(operator)
    .bind(lab_host)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO session_connections (host_device_id, client_kind, result, deny_reason_code, ended_at) \
         VALUES ($1, 'everydesk', 'denied', 'ED-POL-001', now()), ($1, 'unknown', 'denied', 'ED-CERT-001', now())",
    )
    .bind(lab_host)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO session_connections (host_device_id, client_kind, result, ended_at, revocation_propagation_ms) \
         VALUES ($1, 'everydesk', 'authorized', now(), 850)",
    )
    .bind(host)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO enrollment_tokens (token_hash, kind, created_by, expires_at, used_at, revoked_at) VALUES \
         ($1, 'host', $4, now() + interval '1 day', NULL, NULL), \
         ($2, 'client', $4, now() + interval '1 day', now(), NULL), \
         ($3, 'host', $4, now() - interval '1 day', NULL, now())",
    )
    .bind(random_bytes::<32>().as_slice())
    .bind(random_bytes::<32>().as_slice())
    .bind(random_bytes::<32>().as_slice())
    .bind(admin)
    .execute(pool)
    .await
    .unwrap();
    for (kind, target) in [
        ("console.login", None),
        ("gateway.created", Some(format!("gateway:{gateway}"))),
        (
            "endpoint.cert_pinned",
            Some(format!("endpoint:{host}/private-3389")),
        ),
    ] {
        crate::audit::record(
            pool,
            &format!("user:{admin}"),
            kind,
            target.as_deref(),
            json!({ "roles": ["admin"] }),
            Some("192.0.2.50".parse().unwrap()),
        )
        .await
        .unwrap();
    }
    Seeded {
        host,
        lab_host,
        gateway,
        policy,
    }
}

/// Marcação que a CSP do console bloquearia, além de referências aos documentos internos.
fn assert_clean_markup(path: &str, html: &str) {
    assert!(!html.contains(" style="), "{path}: atributo style");
    assert!(!html.contains("<style"), "{path}: bloco style");
    for script in html.split("<script").skip(1) {
        assert!(
            script.trim_start().starts_with("src="),
            "{path}: script inline"
        );
    }
    for internal in ["PRD", "SPEC"] {
        assert!(!html.contains(internal), "{path}: menciona {internal}");
    }
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn pages_render_in_both_languages(pool: PgPool) {
    let app = app(pool.clone());
    let admin = admin(&pool).await;
    let seeded = seed(&pool, admin.id).await;
    let pages = [
        "/console/".to_owned(),
        "/console/monitoring".to_owned(),
        "/console/hosts".to_owned(),
        format!("/console/hosts/{}", seeded.host),
        format!("/console/hosts/{}", seeded.lab_host),
        "/console/sessions".to_owned(),
        "/console/sessions/live".to_owned(),
        "/console/monitoring/hosts".to_owned(),
        "/console/devices".to_owned(),
        "/console/devices/tokens/new".to_owned(),
        "/console/policies".to_owned(),
        "/console/policies/new".to_owned(),
        format!("/console/policies/{}", seeded.policy),
        "/console/gateways".to_owned(),
        "/console/gateways/new".to_owned(),
        format!("/console/gateways/{}", seeded.gateway),
        "/console/certificates".to_owned(),
        "/console/users".to_owned(),
        "/console/audit".to_owned(),
    ];
    for (lang, tag) in [("pt-BR", "pt-BR"), ("en", "en")] {
        let cookie = format!("{}; {LANG_COOKIE}={lang}", admin.cookie);
        for path in &pages {
            let (status, _, html) = call(&app, get(path, &cookie, None)).await;
            assert_eq!(status, StatusCode::OK, "{path} ({lang}): {html}");
            assert_clean_markup(path, &html);
            if path.ends_with("/live") || path.ends_with("/monitoring/hosts") {
                continue;
            }
            assert!(
                html.contains(&format!("<html lang=\"{tag}\">")),
                "{path} ({lang})"
            );
            assert!(html.contains(&admin.csrf), "{path}: formulários sem CSRF");
            if lang == "en" {
                // Os dados semeados são ASCII: acento na página em inglês é texto sem tradução.
                // Exceções: o nome do idioma no seletor e a política padrão criada pelo CP.
                let text = html
                    .replace("Português", "")
                    .replace("padrão-corporate", "");
                let leftover: String = text
                    .chars()
                    .filter(|c| "áàâãéêíóôõúçÁÀÂÃÉÊÍÓÔÕÚÇ".contains(*c))
                    .collect();
                assert!(
                    leftover.is_empty(),
                    "{path}: texto não traduzido ({leftover})"
                );
            }
        }
    }

    let cookie = format!("{}; {LANG_COOKIE}=en", admin.cookie);
    let body = format!(
        "name=Novo&host=nome%20inv%C3%A1lido&port=443&transport=auto&route=gateway_always&csrf_token={}",
        admin.csrf
    );
    let (status, _, html) = call(&app, post("/console/gateways", &cookie, body)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        html.contains("Host must be an FQDN or an IP address."),
        "{html}"
    );
    // O erro volta na tela de criação com o que foi digitado.
    assert!(html.contains("name=\"name\" maxlength=\"100\" required value=\"Novo\""));
    assert!(html.contains("<option value=\"gateway_always\" selected>"));

    let policy_form = format!("name=piloto&profile=personal&csrf_token={}", admin.csrf);
    let (status, _, _) = call(
        &app,
        post("/console/policies", &cookie, policy_form.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, _, html) = call(&app, post("/console/policies", &cookie, policy_form)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        html.contains("A policy with this name already exists."),
        "{html}"
    );
    assert!(
        html.contains("value=\"piloto\"") && html.contains("<option value=\"personal\" selected>")
    );
    // O perfil não muda depois de criar: a tela explica a escolha antes, não depois.
    assert!(
        html.contains("Both allow every mode the host supports"),
        "{html}"
    );
    assert_clean_markup("/console/policies (erro)", &html);
    let body = format!("kind=host&valid_hours=2&csrf_token={}", admin.csrf);
    let (status, _, html) = call(&app, post("/console/devices/tokens", &cookie, body)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(html.contains("Enrollment token created (Host).") && html.contains("edt_"));
    assert!(html.contains("name=\"return_to\" value=\"/console/devices\""));
    assert!(html.contains("Valid until"), "{html}");

    let body = format!(
        "kind=host&label=Notebook+da+Maria&csrf_token={}",
        admin.csrf
    );
    let (status, _, html) = call(&app, post("/console/devices/tokens", &cookie, body)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(
        html.contains("No expiry: it works until used or revoked"),
        "{html}"
    );
    assert!(
        html.contains("<td>Notebook da Maria</td>") && html.contains("<td>No expiry</td>"),
        "{html}"
    );

    let body = format!("csrf_token={}", admin.csrf);
    let (status, headers, html) = call(&app, post("/console/logout", &cookie, body)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("lang=\"en\"") && html.contains("Signed out"),
        "{html}"
    );
    assert_clean_markup("/console/logout", &html);
    assert!(
        set_cookies(&headers)
            .iter()
            .any(|c| c.starts_with(&format!("{SESSION_COOKIE}=;")))
    );
}
