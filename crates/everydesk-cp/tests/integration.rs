//! Testes de integração com Postgres. Usam `#[sqlx::test]` (um banco novo por teste, migrado) e
//! ficam ignorados, com aviso do build script, quando DATABASE_URL não está definida.

// Os auxiliares abaixo são código de teste fora de funções `#[test]`, onde o
// `allow-unwrap-in-tests` do clippy.toml não alcança.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::net::SocketAddr;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::EncodePrivateKey;
use everydesk_core::policy::{PolicyDocument, PolicyProfile};
use everydesk_cp::auth::Role;
use everydesk_cp::config::Config;
use everydesk_cp::hub::AgentMessage;
use everydesk_cp::keys::{CpKeys, random_bytes};
use everydesk_cp::oidc::OidcVerifier;
use everydesk_cp::policy::SignedPolicy;
use everydesk_cp::{AppState, MIGRATOR};
use http_body_util::BodyExt;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;

const CONFIG: &str = r#"
listen = "127.0.0.1:0"
public_url = "https://cp.test"
signing_key_path = "/inexistente"

database_url = "postgres://definido-pelo-sqlx-test"

[oidc]
issuer = "https://idp.test/realms/ed"
audience = "everydesk-cp"
client_id = "everydesk-console"
roles_claim = "roles"
groups_claim = "groups"

[oidc.role_mapping]
admin = ["ed-admin"]
operator = ["ed-operator"]
"#;

struct TestIdp {
    key: SigningKey,
}

impl TestIdp {
    fn jwks(&self) -> JwkSet {
        serde_json::from_value(json!({
            "keys": [{
                "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": "k1",
                "x": URL_SAFE_NO_PAD.encode(self.key.verifying_key().to_bytes())
            }]
        }))
        .unwrap()
    }

    fn token(&self, sub: &str, roles: &[&str], mfa: bool) -> String {
        let now = jsonwebtoken::get_current_timestamp();
        let claims = json!({
            "iss": "https://idp.test/realms/ed", "aud": "everydesk-cp", "sub": sub,
            "name": format!("Pessoa {sub}"), "iat": now, "exp": now + 600,
            "roles": roles, "groups": ["suporte"],
            "amr": if mfa { vec!["pwd", "otp"] } else { vec!["pwd"] }
        });
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("k1".into());
        let der = self.key.to_pkcs8_der().unwrap();
        jsonwebtoken::encode(&header, &claims, &EncodingKey::from_ed_der(der.as_bytes())).unwrap()
    }
}

struct TestApp {
    app: Router,
    state: AppState,
    idp: TestIdp,
    admin: String,
}

async fn setup(pool: PgPool) -> TestApp {
    setup_with(pool, "").await
}

/// `extra` acrescenta seções TOML à configuração padrão dos testes (ex.: `[channel]`).
async fn setup_with(pool: PgPool, extra: &str) -> TestApp {
    everydesk_cp::install_crypto_provider();
    let config: Config = toml::from_str(&format!("{CONFIG}\n{extra}")).unwrap();
    config.validate().unwrap();
    let idp = TestIdp {
        key: SigningKey::from_bytes(&random_bytes::<32>()),
    };
    let oidc =
        OidcVerifier::with_static_keys(config.oidc.clone(), reqwest::Client::new(), idp.jwks());
    everydesk_cp::policy::ensure_default(&pool, PolicyProfile::Corporate)
        .await
        .unwrap();
    let state = AppState::new(
        config,
        pool.clone(),
        pool,
        CpKeys::generate().unwrap(),
        oidc,
    );
    let admin = idp.token("admin-1", &["ed-admin"], true);
    TestApp {
        app: everydesk_cp::router(state.clone()),
        state,
        idp,
        admin,
    }
}

fn peer() -> ConnectInfo<SocketAddr> {
    ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41000)))
}

fn request(method: &str, path: &str, bearer: Option<&str>, body: Option<&Value>) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(value).unwrap())
        }
        None => Body::empty(),
    };
    let mut req = builder.body(body).unwrap();
    req.extensions_mut().insert(peer());
    req
}

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Bytes) {
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, bytes)
}

async fn call_json(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let (status, _, bytes) = call(app, req).await;
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

struct Device {
    id: Uuid,
    key: SigningKey,
}

impl Device {
    fn signed(&self, method: &str, path: &str, body: Option<&Value>) -> Request<Body> {
        self.signed_at(
            method,
            path,
            body,
            OffsetDateTime::now_utc().unix_timestamp(),
        )
    }

    fn signed_at(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        timestamp: i64,
    ) -> Request<Body> {
        let bytes = body
            .map(|b| serde_json::to_vec(b).unwrap())
            .unwrap_or_default();
        let headers = everydesk_cp::device_auth::sign_request(
            &self.key,
            self.id,
            method,
            path,
            &bytes,
            timestamp,
            random_bytes::<16>(),
        );
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        let mut req = builder.body(Body::from(bytes)).unwrap();
        req.extensions_mut().insert(peer());
        req
    }

    fn with_bearer(&self, method: &str, path: &str, token: &str, body: &Value) -> Request<Body> {
        let mut req = self.signed(method, path, Some(body));
        req.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        req
    }
}

async fn enroll(t: &TestApp, kind: &str, owner: Option<Uuid>) -> Device {
    let (status, body) = call_json(
        &t.app,
        request(
            "POST",
            "/v1/admin/enrollment-tokens",
            Some(&t.admin),
            Some(&json!({ "kind": kind, "owner_user_id": owner })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let token = body["token"].as_str().unwrap().to_owned();
    let key = SigningKey::from_bytes(&random_bytes::<32>());
    let (status, body) = call_json(
        &t.app,
        request(
            "POST",
            "/v1/devices/enroll",
            None,
            Some(&json!({
                "token": token,
                "public_key": STANDARD.encode(key.verifying_key().to_bytes()),
                "kind": kind, "os": "fedora", "os_version": "44", "logical_hostname": format!("{kind}-01")
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    Device {
        id: body["device_id"].as_str().unwrap().parse().unwrap(),
        key,
    }
}

fn host_heartbeat(private_existing: &str, sessions: Value) -> Value {
    json!({
        "agent_version": "0.1.0",
        "health": "ok",
        "capabilities": {
            "schema_version": 1,
            "environment": {
                "distro_id": "fedora", "distro_version": "44", "kernel": "7.1.8",
                "desktop": "KDE", "session_type": "wayland",
                "compositor": { "name": "kwin", "version": "6.8" }, "display_manager": null
            },
            "backends": [{
                "backend": "krdp", "version": "6.8", "matrix_entry": "kde-fedora44",
                "curtain_mechanism": "CompositorOutputs",
                "modes": { "PRIVATE_EXISTING": { "status": private_existing } },
                "features": {
                    "AUDIO_OUT": { "status": "SUPPORTED" },
                    "AUDIO_IN": { "status": "UNSUPPORTED", "reason": "ED-AUD-001" }
                }
            }],
            "remediation": []
        },
        "endpoints": [{
            "spec": {
                "id": "private-3389", "bind": "*", "port": 3389, "backend": "krdp",
                "mode": "PRIVATE_EXISTING", "owner_uid": 1000
            },
            "address": "192.0.2.10",
            "cert_sha256": "ab".repeat(32),
            "physical_seat": "seat0"
        }],
        "sessions": sessions
    })
}

/// Servidor próprio com um endpoint que oferece os dois modos (T-255).
fn own_server_heartbeat() -> Value {
    let mut beat = host_heartbeat("SUPPORTED", json!([]));
    beat["capabilities"]["backends"][0] = json!({
        "backend": "everydesk", "version": "0.1.0", "matrix_entry": null,
        "curtain_mechanism": "SeatSwitch",
        "modes": {
            "PRIVATE_EXISTING": { "status": "SUPPORTED" },
            "SHARED_ASSISTANCE": { "status": "SUPPORTED" }
        },
        "features": {}
    });
    beat["endpoints"][0]["spec"] = json!({
        "id": "acesso", "bind": "*", "port": 3389, "backend": "everydesk",
        "mode": "PRIVATE_EXISTING", "extra_modes": ["SHARED_ASSISTANCE"],
        "owner_uid": 1000, "explicit_opt_in": true
    });
    beat
}

/// O cliente escolhe o modo entre os do endpoint; sem escolha, vale o padrão, o primeiro da lista. Modo
/// que o endpoint não oferece é negado, e a negação fica registrada com ele.
#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn authorize_takes_the_mode_among_the_endpoint_modes(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let user_token = t.idp.token("user-1", &[], true);
    assert_eq!(
        call(
            &t.app,
            request("GET", "/v1/sessions", Some(&user_token), None)
        )
        .await
        .0,
        StatusCode::OK
    );
    let user = user_id(&pool, "user-1").await;
    let host = enroll(&t, "host", None).await;
    let beat = own_server_heartbeat();
    let (status, body) = call_json(
        &t.app,
        host.signed("POST", "/v1/agents/me/heartbeat", Some(&beat)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let modes: Vec<String> =
        sqlx::query_scalar("SELECT allowed_modes FROM host_endpoints WHERE device_id = $1")
            .bind(host.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(modes, ["PRIVATE_EXISTING", "SHARED_ASSISTANCE"]);
    let client = enroll(&t, "client", Some(user)).await;
    let endpoint = endpoint_id(&pool, host.id).await;
    let (status, body) = call_json(
        &t.app,
        request(
            "POST",
            "/v1/admin/grants",
            Some(&t.admin),
            Some(&json!({
                "subject_type": "user", "subject_id": user, "host_device_id": host.id,
                "scopes": ["view", "control"]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let mut agent = t.state.hub.subscribe(host.id);
    let (_, body) = authorize_ok(&t, &client, &user_token, host.id, endpoint).await;
    assert_eq!(body["mode"], "PRIVATE_EXISTING");
    let _ = agent.try_recv();

    let ask =
        |mode: &str| json!({ "host_device_id": host.id, "endpoint_id": endpoint, "mode": mode });
    let (status, body) = call_json(
        &t.app,
        client.with_bearer(
            "POST",
            "/v1/sessions/authorize",
            &user_token,
            &ask("SHARED_ASSISTANCE"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mode"], "SHARED_ASSISTANCE");
    match agent.try_recv().unwrap() {
        AgentMessage::DynamicGrant { mode, .. } => {
            assert_eq!(mode, everydesk_core::SessionMode::SharedAssistance);
        }
        other => panic!("mensagem inesperada: {other:?}"),
    }

    let (status, body) = call_json(
        &t.app,
        client.with_bearer(
            "POST",
            "/v1/sessions/authorize",
            &user_token,
            &ask("REMOTE_LOGIN"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "ED-BKD-005");
    let denied: Option<String> = sqlx::query_scalar(
        "SELECT mode FROM session_connections WHERE result = 'denied' AND deny_reason_code = 'ED-BKD-005'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(denied.as_deref(), Some("REMOTE_LOGIN"));
}

async fn user_id(pool: &PgPool, subject: &str) -> Uuid {
    sqlx::query_scalar("SELECT id FROM users WHERE oidc_subject = $1")
        .bind(subject)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn endpoint_id(pool: &PgPool, host: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT id FROM host_endpoints WHERE device_id = $1")
        .bind(host)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrations = false)]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn migrations_are_reversible(pool: PgPool) {
    let exists = |pool: PgPool| async move {
        sqlx::query_scalar::<_, bool>("SELECT to_regclass('public.events') IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    MIGRATOR.run(&pool).await.unwrap();
    assert!(exists(pool.clone()).await);
    MIGRATOR.undo(&pool, 0).await.unwrap();
    assert!(!exists(pool.clone()).await);
    MIGRATOR.run(&pool).await.unwrap();
    assert!(exists(pool).await);
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn events_are_append_only(pool: PgPool) {
    everydesk_cp::audit::record(&pool, "system", "teste", None, json!({}), None)
        .await
        .unwrap();
    assert!(
        sqlx::query("UPDATE events SET type = 'x'")
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM events")
            .execute(&pool)
            .await
            .is_err()
    );
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL everydesk.retention = 'on'")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("DELETE FROM events")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn issue_token(t: &TestApp, body: &Value) -> (StatusCode, Value) {
    call_json(
        &t.app,
        request(
            "POST",
            "/v1/admin/enrollment-tokens",
            Some(&t.admin),
            Some(body),
        ),
    )
    .await
}

async fn enroll_with(t: &TestApp, token: &str) -> (StatusCode, Value) {
    let key = SigningKey::from_bytes(&random_bytes::<32>());
    call_json(
        &t.app,
        request(
            "POST",
            "/v1/devices/enroll",
            None,
            Some(&json!({
                "token": token,
                "public_key": STANDARD.encode(key.verifying_key().to_bytes()),
                "kind": "host", "os": "fedora", "os_version": "44", "logical_hostname": "fedora-maria"
            })),
        ),
    )
    .await
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn token_without_validity_never_expires_and_names_the_device(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let (status, body) = issue_token(
        &t,
        &json!({ "kind": "host", "label": "  Notebook da Maria  " }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(
        body["expires_at"].is_null(),
        "sem valid_hours não há prazo: {body}"
    );
    assert_eq!(body["label"], "Notebook da Maria");
    let token = body["token"].as_str().unwrap().to_owned();
    let expires: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT expires_at FROM enrollment_tokens")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(expires.is_none());

    // Dois anos parado e a limpeza periódica rodando: o cadastro pendente continua valendo.
    sqlx::query("UPDATE enrollment_tokens SET created_at = now() - interval '2 years'")
        .execute(&pool)
        .await
        .unwrap();
    everydesk_cp::retention::run_once(&pool, &t.state.config.retention)
        .await
        .unwrap();
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM enrollment_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        kept, 1,
        "a retenção não apaga o cadastro pendente sem validade"
    );

    let (status, body) = enroll_with(&t, &token).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let device: Uuid = body["device_id"].as_str().unwrap().parse().unwrap();
    let label: Option<String> = sqlx::query_scalar("SELECT label FROM devices WHERE id = $1")
        .bind(device)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(label.as_deref(), Some("Notebook da Maria"));
    assert_eq!(
        enroll_with(&t, &token).await.0,
        StatusCode::UNAUTHORIZED,
        "continua de um só uso"
    );
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn token_with_explicit_validity_still_expires_and_limits_are_enforced(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let (status, body) = issue_token(&t, &json!({ "kind": "host", "valid_hours": 1 })).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body["expires_at"].is_string());
    let token = body["token"].as_str().unwrap().to_owned();
    sqlx::query("UPDATE enrollment_tokens SET expires_at = now() - interval '1 minute'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        enroll_with(&t, &token).await.0,
        StatusCode::UNAUTHORIZED,
        "prazo explícito vence"
    );

    for bad in [
        json!({ "kind": "host", "valid_hours": 0 }),
        json!({ "kind": "host", "valid_hours": 8761 }),
        json!({ "kind": "host", "label": "x".repeat(121) }),
        json!({ "kind": "host", "label": "linha\nquebrada" }),
    ] {
        let (status, body) = issue_token(&t, &bad).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {body}");
    }
    let (status, _) = issue_token(
        &t,
        &json!({ "kind": "host", "valid_hours": 8760, "label": "   " }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "limite superior e nome só de espaços (ignorado)"
    );
    let label: Option<String> =
        sqlx::query_scalar("SELECT label FROM enrollment_tokens ORDER BY created_at DESC LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(label.is_none());
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn revoked_token_without_validity_is_refused(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let (_, body) = issue_token(&t, &json!({ "kind": "host" })).await;
    let token = body["token"].as_str().unwrap().to_owned();
    sqlx::query("UPDATE enrollment_tokens SET revoked_at = now()")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(enroll_with(&t, &token).await.0, StatusCode::UNAUTHORIZED);
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn enrollment_policy_heartbeat_and_device_revocation(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let (status, body) = call_json(
        &t.app,
        request(
            "POST",
            "/v1/admin/enrollment-tokens",
            Some(&t.admin),
            Some(&json!({ "kind": "host" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let token = body["token"].as_str().unwrap().to_owned();
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM enrollment_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_ne!(stored, token.as_bytes(), "o banco guarda só o hash");

    let key = SigningKey::from_bytes(&random_bytes::<32>());
    let enroll_body = json!({
        "token": token, "public_key": STANDARD.encode(key.verifying_key().to_bytes()),
        "kind": "host", "os": "fedora", "os_version": "44"
    });
    let (status, body) = call_json(
        &t.app,
        request("POST", "/v1/devices/enroll", None, Some(&enroll_body)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let host = Device {
        id: body["device_id"].as_str().unwrap().parse().unwrap(),
        key,
    };
    let (status, _) = call_json(
        &t.app,
        request("POST", "/v1/devices/enroll", None, Some(&enroll_body)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "token é de uso único");

    let fetch = host.signed("GET", "/v1/agents/me/policy", None);
    let nonce = fetch.headers()["x-everydesk-nonce"]
        .to_str()
        .unwrap()
        .to_owned();
    let (status, _, bytes) = call(&t.app, fetch).await;
    assert_eq!(status, StatusCode::OK);
    let signed: SignedPolicy = serde_json::from_slice(&bytes).unwrap();
    assert!(everydesk_cp::policy::verify(
        &t.state.keys.public_key(),
        &signed
    ));
    // A resposta só vale para este dispositivo e este pedido.
    assert_eq!(
        (signed.device_id, signed.request_nonce.as_str()),
        (host.id, nonce.as_str())
    );
    assert!(signed.valid_until > OffsetDateTime::now_utc() + time::Duration::minutes(14));

    let replay = host.signed("GET", "/v1/agents/me/policy", None);
    let headers = replay.headers().clone();
    assert_eq!(call(&t.app, replay).await.0, StatusCode::OK);
    let mut again = Request::builder().method("GET").uri("/v1/agents/me/policy");
    for (name, value) in &headers {
        again = again.header(name, value);
    }
    let mut again = again.body(Body::empty()).unwrap();
    again.extensions_mut().insert(peer());
    assert_eq!(
        call(&t.app, again).await.0,
        StatusCode::UNAUTHORIZED,
        "nonce repetido"
    );

    let stale = OffsetDateTime::now_utc().unix_timestamp() - 120;
    assert_eq!(
        call(
            &t.app,
            host.signed_at("GET", "/v1/agents/me/policy", None, stale)
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    let beat = host_heartbeat("SUPPORTED", json!([]));
    let (status, body) = call_json(
        &t.app,
        host.signed("POST", "/v1/agents/me/heartbeat", Some(&beat)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["policy_version"], 1);
    let (capability, audio_in): (String, String) = sqlx::query_as(
        "SELECT private_existing_capability, audio_in_status FROM host_endpoints WHERE device_id = $1",
    )
    .bind(host.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(capability, "SUPPORTED");
    assert_eq!(audio_in, "UNSUPPORTED:ED-AUD-001");

    let mut invalid = host_heartbeat("SUPPORTED", json!([]));
    invalid["endpoints"][0]["spec"]["mode"] = json!("AUTO");
    let (status, _) = call_json(
        &t.app,
        host.signed("POST", "/v1/agents/me/heartbeat", Some(&invalid)),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "AUTO nunca é modo de endpoint"
    );

    let (status, _) = call_json(
        &t.app,
        request(
            "POST",
            &format!("/v1/admin/devices/{}/revoke", host.id),
            Some(&t.admin),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        call(&t.app, host.signed("GET", "/v1/agents/me/policy", None))
            .await
            .0,
        StatusCode::UNAUTHORIZED,
        "dispositivo revogado é recusado na requisição seguinte"
    );
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn authorize_dynamic_grant_revocation_and_propagation(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let user_token = t.idp.token("user-1", &[], true);
    let other_token = t.idp.token("user-2", &[], true);
    assert_eq!(
        call(
            &t.app,
            request("GET", "/v1/sessions", Some(&user_token), None)
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &t.app,
            request("GET", "/v1/sessions", Some(&other_token), None)
        )
        .await
        .0,
        StatusCode::OK
    );
    let user = user_id(&pool, "user-1").await;

    let host = enroll(&t, "host", None).await;
    let beat = host_heartbeat("SUPPORTED", json!([]));
    assert_eq!(
        call(
            &t.app,
            host.signed("POST", "/v1/agents/me/heartbeat", Some(&beat))
        )
        .await
        .0,
        StatusCode::OK
    );
    let client = enroll(&t, "client", Some(user)).await;
    let endpoint = endpoint_id(&pool, host.id).await;
    let authorize = json!({ "host_device_id": host.id, "endpoint_id": endpoint });

    let (status, body) = call_json(
        &t.app,
        client.with_bearer("POST", "/v1/sessions/authorize", &user_token, &authorize),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "ED-POL-001");
    let denied: i64 =
        sqlx::query_scalar("SELECT count(*) FROM session_connections WHERE result = 'denied'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(denied, 1, "negação registrada com motivo");

    let (status, body) = call_json(
        &t.app,
        client.with_bearer("POST", "/v1/sessions/authorize", &other_token, &authorize),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "cliente de outro dono: {body}"
    );

    let (status, body) = call_json(
        &t.app,
        request(
            "POST",
            "/v1/admin/grants",
            Some(&t.admin),
            Some(&json!({
                "subject_type": "user", "subject_id": user, "host_device_id": host.id,
                "scopes": ["view", "control"]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // Agente de antes da T-139, ainda com o modo laboratório no relatório: o CP lê e não nega mais.
    let mut beat = host_heartbeat("SUPPORTED", json!([]));
    beat["capabilities"]["lab_mode"] = json!(true);
    beat["capabilities"]["remediation"] = json!([{
        "code": "ED-POL-003",
        "message": "Modo laboratório ativo: combinações não homologadas liberadas para teste.",
        "detail": null
    }]);
    assert_eq!(
        call(
            &t.app,
            host.signed("POST", "/v1/agents/me/heartbeat", Some(&beat))
        )
        .await
        .0,
        StatusCode::OK
    );

    let mut agent = t.state.hub.subscribe(host.id);
    let (status, body) = call_json(
        &t.app,
        client.with_bearer("POST", "/v1/sessions/authorize", &user_token, &authorize),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let session_id: Uuid = body["session_id"].as_str().unwrap().parse().unwrap();
    assert_eq!(body["mode"], "PRIVATE_EXISTING");
    assert_eq!(body["endpoint"]["port"], 3389);
    let claims = everydesk_cp::tokens::verify(
        body["connection_token"].as_str().unwrap(),
        t.state.keys.decoding_key(),
        "https://cp.test",
        host.id,
    )
    .unwrap();
    assert_eq!(claims.jti, session_id);
    assert_eq!(claims.device, client.id);
    assert_eq!(claims.exp - claims.iat, 300);
    match agent.try_recv().unwrap() {
        AgentMessage::DynamicGrant {
            session_id: granted,
            port,
            source_ip,
            ..
        } => {
            assert_eq!(granted, session_id);
            assert_eq!(port, 3389);
            assert_eq!(source_ip.to_string(), "127.0.0.1");
        }
        other => panic!("mensagem inesperada: {other:?}"),
    }

    let (status, body) = call_json(
        &t.app,
        request("GET", "/v1/sessions?live=true", Some(&other_token), None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body.as_array().unwrap().len(),
        0,
        "usuário não vê sessões alheias"
    );
    let path = format!("/v1/sessions/{session_id}/revoke");
    assert_eq!(
        call(&t.app, request("POST", &path, Some(&other_token), None))
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    let reported = json!([{
        "session_id": session_id, "privacy_state": "PRIVATE_ACTIVE",
        "handoff_state": "PRIVATE_REMOTE_ACTIVE", "mode": "PRIVATE_EXISTING"
    }]);
    let beat = host_heartbeat("SUPPORTED", reported);
    assert_eq!(
        call(
            &t.app,
            host.signed("POST", "/v1/agents/me/heartbeat", Some(&beat))
        )
        .await
        .0,
        StatusCode::OK
    );
    let (status, body) = call_json(
        &t.app,
        request(
            "GET",
            &format!("/v1/sessions/{session_id}"),
            Some(&user_token),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["privacy_state"], "PRIVATE_ACTIVE");
    let transitions: sqlx::types::Json<Value> =
        sqlx::query_scalar("SELECT privacy_transitions FROM session_connections WHERE id = $1")
            .bind(session_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(transitions.0.as_array().unwrap().len(), 1);
    assert_eq!(transitions.0[0]["handoff"], "PRIVATE_REMOTE_ACTIVE");
    assert_eq!(
        call(
            &t.app,
            host.signed("POST", "/v1/agents/me/heartbeat", Some(&beat))
        )
        .await
        .0,
        StatusCode::OK
    );
    let unchanged: i32 = sqlx::query_scalar(
        "SELECT jsonb_array_length(privacy_transitions) FROM session_connections WHERE id = $1",
    )
    .bind(session_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(unchanged, 1, "estado repetido não gera nova transição");

    let (status, body) = call_json(&t.app, request("POST", &path, Some(&user_token), None)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["delivered"], true);
    assert!(matches!(
        agent.try_recv().unwrap(),
        AgentMessage::RevokeSession { session_id: revoked, .. } if revoked == session_id
    ));
    assert_eq!(
        call(&t.app, request("POST", &path, Some(&user_token), None))
            .await
            .0,
        StatusCode::CONFLICT
    );

    let (status, body) = call_json(
        &t.app,
        host.signed(
            "POST",
            &format!("/v1/agents/me/sessions/{session_id}/ended"),
            Some(&json!({ "cause": "revoked", "bytes_in": 10, "bytes_out": 20 })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let propagation = body["revocation_propagation_ms"].as_i64().unwrap();
    assert!(
        (0..5000).contains(&propagation),
        "propagação {propagation} ms"
    );
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn stream_resends_pending_revocations(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let host = enroll(&t, "host", None).await;
    let session: Uuid = sqlx::query_scalar(
        "INSERT INTO session_connections (host_device_id, client_kind, result, revoked_at, last_reported_at) \
         VALUES ($1, 'mstsc', 'reported', now(), now()) RETURNING id",
    )
    .bind(host.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let response = t
        .app
        .clone()
        .oneshot(host.signed("GET", "/v1/agents/me/stream", None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    let mut body = response.into_body();
    let mut text = String::new();
    let read = async {
        while !text.contains("revoke_session") {
            let frame = body.frame().await.unwrap().unwrap();
            text.push_str(std::str::from_utf8(frame.data_ref().unwrap()).unwrap());
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), read)
        .await
        .expect("stream não entregou a revogação pendente");
    assert!(text.contains("event: hello"));
    assert!(text.contains(&session.to_string()));
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn negative_authorization_for_each_role(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let user_token = t.idp.token("user-1", &[], true);
    let operator_token = t.idp.token("op-1", &["ed-operator"], true);
    let admin_no_mfa = t.idp.token("admin-2", &["ed-admin"], false);
    let host = enroll(&t, "host", None).await;
    let token_body = json!({ "kind": "host" });

    assert_eq!(
        call(&t.app, request("GET", "/v1/sessions", None, None))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &t.app,
            request("GET", "/v1/sessions", Some("nao-e-jwt"), None)
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    for token in [&user_token, &operator_token] {
        let (status, _) = call_json(
            &t.app,
            request(
                "POST",
                "/v1/admin/enrollment-tokens",
                Some(token),
                Some(&token_body),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, body) = call_json(
        &t.app,
        request(
            "POST",
            "/v1/admin/enrollment-tokens",
            Some(&admin_no_mfa),
            Some(&token_body),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body["error"]["message"].as_str().unwrap().contains("MFA"));

    let doc = serde_json::to_value(PolicyDocument::defaults(PolicyProfile::Corporate)).unwrap();
    let put = json!({ "name": "nova", "document": doc });
    let policy_path = format!("/v1/policies/{}", Uuid::new_v4());
    assert_eq!(
        call(
            &t.app,
            request("PUT", &policy_path, Some(&operator_token), Some(&put))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &t.app,
            request("GET", "/v1/policies", Some(&user_token), None)
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &t.app,
            request("GET", "/v1/policies", Some(&operator_token), None)
        )
        .await
        .0,
        StatusCode::OK
    );
    let caps_path = format!("/v1/devices/{}/capabilities", host.id);
    assert_eq!(
        call(&t.app, request("GET", &caps_path, Some(&user_token), None))
            .await
            .0,
        StatusCode::NOT_FOUND,
        "sem grant o host é invisível"
    );
    let anonymize = format!("/v1/admin/users/{}/anonymize", Uuid::new_v4());
    assert_eq!(
        call(
            &t.app,
            request("POST", &anonymize, Some(&operator_token), None)
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let revoke = format!("/v1/admin/devices/{}/revoke", host.id);
    assert_eq!(
        call(&t.app, request("POST", &revoke, Some(&user_token), None))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&t.app, request("GET", "/v1/me/export", None, None))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    let authorize = json!({ "host_device_id": host.id, "endpoint_id": Uuid::new_v4() });
    let (status, _) = call_json(
        &t.app,
        host.with_bearer("POST", "/v1/sessions/authorize", &user_token, &authorize),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "host não autoriza sessões como cliente"
    );
    let client = enroll(&t, "client", None).await;
    assert_eq!(
        call(&t.app, client.signed("GET", "/v1/agents/me/policy", None))
            .await
            .0,
        StatusCode::FORBIDDEN,
        "cliente não recebe política de host"
    );
    let (status, _) = call_json(
        &t.app,
        client.signed("POST", "/v1/sessions/authorize", Some(&authorize)),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "authorize exige também o bearer do usuário"
    );
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn policies_are_validated_versioned_and_pushed(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let id = Uuid::new_v4();
    let path = format!("/v1/policies/{id}");
    let mut doc = serde_json::to_value(PolicyDocument::defaults(PolicyProfile::Corporate)).unwrap();
    doc["share_requires_remote_consent"] = json!(false);
    let (status, body) = call_json(
        &t.app,
        request(
            "PUT",
            &path,
            Some(&t.admin),
            Some(&json!({ "name": "rh", "document": doc })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("share_requires_remote_consent")
    );

    let doc = serde_json::to_value(PolicyDocument::defaults(PolicyProfile::Corporate)).unwrap();
    let (status, body) = call_json(
        &t.app,
        request(
            "PUT",
            &path,
            Some(&t.admin),
            Some(&json!({ "name": "rh", "document": doc })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["version"], 1);

    let host = enroll(&t, "host", None).await;
    let (status, _) = call_json(
        &t.app,
        request(
            "PUT",
            &format!("/v1/admin/devices/{}/policy", host.id),
            Some(&t.admin),
            Some(&json!({ "policy_id": id })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let mut agent = t.state.hub.subscribe(host.id);
    let mut doc = serde_json::to_value(PolicyDocument::defaults(PolicyProfile::Corporate)).unwrap();
    doc["share_max_minutes"] = json!(30);
    let (status, body) = call_json(
        &t.app,
        request(
            "PUT",
            &path,
            Some(&t.admin),
            Some(&json!({ "document": doc })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["version"], 2);
    assert!(matches!(
        agent.try_recv().unwrap(),
        AgentMessage::PolicyChanged { policy_id, version: 2 } if policy_id == id
    ));
    let (_, _, bytes) = call(&t.app, host.signed("GET", "/v1/agents/me/policy", None)).await;
    let signed: SignedPolicy = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(signed.policy.version, 2);
    assert_eq!(signed.policy.share_max_minutes, 30);
    // O id que o agente usa no anti-rollback é o assinado, o da política atribuída.
    assert_eq!(signed.policy_id, id);
    let versions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM policy_versions WHERE policy_id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(versions, 2);
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn agent_events_are_redacted_and_bounded(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let host = enroll(&t, "host", None).await;
    let now = OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let batch = json!({ "events": [{
        "ts": now, "type": "session.started", "target": "session:abc",
        "data": { "code": "ED-PRIV-002", "password": "hunter2", "nested": { "token": "abc" } },
        "source_ip": "198.51.100.20"
    }]});
    let (status, body) = call_json(
        &t.app,
        host.signed("POST", "/v1/agents/me/events", Some(&batch)),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let data: sqlx::types::Json<Value> =
        sqlx::query_scalar("SELECT data FROM events WHERE type = 'session.started'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let text = data.0.to_string();
    assert!(
        !text.contains("hunter2") && !text.contains("\"abc\""),
        "{text}"
    );
    assert_eq!(data.0["code"], "ED-PRIV-002");

    let too_many: Vec<Value> = (0..501)
        .map(|_| json!({ "ts": now, "type": "x" }))
        .collect();
    let (status, _) = call_json(
        &t.app,
        host.signed(
            "POST",
            "/v1/agents/me/events",
            Some(&json!({ "events": too_many })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn retention_purges_and_truncates_ips(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let host = enroll(&t, "host", None).await;
    for (age_days, ip) in [
        (200, "192.0.2.77"),
        (100, "192.0.2.78"),
        (100, "2001:db8:1:2::5"),
        (10, "192.0.2.79"),
    ] {
        sqlx::query(
            "INSERT INTO events (ts, actor, type, source_ip) \
             VALUES (now() - make_interval(days => $1), 'system', 'teste', $2::inet)",
        )
        .bind(age_days)
        .bind(ip)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO session_connections (host_device_id, client_kind, result, started_at, ended_at, source_ip) VALUES \
         ($1, 'mstsc', 'reported', now() - interval '100 days', now() - interval '100 days', '203.0.113.9'), \
         ($1, 'mstsc', 'reported', now() - interval '200 days', now() - interval '200 days', '203.0.113.10')",
    )
    .bind(host.id)
    .execute(&pool)
    .await
    .unwrap();

    let report = everydesk_cp::retention::run_once(&pool, &t.state.config.retention)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(report.events_deleted, 1);
    assert_eq!(report.event_ips_truncated, 2);
    assert_eq!(report.sessions_deleted, 1);
    assert_eq!(report.session_ips_truncated, 1);
    let ips: Vec<String> =
        sqlx::query_scalar("SELECT source_ip::text FROM events WHERE type = 'teste' ORDER BY ts")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        ips,
        vec!["192.0.2.0/24", "2001:db8:1::/48", "192.0.2.79/32"]
    );
    let session_ip: String = sqlx::query_scalar("SELECT source_ip::text FROM session_connections")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(session_ip, "203.0.113.0/24");
    let again = everydesk_cp::retention::run_once(&pool, &t.state.config.retention)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        again.event_ips_truncated, 0,
        "não retrunca o que já foi truncado"
    );
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn export_and_anonymization_respect_the_subject(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let alice = t.idp.token("alice", &[], true);
    let bob = t.idp.token("bob", &[], true);
    for token in [&alice, &bob] {
        assert_eq!(
            call(&t.app, request("GET", "/v1/me/export", Some(token), None))
                .await
                .0,
            StatusCode::OK
        );
    }
    let alice_id = user_id(&pool, "alice").await;
    let bob_id = user_id(&pool, "bob").await;
    let host = enroll(&t, "host", None).await;
    for (user, ip) in [(alice_id, "198.51.100.1"), (bob_id, "198.51.100.2")] {
        sqlx::query(
            "INSERT INTO session_connections (user_id, host_device_id, client_kind, result, source_ip) \
             VALUES ($1, $2, 'everydesk', 'authorized', $3::inet)",
        )
        .bind(user)
        .bind(host.id)
        .bind(ip)
        .execute(&pool)
        .await
        .unwrap();
        everydesk_cp::audit::record(
            &pool,
            &format!("user:{user}"),
            "teste.titular",
            None,
            json!({}),
            Some(ip.parse().unwrap()),
        )
        .await
        .unwrap();
    }

    everydesk_cp::audit::record(
        &pool,
        &format!("user:{alice_id}"),
        "grant.created",
        Some(&format!("user:{bob_id}")),
        json!({ "subject_id": bob_id, "subject_type": "user" }),
        None,
    )
    .await
    .unwrap();
    let (status, headers, bytes) =
        call(&t.app, request("GET", "/v1/me/export", Some(&alice), None)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .contains("attachment")
    );
    let export: Value = serde_json::from_slice(&bytes).unwrap();
    let text = export.to_string();
    assert_eq!(export["user"]["oidc_subject"], "alice");
    assert!(text.contains("198.51.100.1"));
    assert!(
        !text.contains("198.51.100.2") && !text.contains(&bob_id.to_string()),
        "sem dados de terceiros"
    );
    assert_eq!(export["sessions"].as_array().unwrap().len(), 1);

    let (status, _) = call_json(
        &t.app,
        request(
            "POST",
            &format!("/v1/admin/users/{alice_id}/anonymize"),
            Some(&t.admin),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (subject, name, status): (String, Option<String>, String) =
        sqlx::query_as("SELECT oidc_subject, display_name, status FROM users WHERE id = $1")
            .bind(alice_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(subject.starts_with("anonimizado:"));
    assert!(name.is_none());
    assert_eq!(status, "anonymized");
    let leftover: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE actor = $1 AND source_ip IS NOT NULL",
    )
    .bind(format!("user:{alice_id}"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(leftover, 0);
    let bob_ip: Option<String> =
        sqlx::query_scalar("SELECT host(source_ip) FROM session_connections WHERE user_id = $1")
            .bind(bob_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        bob_ip.as_deref(),
        Some("198.51.100.2"),
        "dados de outros titulares intactos"
    );
    assert_eq!(
        call(&t.app, request("GET", "/v1/sessions", Some(&alice), None))
            .await
            .0,
        StatusCode::OK
    );
    assert_ne!(
        user_id(&pool, "alice").await,
        alice_id,
        "novo login não reidentifica o titular"
    );
}

async fn enrolled_label(pool: &PgPool, device: Uuid) -> Option<String> {
    sqlx::query_scalar(
        "SELECT data->>'label' FROM events WHERE type = 'device.enrolled' AND actor = $1",
    )
    .bind(format!("device:{device}"))
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn anonymization_clears_names_given_at_enrollment(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let maria = t.idp.token("maria", &[], true);
    assert_eq!(
        call(&t.app, request("GET", "/v1/me/export", Some(&maria), None))
            .await
            .0,
        StatusCode::OK
    );
    let maria_id = user_id(&pool, "maria").await;
    let mut tokens = Vec::new();
    for body in [
        json!({ "kind": "host", "owner_user_id": maria_id, "label": "Notebook da Maria" }),
        json!({ "kind": "client", "owner_user_id": maria_id, "label": "Celular da Maria" }),
        json!({ "kind": "host", "label": "Sala de reunião" }),
    ] {
        let (status, created) = issue_token(&t, &body).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        tokens.push(created["id"].as_str().unwrap().parse::<Uuid>().unwrap());
    }
    let (status, created) = issue_token(
        &t,
        &json!({ "kind": "host", "owner_user_id": maria_id, "label": "Desktop da Maria" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (status, body) = enroll_with(&t, created["token"].as_str().unwrap()).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let device: Uuid = body["device_id"].as_str().unwrap().parse().unwrap();
    let (status, export) =
        call_json(&t.app, request("GET", "/v1/me/export", Some(&maria), None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        export["devices"][0]["label"], "Desktop da Maria",
        "a exportação traz o nome do cadastro: {export}"
    );
    assert_eq!(
        enrolled_label(&pool, device).await.as_deref(),
        Some("Desktop da Maria")
    );

    let (status, _) = call_json(
        &t.app,
        request(
            "POST",
            &format!("/v1/admin/users/{maria_id}/anonymize"),
            Some(&t.admin),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        enrolled_label(&pool, device).await,
        None,
        "o evento do cadastro também perde o nome"
    );
    let mut event_labels = Vec::new();
    for id in &tokens {
        let label: Option<String> = sqlx::query_scalar(
            "SELECT data->>'label' FROM events \
             WHERE type = 'enrollment_token.created' AND target = $1",
        )
        .bind(format!("enrollment_token:{id}"))
        .fetch_one(&pool)
        .await
        .unwrap();
        event_labels.push(label);
    }
    assert_eq!(
        event_labels,
        [None, None, Some("Sala de reunião".to_owned())],
        "só os eventos dos tokens do titular perdem o nome"
    );
    let device_label: Option<String> =
        sqlx::query_scalar("SELECT label FROM devices WHERE id = $1")
            .bind(device)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        device_label.is_none(),
        "o nome do cadastro identifica o titular: {device_label:?}"
    );
    let mut labels = Vec::new();
    for id in &tokens {
        let label: Option<String> =
            sqlx::query_scalar("SELECT label FROM enrollment_tokens WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        labels.push(label);
    }
    assert_eq!(
        labels,
        [None, None, Some("Sala de reunião".to_owned())],
        "só os tokens do titular perdem o nome"
    );
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn console_requires_session_csrf_and_security_headers(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let response = t
        .app
        .clone()
        .oneshot(request("GET", "/console/", None, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/console/login");

    let admin_id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (oidc_issuer, oidc_subject, display_name) VALUES ('https://idp.test/realms/ed', 'adm', 'Admin') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let roles = BTreeSet::from([Role::Admin, Role::User]);
    let cookie_value = everydesk_cp::console::create_session(&pool, admin_id, &roles, true, 8)
        .await
        .unwrap();
    let cookie = format!("{}={cookie_value}", everydesk_cp::console::SESSION_COOKIE);
    let page = |path: &str| {
        let mut req = request("GET", path, None, None);
        req.headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        req
    };
    let (status, headers, bytes) = call(&t.app, page("/console/")).await;
    assert_eq!(status, StatusCode::OK);
    let csp = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
    assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert!(headers.contains_key(header::STRICT_TRANSPORT_SECURITY));
    let html = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(html.contains("Painel"));
    let csrf: String =
        sqlx::query_scalar("SELECT csrf_token FROM console_sessions WHERE user_id = $1")
            .bind(admin_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(html.contains(&csrf), "formulários carregam o token CSRF");

    for path in [
        "/console/hosts",
        "/console/sessions",
        "/console/sessions/live",
        "/console/policies",
        "/console/devices",
        "/console/users",
        "/console/audit?type=console",
    ] {
        assert_eq!(call(&t.app, page(path)).await.0, StatusCode::OK, "{path}");
    }

    let form = |path: &str, body: String| {
        let mut req = Request::builder()
            .method("POST")
            .uri(path)
            .header(header::COOKIE, cookie.clone())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        req.extensions_mut().insert(peer());
        req
    };
    let (status, _, _) = call(&t.app, form("/console/devices/tokens", "kind=host".into())).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "sem token CSRF");
    let (status, _, _) = call(
        &t.app,
        form(
            "/console/devices/tokens",
            "kind=host&csrf_token=errado".into(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "token CSRF inválido");
    let (status, _, bytes) = call(
        &t.app,
        form(
            "/console/devices/tokens",
            format!("kind=host&valid_hours=2&csrf_token={csrf}"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(
        String::from_utf8_lossy(&bytes).contains("edt_"),
        "token exibido uma única vez"
    );

    let policy: Uuid = sqlx::query_scalar("SELECT id FROM policies WHERE is_default")
        .fetch_one(&pool)
        .await
        .unwrap();
    let mut doc = serde_json::to_value(PolicyDocument::defaults(PolicyProfile::Corporate)).unwrap();
    doc["lock_on_disconnect"] = json!(false);
    let body = serde_html_form::to_string([
        ("csrf_token", csrf.as_str()),
        ("document", &doc.to_string()),
    ])
    .unwrap();
    let (status, _, bytes) = call(&t.app, form(&format!("/console/policies/{policy}"), body)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(String::from_utf8_lossy(&bytes).contains("lock_on_disconnect"));

    let doc = serde_json::to_value(PolicyDocument::defaults(PolicyProfile::Corporate)).unwrap();
    let body = serde_html_form::to_string([
        ("csrf_token", csrf.as_str()),
        ("document", &doc.to_string()),
    ])
    .unwrap();
    let (status, headers, _) =
        call(&t.app, form(&format!("/console/policies/{policy}"), body)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        headers[header::LOCATION],
        format!("/console/policies/{policy}?saved=2").as_str()
    );

    let operator_id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (oidc_issuer, oidc_subject) VALUES ('https://idp.test/realms/ed', 'op') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let operator_cookie = everydesk_cp::console::create_session(
        &pool,
        operator_id,
        &BTreeSet::from([Role::Operator, Role::User]),
        true,
        8,
    )
    .await
    .unwrap();
    let operator_csrf: String =
        sqlx::query_scalar("SELECT csrf_token FROM console_sessions WHERE user_id = $1")
            .bind(operator_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut req = form(
        "/console/devices/tokens",
        format!("kind=host&csrf_token={operator_csrf}"),
    );
    req.headers_mut().insert(
        header::COOKIE,
        format!(
            "{}={operator_cookie}",
            everydesk_cp::console::SESSION_COOKIE
        )
        .parse()
        .unwrap(),
    );
    assert_eq!(
        call(&t.app, req).await.0,
        StatusCode::FORBIDDEN,
        "operador não gera tokens"
    );
}

/// IdP mínimo para o fluxo Authorization Code + PKCE: descoberta, JWKS e token endpoint que
/// confere o `code_verifier` contra o `code_challenge` recebido na autorização.
/// Código de autorização emitido pelo IdP simulado: desafio PKCE, nonce e papéis do usuário.
struct PendingCode {
    challenge: String,
    nonce: String,
    roles: Vec<String>,
}

type PendingCodes =
    std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, PendingCode>>>;

#[derive(Clone)]
struct MockIdp {
    issuer: String,
    key: std::sync::Arc<SigningKey>,
    codes: PendingCodes,
}

impl MockIdp {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let idp = Self {
            issuer,
            key: std::sync::Arc::new(SigningKey::from_bytes(&random_bytes::<32>())),
            codes: Default::default(),
        };
        let discovery = json!({
            "issuer": idp.issuer,
            "authorization_endpoint": format!("{}/auth", idp.issuer),
            "token_endpoint": format!("{}/token", idp.issuer),
            "jwks_uri": format!("{}/jwks", idp.issuer),
        });
        let jwks = serde_json::to_value(
            TestIdp {
                key: (*idp.key).clone(),
            }
            .jwks(),
        )
        .unwrap();
        let token_idp = idp.clone();
        let app = Router::new()
            .route(
                "/.well-known/openid-configuration",
                axum::routing::get(move || async move { axum::Json(discovery) }),
            )
            .route(
                "/jwks",
                axum::routing::get(move || async move { axum::Json(jwks) }),
            )
            .route(
                "/token",
                axum::routing::post(
                    move |axum::Form(form): axum::Form<
                        std::collections::HashMap<String, String>,
                    >| async move { token_idp.token(&form) },
                ),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        idp
    }

    fn token(&self, form: &std::collections::HashMap<String, String>) -> axum::response::Response {
        use axum::response::IntoResponse;
        let entry = form
            .get("code")
            .and_then(|code| self.codes.lock().unwrap().remove(code));
        let Some(PendingCode {
            challenge,
            nonce,
            roles,
        }) = entry
        else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let verifier = form.get("code_verifier").cloned().unwrap_or_default();
        let computed = URL_SAFE_NO_PAD.encode(everydesk_cp::keys::sha256(verifier.as_bytes()));
        if computed != challenge
            || form.get("grant_type").map(String::as_str) != Some("authorization_code")
            || form.get("redirect_uri").map(String::as_str)
                != Some("https://cp.test/console/callback")
        {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let now = jsonwebtoken::get_current_timestamp();
        let claims = json!({
            "iss": self.issuer, "aud": "everydesk-console", "sub": "console-admin",
            "name": "Admin do Console", "iat": now, "exp": now + 300, "nonce": nonce,
            "roles": roles, "amr": ["pwd", "otp"]
        });
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("k1".into());
        let der = self.key.to_pkcs8_der().unwrap();
        let id_token =
            jsonwebtoken::encode(&header, &claims, &EncodingKey::from_ed_der(der.as_bytes()))
                .unwrap();
        axum::Json(
            json!({ "id_token": id_token, "access_token": "não-usado", "token_type": "Bearer" }),
        )
        .into_response()
    }
}

fn cookie_pair(headers: &HeaderMap, name: &str) -> Option<(String, String)> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with(&format!("{name}=")))
        .map(|value| {
            let pair = value.split(';').next().unwrap();
            (pair.to_owned(), value.to_owned())
        })
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn console_login_uses_pkce_state_binding_and_strict_cookie(pool: PgPool) {
    everydesk_cp::install_crypto_provider();
    let idp = MockIdp::start().await;
    let config: Config =
        toml::from_str(&CONFIG.replace("https://idp.test/realms/ed", &idp.issuer)).unwrap();
    let oidc = OidcVerifier::new(config.oidc.clone(), reqwest::Client::new());
    everydesk_cp::policy::ensure_default(&pool, PolicyProfile::Corporate)
        .await
        .unwrap();
    let state = AppState::new(
        config,
        pool.clone(),
        pool.clone(),
        CpKeys::generate().unwrap(),
        oidc,
    );
    let app = everydesk_cp::router(state);

    let start_login = |roles: Vec<String>| {
        let app = app.clone();
        let idp = idp.clone();
        async move {
            let (status, headers, _) =
                call(&app, request("GET", "/console/login", None, None)).await;
            assert_eq!(status, StatusCode::SEE_OTHER);
            let location =
                reqwest::Url::parse(headers[header::LOCATION].to_str().unwrap()).unwrap();
            assert!(
                location
                    .as_str()
                    .starts_with(&format!("{}/auth?", idp.issuer))
            );
            let params: std::collections::HashMap<String, String> =
                location.query_pairs().into_owned().collect();
            assert_eq!(params["code_challenge_method"], "S256");
            assert_eq!(params["response_type"], "code");
            assert!(
                !params.contains_key("prompt"),
                "login comum aproveita a sessão SSO"
            );
            let (login_cookie, raw) =
                cookie_pair(&headers, everydesk_cp::console::LOGIN_COOKIE).unwrap();
            assert!(
                raw.contains("HttpOnly") && raw.contains("Secure") && raw.contains("SameSite=Lax")
            );
            let code = format!("code-{}", Uuid::new_v4());
            idp.codes.lock().unwrap().insert(
                code.clone(),
                PendingCode {
                    challenge: params["code_challenge"].clone(),
                    nonce: params["nonce"].clone(),
                    roles,
                },
            );
            (login_cookie, params["state"].clone(), code)
        }
    };
    let callback = |cookie: &str, state: &str, code: &str| {
        let mut req = request(
            "GET",
            &format!("/console/callback?code={code}&state={state}"),
            None,
            None,
        );
        req.headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        req
    };

    let (cookie, login_state, code) = start_login(vec!["ed-admin".into()]).await;
    let (status, _, _) = call(&app, callback(&cookie, "state-forjado", &code)).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "state precisa casar com o cookie do navegador"
    );

    let (status, headers, bytes) = call(&app, callback(&cookie, &login_state, &code)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    assert!(String::from_utf8_lossy(&bytes).contains("http-equiv=\"refresh\""));
    let (session_cookie, raw) =
        cookie_pair(&headers, everydesk_cp::console::SESSION_COOKIE).unwrap();
    for attribute in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
        assert!(
            raw.contains(attribute),
            "cookie de sessão sem {attribute}: {raw}"
        );
    }
    let mut dashboard = request("GET", "/console/", None, None);
    dashboard
        .headers_mut()
        .insert(header::COOKIE, session_cookie.parse().unwrap());
    assert_eq!(call(&app, dashboard).await.0, StatusCode::OK);

    let (status, _, _) = call(&app, callback(&cookie, &login_state, &code)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "state é de uso único");

    let (cookie, login_state, code) = start_login(vec![]).await;
    let (status, headers, _) = call(&app, callback(&cookie, &login_state, &code)).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "console restrito a admin/operador"
    );
    assert!(cookie_pair(&headers, everydesk_cp::console::SESSION_COOKIE).is_none());
}

async fn pool_with_role(pool: &PgPool, set_role: &'static str) -> PgPool {
    let options = (*pool.connect_options()).clone();
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |conn, _meta| {
            Box::pin(async move {
                sqlx::query(set_role).execute(conn).await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await
        .unwrap()
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn console_reauth_forces_a_new_idp_login(pool: PgPool) {
    everydesk_cp::install_crypto_provider();
    let idp = MockIdp::start().await;
    let config: Config =
        toml::from_str(&CONFIG.replace("https://idp.test/realms/ed", &idp.issuer)).unwrap();
    let oidc = OidcVerifier::new(config.oidc.clone(), reqwest::Client::new());
    let state = AppState::new(
        config,
        pool.clone(),
        pool.clone(),
        CpKeys::generate().unwrap(),
        oidc,
    );
    let app = everydesk_cp::router(state);
    // Depois do 403 por falta de MFA, a nova tentativa obriga o IdP a autenticar de novo.
    let (status, headers, _) =
        call(&app, request("GET", "/console/login?reauth=1", None, None)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = reqwest::Url::parse(headers[header::LOCATION].to_str().unwrap()).unwrap();
    let params: std::collections::HashMap<String, String> =
        location.query_pairs().into_owned().collect();
    assert_eq!(params.get("prompt").map(String::as_str), Some("login"));
}
#[sqlx::test(migrations = false)]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn split_roles_keep_events_append_only_and_allow_retention(pool: PgPool) {
    // Papéis são globais no cluster: a criação tolera execuções anteriores ou paralelas.
    for statement in [
        "DO $$ BEGIN CREATE ROLE everydesk_app NOLOGIN; \
         EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$",
        "DO $$ BEGIN CREATE ROLE everydesk_retention NOLOGIN; \
         EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$",
    ] {
        sqlx::query(statement).execute(&pool).await.unwrap();
    }
    MIGRATOR.run(&pool).await.unwrap();
    let app = pool_with_role(&pool, "SET ROLE everydesk_app").await;
    let retention = pool_with_role(&pool, "SET ROLE everydesk_retention").await;

    everydesk_cp::audit::record(
        &app,
        "system",
        "teste",
        None,
        json!({}),
        Some("192.0.2.1".parse().unwrap()),
    )
    .await
    .unwrap();
    let mut tx = app.begin().await.unwrap();
    sqlx::query("SET LOCAL everydesk.retention = 'on'")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(
        sqlx::query("UPDATE events SET source_ip = NULL")
            .execute(&mut *tx)
            .await
            .is_err(),
        "o papel da aplicação não altera events nem ligando o GUC"
    );
    drop(tx);
    assert!(
        !everydesk_cp::retention::check_privileges(&app)
            .await
            .unwrap()
    );
    assert!(
        everydesk_cp::retention::check_privileges(&retention)
            .await
            .unwrap()
    );

    everydesk_cp::install_crypto_provider();
    let config: Config = toml::from_str(CONFIG).unwrap();
    let idp = TestIdp {
        key: SigningKey::from_bytes(&random_bytes::<32>()),
    };
    let oidc =
        OidcVerifier::with_static_keys(config.oidc.clone(), reqwest::Client::new(), idp.jwks());
    let state = AppState::new(
        config,
        app.clone(),
        retention.clone(),
        CpKeys::generate().unwrap(),
        oidc,
    );
    let report = everydesk_cp::retention::run_once(&retention, &state.config.retention)
        .await
        .unwrap();
    assert!(report.is_some(), "o papel de retenção executa o expurgo");

    let user: Uuid = sqlx::query_scalar(
        "INSERT INTO users (oidc_issuer, oidc_subject, display_name) VALUES ('https://idp', 'fulano', 'Fulano') RETURNING id",
    )
    .fetch_one(&app)
    .await
    .unwrap();
    let admin: Uuid = sqlx::query_scalar(
        "INSERT INTO users (oidc_issuer, oidc_subject) VALUES ('https://idp', 'adm') RETURNING id",
    )
    .fetch_one(&app)
    .await
    .unwrap();
    everydesk_cp::audit::record(
        &app,
        &format!("user:{user}"),
        "teste.titular",
        None,
        json!({}),
        Some("198.51.100.9".parse().unwrap()),
    )
    .await
    .unwrap();
    everydesk_cp::audit::anonymize_user(&state, user, admin)
        .await
        .unwrap();
    let leftover: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE actor = $1 AND source_ip IS NOT NULL",
    )
    .bind(format!("user:{user}"))
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(leftover, 0, "anonimização funciona com o papel de retenção");
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn retention_keeps_unconfirmed_revocations_and_reopens_lost_sessions(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let host = enroll(&t, "host", None).await;
    let revoked: Uuid = sqlx::query_scalar(
        "INSERT INTO session_connections (host_device_id, client_kind, result, started_at, last_reported_at, revoked_at) \
         VALUES ($1, 'mstsc', 'reported', now() - interval '3 hours', now() - interval '2 hours', now() - interval '1 hour') \
         RETURNING id",
    )
    .bind(host.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let lost: Uuid = sqlx::query_scalar(
        "INSERT INTO session_connections (host_device_id, client_kind, result, started_at, last_reported_at) \
         VALUES ($1, 'mstsc', 'reported', now() - interval '3 hours', now() - interval '2 hours') RETURNING id",
    )
    .bind(host.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    everydesk_cp::retention::run_once(&pool, &t.state.config.retention)
        .await
        .unwrap()
        .unwrap();
    let state_of = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (bool, Option<String>)>(
                "SELECT ended_at IS NULL, end_cause FROM session_connections WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(
        state_of(revoked).await,
        (true, None),
        "revogação pendente continua aberta"
    );
    assert_eq!(state_of(lost).await, (false, Some("agent_lost".into())));

    let beat = host_heartbeat(
        "SUPPORTED",
        json!([{ "session_id": lost, "privacy_state": "PRIVATE_ACTIVE" }]),
    );
    assert_eq!(
        call(
            &t.app,
            host.signed("POST", "/v1/agents/me/heartbeat", Some(&beat))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        state_of(lost).await,
        (true, None),
        "o agente reportou: sessão reaberta"
    );
    assert_eq!(
        state_of(revoked).await,
        (false, Some("not_reported".into())),
        "o agente não tem mais a sessão revogada"
    );

    let duplicated = host_heartbeat(
        "SUPPORTED",
        json!([
            { "session_id": lost, "privacy_state": "PRIVATE_ACTIVE" },
            { "session_id": lost, "privacy_state": "PRIVATE_ACTIVE" }
        ]),
    );
    assert_eq!(
        call(
            &t.app,
            host.signed("POST", "/v1/agents/me/heartbeat", Some(&duplicated))
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

// ---------------------------------------------------------------------------------------------
// T-405: revogação alcança liberações ainda não usadas e sessões encerradas com liberação vigente.
// T-407: gateways, certificados fixados e monitoramento no console. T-411: canal assinado.
// ---------------------------------------------------------------------------------------------

async fn heartbeat_ok(t: &TestApp, host: &Device, beat: &Value) {
    let (status, body) = call_json(
        &t.app,
        host.signed("POST", "/v1/agents/me/heartbeat", Some(beat)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn grant_for(t: &TestApp, user: Uuid, host: Uuid) -> Uuid {
    let (status, body) = call_json(
        &t.app,
        request(
            "POST",
            "/v1/admin/grants",
            Some(&t.admin),
            Some(&json!({
                "subject_type": "user", "subject_id": user, "host_device_id": host,
                "scopes": ["view", "control"]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["id"].as_str().unwrap().parse().unwrap()
}

async fn authorize(
    t: &TestApp,
    client: &Device,
    token: &str,
    host: Uuid,
    endpoint: Uuid,
) -> (StatusCode, Value) {
    let body = json!({ "host_device_id": host, "endpoint_id": endpoint });
    call_json(
        &t.app,
        client.with_bearer("POST", "/v1/sessions/authorize", token, &body),
    )
    .await
}

async fn authorize_ok(
    t: &TestApp,
    client: &Device,
    token: &str,
    host: Uuid,
    endpoint: Uuid,
) -> (Uuid, Value) {
    let (status, body) = authorize(t, client, token, host, endpoint).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    (body["session_id"].as_str().unwrap().parse().unwrap(), body)
}

fn expect_grant(agent: &mut tokio::sync::broadcast::Receiver<AgentMessage>, session: Uuid) {
    match agent.try_recv().unwrap() {
        AgentMessage::DynamicGrant { session_id, .. } => assert_eq!(session_id, session),
        other => panic!("esperava dynamic_grant de {session}: {other:?}"),
    }
}

fn expect_revoke(agent: &mut tokio::sync::broadcast::Receiver<AgentMessage>, session: Uuid) {
    match agent.try_recv().unwrap() {
        AgentMessage::RevokeSession { session_id, .. } => assert_eq!(session_id, session),
        other => panic!("esperava revoke_session de {session}: {other:?}"),
    }
}

async fn status_of(
    t: &TestApp,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> StatusCode {
    call(&t.app, request(method, path, token, body)).await.0
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn revocations_reach_unused_and_ended_grants(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let user_token = t.idp.token("user-1", &[], true);
    assert_eq!(
        status_of(&t, "GET", "/v1/sessions", Some(&user_token), None).await,
        StatusCode::OK
    );
    let user = user_id(&pool, "user-1").await;
    let host = enroll(&t, "host", None).await;
    heartbeat_ok(&t, &host, &host_heartbeat("SUPPORTED", json!([]))).await;
    let endpoint = endpoint_id(&pool, host.id).await;
    let grant = grant_for(&t, user, host.id).await;
    let mut agent = t.state.hub.subscribe(host.id);

    // Cliente revogado: a liberação ainda não usada também é revogada no host.
    let client = enroll(&t, "client", Some(user)).await;
    let (unused, _) = authorize_ok(&t, &client, &user_token, host.id, endpoint).await;
    expect_grant(&mut agent, unused);
    let path = format!("/v1/admin/devices/{}/revoke", client.id);
    assert_eq!(
        status_of(&t, "POST", &path, Some(&t.admin), None).await,
        StatusCode::NO_CONTENT
    );
    expect_revoke(&mut agent, unused);

    // Grant revogado: alcança a sessão já encerrada cuja liberação ainda vale.
    let client2 = enroll(&t, "client", Some(user)).await;
    let (ended, _) = authorize_ok(&t, &client2, &user_token, host.id, endpoint).await;
    expect_grant(&mut agent, ended);
    let reported = json!([{ "session_id": ended, "privacy_state": "PRIVATE_ACTIVE" }]);
    heartbeat_ok(&t, &host, &host_heartbeat("SUPPORTED", reported)).await;
    heartbeat_ok(&t, &host, &host_heartbeat("SUPPORTED", json!([]))).await;
    let is_ended: bool =
        sqlx::query_scalar("SELECT ended_at IS NOT NULL FROM session_connections WHERE id = $1")
            .bind(ended)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(is_ended, "o agente deixou de reportar a sessão");
    let path = format!("/v1/admin/grants/{grant}");
    assert_eq!(
        status_of(&t, "DELETE", &path, Some(&t.admin), None).await,
        StatusCode::NO_CONTENT
    );
    expect_revoke(&mut agent, ended);
    let path = format!("/v1/sessions/{ended}/revoke");
    assert_eq!(
        status_of(&t, "POST", &path, Some(&user_token), None).await,
        StatusCode::CONFLICT,
        "revogação é idempotente"
    );

    // Usuário desativado: revoga a liberação, recusa o bearer; a reativação devolve o acesso.
    grant_for(&t, user, host.id).await;
    let (pending, _) = authorize_ok(&t, &client2, &user_token, host.id, endpoint).await;
    expect_grant(&mut agent, pending);
    let disable = format!("/v1/admin/users/{user}/disable");
    assert_eq!(
        status_of(&t, "POST", &disable, Some(&t.admin), None).await,
        StatusCode::NO_CONTENT
    );
    expect_revoke(&mut agent, pending);
    let (status, _) = authorize(&t, &client2, &user_token, host.id, endpoint).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "usuário desativado");
    assert_eq!(
        status_of(&t, "POST", &disable, Some(&t.admin), None).await,
        StatusCode::CONFLICT
    );
    let enable = format!("/v1/admin/users/{user}/enable");
    assert_eq!(
        status_of(&t, "POST", &enable, Some(&t.admin), None).await,
        StatusCode::NO_CONTENT
    );
    let (last, _) = authorize_ok(&t, &client2, &user_token, host.id, endpoint).await;
    expect_grant(&mut agent, last);

    // Host revogado: cada sessão é revogada antes do `device_revoked` fechar o stream.
    let path = format!("/v1/admin/devices/{}/revoke", host.id);
    assert_eq!(
        status_of(&t, "POST", &path, Some(&t.admin), None).await,
        StatusCode::NO_CONTENT
    );
    expect_revoke(&mut agent, last);
    assert!(matches!(
        agent.try_recv().unwrap(),
        AgentMessage::DeviceRevoked
    ));
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE type IN ('user.disabled', 'user.enabled')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 2);
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn stream_resends_revocation_while_grant_is_live(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let host = enroll(&t, "host", None).await;
    let insert = |valid: &'static str| {
        let pool = pool.clone();
        let host = host.id;
        async move {
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO session_connections (host_device_id, client_kind, result, revoked_at, ended_at, \
                     grant_valid_until) \
                 VALUES ($1, 'everydesk', 'authorized', now(), now(), now() + $2::interval) RETURNING id",
            )
            .bind(host)
            .bind(valid)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    // A expirada entra antes: se fosse reenviada, chegaria antes da vigente.
    let expired = insert("-1 minute").await;
    let live = insert("5 minutes").await;
    let response = t
        .app
        .clone()
        .oneshot(host.signed("GET", "/v1/agents/me/stream", None))
        .await
        .unwrap();
    let mut body = response.into_body();
    let mut text = String::new();
    let read = async {
        while !text.contains(&live.to_string()) {
            let frame = body.frame().await.unwrap().unwrap();
            text.push_str(std::str::from_utf8(frame.data_ref().unwrap()).unwrap());
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), read)
        .await
        .expect("stream não reenviou a revogação com liberação vigente");
    assert!(text.contains("revoke_session"));
    assert!(
        !text.contains(&expired.to_string()),
        "liberação expirada não é reenviada"
    );
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn gateway_and_pinned_certificate_reach_the_client(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let user_token = t.idp.token("user-1", &[], true);
    let operator = t.idp.token("op-1", &["ed-operator"], true);
    let admin_no_mfa = t.idp.token("admin-2", &["ed-admin"], false);
    assert_eq!(
        status_of(&t, "GET", "/v1/sessions", Some(&user_token), None).await,
        StatusCode::OK
    );
    let user = user_id(&pool, "user-1").await;
    let host = enroll(&t, "host", None).await;
    heartbeat_ok(&t, &host, &host_heartbeat("SUPPORTED", json!([]))).await;
    let endpoint = endpoint_id(&pool, host.id).await;
    let client = enroll(&t, "client", Some(user)).await;
    grant_for(&t, user, host.id).await;

    let colons = vec!["AB"; 32].join(":");
    let gateway_body = json!({ "name": "Sede", "host": "GW.corp.example", "cert_sha256": colons });
    let (status, body) = call_json(
        &t.app,
        request(
            "POST",
            "/v1/admin/gateways",
            Some(&t.admin),
            Some(&gateway_body),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let gateway: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        status_of(
            &t,
            "POST",
            "/v1/admin/gateways",
            Some(&t.admin),
            Some(&gateway_body)
        )
        .await,
        StatusCode::CONFLICT,
        "nome único"
    );
    let invalid = json!({ "name": "X", "host": "https://gw.example/x" });
    assert_eq!(
        status_of(
            &t,
            "POST",
            "/v1/admin/gateways",
            Some(&t.admin),
            Some(&invalid)
        )
        .await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let assign = format!("/v1/admin/devices/{}/gateway", host.id);
    assert_eq!(
        status_of(
            &t,
            "PUT",
            &assign,
            Some(&t.admin),
            Some(&json!({ "gateway_id": gateway }))
        )
        .await,
        StatusCode::NO_CONTENT
    );
    let (_, body) = authorize_ok(&t, &client, &user_token, host.id, endpoint).await;
    assert_eq!(body["gateway"]["host"], "gw.corp.example");
    assert_eq!(body["gateway"]["port"], 443);
    assert_eq!(body["gateway"]["route"], "gateway_always");
    assert_eq!(body["gateway"]["transport"], "auto");
    assert_eq!(body["gateway"]["cert_sha256"], "ab".repeat(32));
    assert_eq!(body["endpoint"]["cert_sha256"], "ab".repeat(32));
    assert_eq!(body["endpoint"]["system_login"], false);
    // Senha da conta no KRdp (sem NLA): o cliente só aceita TLS se o CP repassar o que o host anunciou.
    let mut account = host_heartbeat("SUPPORTED", json!([]));
    account["endpoints"][0]["spec"]["system_login"] = json!(true);
    heartbeat_ok(&t, &host, &account).await;
    let (_, body) = authorize_ok(&t, &client, &user_token, host.id, endpoint).await;
    assert_eq!(body["endpoint"]["system_login"], true);
    let (status, body) = call_json(
        &t.app,
        request("GET", "/v1/admin/gateways", Some(&operator), None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body[0]["hosts"], 1);
    let gateway_path = format!("/v1/admin/gateways/{gateway}");
    assert_eq!(
        status_of(&t, "DELETE", &gateway_path, Some(&t.admin), None).await,
        StatusCode::CONFLICT,
        "gateway em uso"
    );

    // O host passa a anunciar outro certificado: negação até a aprovação.
    let mut changed = host_heartbeat("SUPPORTED", json!([]));
    changed["endpoints"][0]["cert_sha256"] = json!("cd".repeat(32));
    heartbeat_ok(&t, &host, &changed).await;
    heartbeat_ok(&t, &host, &changed).await;
    let alerts: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE type = 'endpoint.cert_changed'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(alerts, 1, "a troca é auditada uma vez");
    let (status, body) = authorize(&t, &client, &user_token, host.id, endpoint).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "ED-CERT-001");
    let (status, body) = call_json(
        &t.app,
        request(
            "GET",
            &format!("/v1/devices/{}/endpoints", host.id),
            Some(&t.admin),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body[0]["cert_sha256"], "cd".repeat(32));
    assert_eq!(body[0]["pinned_cert_sha256"], "ab".repeat(32));

    let pin = format!("/v1/admin/endpoints/{endpoint}/pin");
    let (status, body) = call_json(
        &t.app,
        request("PUT", &pin, Some(&t.admin), Some(&json!({}))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["pinned_cert_sha256"], "cd".repeat(32));
    assert_eq!(body["matches_announced"], true);
    let (_, body) = authorize_ok(&t, &client, &user_token, host.id, endpoint).await;
    assert_eq!(body["endpoint"]["cert_sha256"], "cd".repeat(32));
    assert_eq!(
        status_of(
            &t,
            "PUT",
            &pin,
            Some(&t.admin),
            Some(&json!({ "cert_sha256": "zz" }))
        )
        .await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let (status, body) = call_json(
        &t.app,
        request(
            "PUT",
            &pin,
            Some(&t.admin),
            Some(&json!({ "cert_sha256": "ef".repeat(32) })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["matches_announced"], false,
        "pré-fixação à espera do host"
    );
    let (status, body) = authorize(&t, &client, &user_token, host.id, endpoint).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "ED-CERT-001");
    assert_eq!(
        status_of(&t, "PUT", &pin, Some(&t.admin), Some(&json!({}))).await,
        StatusCode::OK
    );

    // Sem gateway o cliente recebe `gateway: null`; só então o gateway pode ser apagado.
    assert_eq!(
        status_of(
            &t,
            "PUT",
            &assign,
            Some(&t.admin),
            Some(&json!({ "gateway_id": null }))
        )
        .await,
        StatusCode::NO_CONTENT
    );
    let (_, body) = authorize_ok(&t, &client, &user_token, host.id, endpoint).await;
    assert!(body["gateway"].is_null());
    assert_eq!(
        status_of(&t, "DELETE", &gateway_path, Some(&t.admin), None).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        status_of(&t, "DELETE", &gateway_path, Some(&t.admin), None).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        status_of(
            &t,
            "PUT",
            &assign,
            Some(&t.admin),
            Some(&json!({ "gateway_id": gateway }))
        )
        .await,
        StatusCode::NOT_FOUND,
        "gateway inexistente"
    );

    // Autorização negativa das rotas novas.
    assert_eq!(
        status_of(&t, "GET", "/v1/admin/gateways", None, None).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status_of(&t, "GET", "/v1/admin/gateways", Some(&user_token), None).await,
        StatusCode::FORBIDDEN
    );
    let (status, body) = call_json(
        &t.app,
        request(
            "POST",
            "/v1/admin/gateways",
            Some(&admin_no_mfa),
            Some(&gateway_body),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body["error"]["message"].as_str().unwrap().contains("MFA"));
    let other = format!("/v1/admin/gateways/{}", Uuid::new_v4());
    let other_user = format!("/v1/admin/users/{user}");
    for token in [&operator, &user_token] {
        assert_eq!(
            status_of(
                &t,
                "POST",
                "/v1/admin/gateways",
                Some(token),
                Some(&gateway_body)
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status_of(&t, "PUT", &other, Some(token), Some(&gateway_body)).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status_of(&t, "DELETE", &other, Some(token), None).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status_of(
                &t,
                "PUT",
                &assign,
                Some(token),
                Some(&json!({ "gateway_id": null }))
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status_of(&t, "PUT", &pin, Some(token), Some(&json!({}))).await,
            StatusCode::FORBIDDEN
        );
        for action in ["disable", "enable"] {
            assert_eq!(
                status_of(
                    &t,
                    "POST",
                    &format!("{other_user}/{action}"),
                    Some(token),
                    None
                )
                .await,
                StatusCode::FORBIDDEN
            );
        }
    }
    let admin = user_id(&pool, "admin-1").await;
    assert_eq!(
        status_of(
            &t,
            "POST",
            &format!("/v1/admin/users/{admin}/disable"),
            Some(&t.admin),
            None
        )
        .await,
        StatusCode::CONFLICT,
        "admin não desativa a própria conta"
    );
}

/// Sessão de console criada direto no banco, como no teste de CSRF existente.
async fn console_session(pool: &PgPool, subject: &str, roles: &[Role]) -> (String, String, Uuid) {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (oidc_issuer, oidc_subject, display_name) \
         VALUES ('https://idp.test/realms/ed', $1, $1) RETURNING id",
    )
    .bind(subject)
    .fetch_one(pool)
    .await
    .unwrap();
    let roles: BTreeSet<Role> = roles.iter().copied().collect();
    let cookie = everydesk_cp::console::create_session(pool, id, &roles, true, 8)
        .await
        .unwrap();
    let csrf: String =
        sqlx::query_scalar("SELECT csrf_token FROM console_sessions WHERE user_id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap();
    (
        format!("{}={cookie}", everydesk_cp::console::SESSION_COOKIE),
        csrf,
        id,
    )
}

fn console_get(path: &str, cookie: &str) -> Request<Body> {
    let mut req = request("GET", path, None, None);
    req.headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    req
}

fn console_post(path: &str, cookie: &str, body: String) -> Request<Body> {
    let mut req = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    req.extensions_mut().insert(peer());
    req
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn console_infra_pages_enforce_roles_and_csrf(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let host = enroll(&t, "host", None).await;
    heartbeat_ok(&t, &host, &host_heartbeat("SUPPORTED", json!([]))).await;
    let endpoint = endpoint_id(&pool, host.id).await;
    let (admin, admin_csrf, admin_id) =
        console_session(&pool, "adm", &[Role::Admin, Role::User]).await;
    let (operator, operator_csrf, _) =
        console_session(&pool, "op", &[Role::Operator, Role::User]).await;
    let (plain, _, _) = console_session(&pool, "usr", &[Role::User]).await;

    let host_page = format!("/console/hosts/{}", host.id);
    for path in [
        "/console/monitoring",
        "/console/monitoring/hosts",
        "/console/gateways",
        "/console/certificates",
        host_page.as_str(),
    ] {
        assert_eq!(
            call(&t.app, console_get(path, &admin)).await.0,
            StatusCode::OK,
            "{path}"
        );
        assert_eq!(
            call(&t.app, console_get(path, &operator)).await.0,
            StatusCode::OK,
            "{path}"
        );
        assert_eq!(
            call(&t.app, console_get(path, &plain)).await.0,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    // Telas de criação: só quem pode criar chega ao formulário.
    for path in [
        "/console/gateways/new",
        "/console/devices/tokens/new",
        "/console/policies/new",
    ] {
        assert_eq!(
            call(&t.app, console_get(path, &admin)).await.0,
            StatusCode::OK,
            "{path}"
        );
        assert_eq!(
            call(&t.app, console_get(path, &operator)).await.0,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    let (_, _, bytes) = call(&t.app, console_get("/console/monitoring", &admin)).await;
    let html = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(html.contains("host-01") && html.contains("Canal não configurado"));
    let (status, headers, _) =
        call(&t.app, request("GET", "/console/monitoring", None, None)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers[header::LOCATION], "/console/login");
    let mut fragment = request("GET", "/console/monitoring/hosts", None, None);
    fragment
        .headers_mut()
        .insert("hx-request", "true".parse().unwrap());
    let (status, headers, _) = call(&t.app, fragment).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(headers["hx-redirect"], "/console/login");

    // Gateway pelo console.
    let gateway_form = |csrf: &str, host: &str, route: &str| {
        format!(
            "name=Sede&host={host}&port=443&transport=auto&route={route}&cert_sha256=&csrf_token={csrf}"
        )
    };
    let no_csrf = "name=Sede&host=gw.corp.example&transport=auto&route=gateway_always".to_owned();
    assert_eq!(
        call(&t.app, console_post("/console/gateways", &admin, no_csrf))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, _, bytes) = call(
        &t.app,
        console_post(
            "/console/gateways",
            &admin,
            gateway_form(&admin_csrf, "gw%20x", "gateway_always"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(String::from_utf8_lossy(&bytes).contains("FQDN"));
    let (status, headers, _) = call(
        &t.app,
        console_post(
            "/console/gateways",
            &admin,
            gateway_form(&admin_csrf, "gw.corp.example", "gateway_always"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = headers[header::LOCATION].to_str().unwrap().to_owned();
    let gateway: Uuid = location.rsplit('/').next().unwrap().parse().unwrap();
    let (status, _, bytes) = call(&t.app, console_get(&location, &operator)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&bytes).contains("gw.corp.example"));
    let (status, headers, _) = call(
        &t.app,
        console_post(
            &location,
            &admin,
            gateway_form(&admin_csrf, "gw.corp.example", "external_only"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        headers[header::LOCATION],
        format!("{location}?saved=1").as_str()
    );
    let route: String = sqlx::query_scalar("SELECT route FROM gateways WHERE id = $1")
        .bind(gateway)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(route, "external_only");
    for path in [
        "/console/gateways".to_owned(),
        location.clone(),
        format!("{location}/delete"),
        format!("/console/hosts/{}/gateway", host.id),
    ] {
        assert_eq!(
            call(
                &t.app,
                console_post(
                    &path,
                    &operator,
                    gateway_form(&operator_csrf, "gw.example", "gateway_always")
                )
            )
            .await
            .0,
            StatusCode::FORBIDDEN,
            "operador não altera gateways: {path}"
        );
    }
    let assign = format!("/console/hosts/{}/gateway", host.id);
    let (status, _, _) = call(
        &t.app,
        console_post(
            &assign,
            &admin,
            format!("gateway_id={gateway}&csrf_token={admin_csrf}"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let assigned: Option<Uuid> = sqlx::query_scalar("SELECT gateway_id FROM devices WHERE id = $1")
        .bind(host.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(assigned, Some(gateway));
    let (_, _, bytes) = call(&t.app, console_get(&host_page, &admin)).await;
    assert!(String::from_utf8_lossy(&bytes).contains("Sede (gw.corp.example:443)"));
    assert_eq!(
        call(
            &t.app,
            console_post(
                &format!("{location}/delete"),
                &admin,
                format!("csrf_token={admin_csrf}")
            )
        )
        .await
        .0,
        StatusCode::CONFLICT,
        "gateway em uso não é apagado"
    );

    // Certificados.
    let mut changed = host_heartbeat("SUPPORTED", json!([]));
    changed["endpoints"][0]["cert_sha256"] = json!("cd".repeat(32));
    heartbeat_ok(&t, &host, &changed).await;
    let (_, _, bytes) = call(&t.app, console_get("/console/certificates", &operator)).await;
    assert!(String::from_utf8_lossy(&bytes).contains("ED-CERT-001"));
    let approve = format!("/console/certificates/{endpoint}/approve");
    assert_eq!(
        call(
            &t.app,
            console_post(&approve, &operator, format!("csrf_token={operator_csrf}"))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&t.app, console_post(&approve, &admin, String::new()))
            .await
            .0,
        StatusCode::FORBIDDEN,
        "sem token CSRF"
    );
    assert_eq!(
        call(
            &t.app,
            console_post(&approve, &admin, format!("csrf_token={admin_csrf}"))
        )
        .await
        .0,
        StatusCode::SEE_OTHER
    );
    let pinned: Option<String> =
        sqlx::query_scalar("SELECT pinned_cert_sha256 FROM host_endpoints WHERE id = $1")
            .bind(endpoint)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(pinned, Some("cd".repeat(32)));
    let pin = format!("/console/certificates/{endpoint}/pin");
    assert_eq!(
        call(
            &t.app,
            console_post(
                &pin,
                &admin,
                format!("cert_sha256=xyz&csrf_token={admin_csrf}")
            )
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Usuários.
    let target: Uuid = sqlx::query_scalar(
        "INSERT INTO users (oidc_issuer, oidc_subject) VALUES ('https://idp.test/realms/ed', 'alvo') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let user_status = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>("SELECT status FROM users WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let disable = format!("/console/users/{target}/disable");
    assert_eq!(
        call(
            &t.app,
            console_post(&disable, &operator, format!("csrf_token={operator_csrf}"))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &t.app,
            console_post(&disable, &admin, format!("csrf_token={admin_csrf}"))
        )
        .await
        .0,
        StatusCode::SEE_OTHER
    );
    assert_eq!(user_status(target).await, "disabled");
    let (_, _, bytes) = call(&t.app, console_get("/console/users", &admin)).await;
    assert!(String::from_utf8_lossy(&bytes).contains(&format!("/console/users/{target}/enable")));
    let enable = format!("/console/users/{target}/enable");
    assert_eq!(
        call(
            &t.app,
            console_post(&enable, &admin, format!("csrf_token={admin_csrf}"))
        )
        .await
        .0,
        StatusCode::SEE_OTHER
    );
    assert_eq!(user_status(target).await, "active");
    // Demais rotas de escrita novas: operador recusado mesmo com o próprio token CSRF.
    for path in [enable.clone(), pin.clone()] {
        assert_eq!(
            call(
                &t.app,
                console_post(
                    &path,
                    &operator,
                    format!("cert_sha256={}&csrf_token={operator_csrf}", "ab".repeat(32))
                )
            )
            .await
            .0,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    assert_eq!(
        call(
            &t.app,
            console_post(
                &format!("/console/users/{admin_id}/disable"),
                &admin,
                format!("csrf_token={admin_csrf}")
            )
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
}

const CHANNEL_MATRIX: &str = r#"schema_version = 1

[[entry]]
id = "kde-fedora44-cp"
distro = { id = "fedora", version = "44" }
desktop = "KDE"
compositor = { name = "kwin", version = "*" }
backend = { id = "krdp", version = "*" }
"#;

fn minisign_signature(data: &[u8], keypair: &minisign::KeyPair) -> String {
    minisign::sign(
        Some(&keypair.pk),
        &keypair.sk,
        std::io::Cursor::new(data),
        None,
        None,
    )
    .unwrap()
    .into_string()
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn channel_serves_verified_files_and_feeds_monitoring(pool: PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let trusted = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let rogue = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    std::fs::write(dir.path().join("matrix.toml"), CHANNEL_MATRIX).unwrap();
    std::fs::write(
        dir.path().join("matrix.toml.minisig"),
        minisign_signature(CHANNEL_MATRIX.as_bytes(), &trusted),
    )
    .unwrap();
    let manifest = br#"{"version":"9.9.9"}"#;
    std::fs::write(dir.path().join("update-stable-windows.json"), manifest).unwrap();
    std::fs::write(
        dir.path().join("update-stable-windows.json.minisig"),
        minisign_signature(manifest, &rogue),
    )
    .unwrap();
    let extra = format!(
        "[channel]\ndir = {}\ntrusted_keys = [{}]\n",
        toml::Value::String(dir.path().display().to_string()),
        toml::Value::String(trusted.pk.to_base64())
    );
    let t = setup_with(pool.clone(), &extra).await;

    let (status, body) = call_json(&t.app, request("GET", "/v1/channel", None, None)).await;
    assert_eq!(status, StatusCode::OK);
    let names: Vec<&str> = body["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["matrix.toml"],
        "assinatura de chave não confiável fica fora"
    );
    let (status, headers, bytes) = call(
        &t.app,
        request("GET", "/v1/channel/matrix.toml", None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/toml");
    assert_eq!(headers[header::CACHE_CONTROL], "no-cache");
    assert_eq!(bytes.as_ref(), CHANNEL_MATRIX.as_bytes());
    let etag = headers[header::ETAG].to_str().unwrap().to_owned();
    let mut conditional = request("GET", "/v1/channel/matrix.toml", None, None);
    conditional
        .headers_mut()
        .insert(header::IF_NONE_MATCH, etag.parse().unwrap());
    assert_eq!(call(&t.app, conditional).await.0, StatusCode::NOT_MODIFIED);
    let (status, _, bytes) = call(
        &t.app,
        request("GET", "/v1/channel/matrix.toml.minisig", None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&bytes).starts_with("untrusted comment:"));
    assert_eq!(
        call(
            &t.app,
            request("GET", "/v1/channel/update-stable-windows.json", None, None)
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    for path in [
        "/v1/channel/..%2Fetc%2Fpasswd",
        "/v1/channel/Matrix.toml",
        "/v1/channel/inexistente.json",
    ] {
        assert_eq!(
            call(&t.app, request("GET", path, None, None)).await.0,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }

    // O monitoramento compara a entrada do agente com a da matriz publicada e agrega a
    // privacidade das sessões ao vivo do host.
    let host = enroll(&t, "host", None).await;
    let live = json!([{ "session_id": Uuid::new_v4(), "privacy_state": "PRIVATE_ACTIVE", "client_kind": "mstsc" }]);
    heartbeat_ok(&t, &host, &host_heartbeat("SUPPORTED", live)).await;
    let (admin, _, _) = console_session(&pool, "adm", &[Role::Admin, Role::User]).await;
    let (_, _, bytes) = call(&t.app, console_get("/console/monitoring", &admin)).await;
    let html = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(html.contains("Matriz do canal verificada"), "{html}");
    assert!(html.contains("kde-fedora44-cp") && html.contains("diverge"));
    let private = everydesk_core::PrivacyState::PrivateActive.label_pt();
    assert!(html.contains(&format!("{private} ×1")), "{html}");

    let without = setup(pool.clone()).await;
    assert_eq!(
        call(&without.app, request("GET", "/v1/channel", None, None))
            .await
            .0,
        StatusCode::NOT_FOUND,
        "canal desligado por padrão"
    );
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn me_hosts_lists_only_granted_hosts_and_oidc_discovery_is_public(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let user_token = t.idp.token("user-hosts", &[], false);
    // O primeiro acesso cria o usuário; sem grant a lista vem vazia.
    let (status, body) = call_json(
        &t.app,
        request("GET", "/v1/me/hosts", Some(&user_token), None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!([]));
    let user = user_id(&pool, "user-hosts").await;
    let granted = enroll(&t, "host", None).await;
    heartbeat_ok(&t, &granted, &host_heartbeat("SUPPORTED", json!([]))).await;
    let other = enroll(&t, "host", None).await;
    heartbeat_ok(&t, &other, &host_heartbeat("SUPPORTED", json!([]))).await;
    grant_for(&t, user, granted.id).await;
    let (status, body) = call_json(
        &t.app,
        request("GET", "/v1/me/hosts", Some(&user_token), None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hosts = body.as_array().unwrap();
    assert_eq!(hosts.len(), 1, "{body}");
    assert_eq!(hosts[0]["host_device_id"], json!(granted.id));
    assert!(hosts[0]["online"].as_bool().unwrap());
    assert!(!hosts[0]["endpoints"].as_array().unwrap().is_empty());
    assert!(hosts[0]["endpoints"][0].get("device_id").is_none());
    assert_eq!(
        status_of(&t, "GET", "/v1/me/hosts", None, None).await,
        StatusCode::UNAUTHORIZED
    );
    // Sem cliente nativo configurado a descoberta não existe; com ele, é pública.
    assert_eq!(
        status_of(&t, "GET", "/v1/cp/oidc", None, None).await,
        StatusCode::NOT_FOUND
    );
    let t2 = setup_native(pool.clone()).await;
    let (status, body) = call_json(&t2.app, request("GET", "/v1/cp/oidc", None, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["client_id"], json!("everydesk-app"));
    assert_eq!(body["issuer"], json!("https://idp.test/realms/ed"));
}

async fn setup_native(pool: PgPool) -> TestApp {
    everydesk_cp::install_crypto_provider();
    let text = CONFIG.replacen("[oidc]", "[oidc]\nnative_client_id = \"everydesk-app\"", 1);
    let config: Config = toml::from_str(&text).unwrap();
    config.validate().unwrap();
    let idp = TestIdp {
        key: SigningKey::from_bytes(&random_bytes::<32>()),
    };
    let oidc =
        OidcVerifier::with_static_keys(config.oidc.clone(), reqwest::Client::new(), idp.jwks());
    let state = AppState::new(
        config,
        pool.clone(),
        pool,
        CpKeys::generate().unwrap(),
        oidc,
    );
    let admin = idp.token("admin-1", &["ed-admin"], true);
    TestApp {
        app: everydesk_cp::router(state.clone()),
        state,
        idp,
        admin,
    }
}

#[sqlx::test]
#[cfg_attr(not(everydesk_pg), ignore = "DATABASE_URL ausente")]
async fn access_deadline_and_policy_idle_reach_the_client(pool: PgPool) {
    let t = setup(pool.clone()).await;
    let user_token = t.idp.token("user-1", &[], true);
    assert_eq!(
        status_of(&t, "GET", "/v1/sessions", Some(&user_token), None).await,
        StatusCode::OK
    );
    let user = user_id(&pool, "user-1").await;
    let host = enroll(&t, "host", None).await;
    heartbeat_ok(&t, &host, &host_heartbeat("SUPPORTED", json!([]))).await;
    let endpoint = endpoint_id(&pool, host.id).await;
    let client = enroll(&t, "client", Some(user)).await;
    let grant = grant_for(&t, user, host.id).await;

    // Acesso sem prazo: só a inatividade da política padrão (corporativa) vai ao cliente.
    let (_, body) = authorize_ok(&t, &client, &user_token, host.id, endpoint).await;
    assert!(body["access_valid_until"].is_null(), "{body}");
    assert_eq!(body["idle_timeout_minutes"], 60);

    let until = OffsetDateTime::now_utc() + time::Duration::hours(2);
    sqlx::query("UPDATE access_grants SET valid_until = $2 WHERE id = $1")
        .bind(grant)
        .bind(until)
        .execute(&pool)
        .await
        .unwrap();
    let (_, body) = authorize_ok(&t, &client, &user_token, host.id, endpoint).await;
    let sent = OffsetDateTime::parse(
        body["access_valid_until"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert_eq!(sent.unix_timestamp(), until.unix_timestamp());
}
