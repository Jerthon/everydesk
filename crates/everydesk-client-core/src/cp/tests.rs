//! CP e IdP falsos em loopback: o servidor verifica a assinatura EDv1 de verdade, então o teste prova
//! o contrato de fio, não só a lógica local.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use super::*;
use crate::vault::MemoryVault;

#[derive(Default)]
struct Fake {
    base: Mutex<String>,
    device_key: Mutex<Option<VerifyingKey>>,
    token_calls: AtomicUsize,
    signed_ok: AtomicUsize,
    /// Corpo de cada pedido de revogação, conferido no teste (um assert no handler seria engolido,
    /// porque o logout trata a revogação como melhor esforço).
    revoked: Mutex<Vec<String>>,
    revoke_fails: AtomicBool,
}

type Shared = Arc<Fake>;

fn bearer_ok(headers: &HeaderMap) -> bool {
    matches!(
        headers.get("authorization").and_then(|v| v.to_str().ok()),
        Some("Bearer at1" | "Bearer at2")
    )
}

fn signature_ok(fake: &Fake, method: &str, path: &str, headers: &HeaderMap, body: &[u8]) -> bool {
    let h = |k: &str| {
        headers
            .get(k)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    };
    let Some(key) = *fake.device_key.lock().unwrap() else {
        return false;
    };
    let msg = canonical_message(
        method,
        path,
        h("x-everydesk-timestamp").parse().unwrap_or_default(),
        h("x-everydesk-nonce"),
        body,
    );
    let Ok(sig) = STANDARD.decode(h("x-everydesk-signature")) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig) else {
        return false;
    };
    key.verify(msg.as_bytes(), &sig).is_ok()
}

async fn enroll(State(f): State<Shared>, body: Bytes) -> Response {
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["kind"], "client");
    let key: [u8; 32] = STANDARD
        .decode(v["public_key"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    *f.device_key.lock().unwrap() = Some(VerifyingKey::from_bytes(&key).unwrap());
    axum::Json(
        json!({ "device_id": Uuid::nil(), "kind": "client", "status": "active",
        "cp_public_key": "x", "cp_key_id": "y" }),
    )
    .into_response()
}

async fn oidc(State(f): State<Shared>) -> Response {
    let base = f.base.lock().unwrap().clone();
    axum::Json(
        json!({ "issuer": format!("{base}/idp"), "client_id": "everydesk-app",
        "audience": "everydesk-cp", "scopes": ["openid", "profile"] }),
    )
    .into_response()
}

async fn idp_meta(State(f): State<Shared>) -> Response {
    let base = f.base.lock().unwrap().clone();
    axum::Json(json!({
        "device_authorization_endpoint": format!("{base}/idp/device"),
        "token_endpoint": format!("{base}/idp/token"),
        "revocation_endpoint": format!("{base}/idp/revoke"),
    }))
    .into_response()
}

async fn idp_device(body: Bytes) -> Response {
    let form = String::from_utf8(body.to_vec()).unwrap();
    assert!(form.contains("client_id=everydesk-app"));
    assert!(form.contains("offline_access"), "{form}");
    axum::Json(json!({ "device_code": "dc", "user_code": "ABCD-EFGH",
        "verification_uri": "https://idp.example/activate", "expires_in": 60, "interval": 1 }))
    .into_response()
}

async fn idp_token(State(f): State<Shared>, body: Bytes) -> Response {
    let form = String::from_utf8(body.to_vec()).unwrap();
    if form.contains("grant_type=refresh_token") {
        assert!(form.contains("refresh_token=rt1"));
        return axum::Json(
            json!({ "access_token": "at2", "refresh_token": "rt2", "expires_in": 300 }),
        )
        .into_response();
    }
    if f.token_calls.fetch_add(1, Ordering::SeqCst) == 0 {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "error": "authorization_pending" })),
        )
            .into_response();
    }
    axum::Json(json!({ "access_token": "at1", "refresh_token": "rt1", "expires_in": 300 }))
        .into_response()
}

async fn idp_revoke(State(f): State<Shared>, body: Bytes) -> Response {
    f.revoked
        .lock()
        .unwrap()
        .push(String::from_utf8(body.to_vec()).unwrap());
    if f.revoke_fails.load(Ordering::SeqCst) {
        StatusCode::SERVICE_UNAVAILABLE.into_response()
    } else {
        StatusCode::OK.into_response()
    }
}

async fn hosts(headers: HeaderMap) -> Response {
    if !bearer_ok(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    axum::Json(
        json!([{ "host_device_id": Uuid::nil(), "hostname": "ws-01", "online": true,
        "endpoints": [{ "id": Uuid::nil(), "local_id": "privado", "address": "10.0.0.5",
        "port": 3389, "allowed_modes": ["PRIVATE_EXISTING"], "pinned_cert_sha256": "ab" }] }]),
    )
    .into_response()
}

async fn authorize(State(f): State<Shared>, headers: HeaderMap, body: Bytes) -> Response {
    if !bearer_ok(&headers) || !signature_ok(&f, "POST", "/v1/sessions/authorize", &headers, &body)
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    f.signed_ok.fetch_add(1, Ordering::SeqCst);
    axum::Json(json!({
        "session_id": Uuid::nil(), "connection_token": "jwt", "expires_at": "2026-11-23T20:00:00Z",
        "mode": "PRIVATE_EXISTING", "scopes": ["View", "Control"], "host_notified": true,
        "endpoint": { "address": "10.0.0.5", "port": 3389, "cert_sha256": "AB:CD" },
        "gateway": { "name": "Sede", "host": "gw.corp.example", "port": 443,
            "transport": "auto", "route": "gateway_always", "cert_sha256": "EF" }
    }))
    .into_response()
}

async fn session(headers: HeaderMap, AxPath(id): AxPath<Uuid>) -> Response {
    if !bearer_ok(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    axum::Json(
        json!({ "id": id, "host_device_id": Uuid::nil(), "client_kind": "everydesk",
        "result": "granted", "started_at": "2026-11-23T19:00:00Z", "ended_at": null,
        "privacy_state": "PRIVATE_ACTIVE", "deny_reason_code": null }),
    )
    .into_response()
}

async fn share(
    State(f): State<Shared>,
    headers: HeaderMap,
    AxPath(id): AxPath<Uuid>,
    body: Bytes,
) -> Response {
    let path = format!("/v1/sessions/{id}/share");
    if !bearer_ok(&headers) || !signature_ok(&f, "POST", &path, &headers, &body) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    (
        StatusCode::ACCEPTED,
        axum::Json(
            json!({ "request_id": Uuid::nil(), "status": "forwarded", "host_notified": true }),
        ),
    )
        .into_response()
}

async fn serve() -> (String, Shared) {
    let fake: Shared = Arc::default();
    let app = Router::new()
        .route("/v1/devices/enroll", post(enroll))
        .route("/v1/cp/oidc", get(oidc))
        .route("/idp/.well-known/openid-configuration", get(idp_meta))
        .route("/idp/device", post(idp_device))
        .route("/idp/token", post(idp_token))
        .route("/idp/revoke", post(idp_revoke))
        .route("/v1/me/hosts", get(hosts))
        .route("/v1/sessions/authorize", post(authorize))
        .route("/v1/sessions/{id}", get(session))
        .route("/v1/sessions/{id}/share", post(share))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    *fake.base.lock().unwrap() = base.clone();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, fake)
}

#[test]
fn urls_require_https_outside_loopback() {
    assert!(validate_url("https://cp.corp.example/").is_ok());
    assert!(validate_url("http://127.0.0.1:8443").is_ok());
    assert!(validate_url("http://cp.corp.example").is_err());
    assert!(validate_url("http://127.0.0.1.evil.example").is_err());
}

#[test]
fn userinfo_does_not_pass_a_remote_host_as_loopback() {
    // O host real é o que vem depois do `@`; o "loopback" do começo é só usuário e senha.
    assert!(validate_url("http://localhost:80@cp.evil.example").is_err());
    assert!(validate_url("http://127.0.0.1:8443@cp.evil.example/v1").is_err());
    assert!(validate_url("http://[::1]:1@cp.evil.example").is_err());
    assert!(validate_url("http://localhost:8080/").is_ok());
    assert!(validate_url("http://[::1]:8443").is_ok());
}

#[test]
fn canonical_message_matches_agent_and_control_plane() {
    assert_eq!(
        canonical_message(
            "POST",
            "/v1/agents/me/events?x=1",
            1_700_000_000,
            "00ff",
            b"{}"
        ),
        format!(
            "EDv1\nPOST\n/v1/agents/me/events?x=1\n1700000000\n00ff\n{}",
            hex::encode(Sha256::digest(b"{}"))
        )
    );
}

#[tokio::test]
async fn enroll_login_authorize_and_share_against_fake_cp() {
    let (base, fake) = serve().await;
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn CredentialVault> = Arc::new(MemoryVault::new());
    let client = CpClient::enroll(dir.path(), vault.clone(), &base, "edt_token", Some("note"))
        .await
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(CpClient::store_path(dir.path()))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Sem login, nada que exige usuário passa.
    assert!(!client.has_login());
    assert!(matches!(client.hosts().await, Err(CpError::LoginRequired)));

    let login = client.start_login().await.unwrap();
    assert_eq!(login.user_code, "ABCD-EFGH");
    assert_eq!(login.verification_uri, "https://idp.example/activate");
    client.finish_login(&login).await.unwrap();
    assert!(client.has_login());
    assert_eq!(
        client.hosts().await.unwrap()[0].hostname.as_deref(),
        Some("ws-01")
    );

    // Outro processo: estado em disco + cofre bastam; o token de acesso é renovado pelo refresh.
    let reloaded = CpClient::load(dir.path(), vault.clone()).unwrap().unwrap();
    assert_eq!(reloaded.device_id(), client.device_id());
    assert!(reloaded.has_login(), "o login vem do cofre, não da memória");
    let auth = reloaded
        .authorize(Uuid::nil(), Uuid::nil(), None)
        .await
        .unwrap();
    assert_eq!(fake.signed_ok.load(Ordering::SeqCst), 1);
    assert!(
        !format!("{auth:?}").contains("jwt"),
        "token não pode aparecer em Debug"
    );
    let (profile, gateway_pin) = profile_from(&auth, "ws-01").unwrap();
    assert_eq!(
        profile.cert_policy,
        CertPolicy::Pinned {
            sha256: "AB:CD".into()
        }
    );
    assert_eq!(profile.route, RoutePreference::GatewayAlways);
    assert_eq!(gateway_pin.as_deref(), Some("EF"));

    let view = reloaded.session(auth.session_id).await.unwrap();
    assert_eq!(view.privacy_state.as_deref(), Some("PRIVATE_ACTIVE"));
    let shared = reloaded
        .share(auth.session_id, "view_only", 15)
        .await
        .unwrap();
    assert!(shared.host_notified);

    // O refresh em uso (rt2, depois da renovação) é revogado no IdP como token de cliente público.
    reloaded.logout().await.unwrap();
    {
        let revoked = fake.revoked.lock().unwrap();
        assert_eq!(revoked.len(), 1);
        for part in [
            "token=rt2",
            "token_type_hint=refresh_token",
            "client_id=everydesk-app",
        ] {
            assert!(revoked[0].split('&').any(|kv| kv == part), "{}", revoked[0]);
        }
    }
    assert!(!reloaded.has_login());
    let fresh = CpClient::load(dir.path(), vault).unwrap().unwrap();
    assert!(!fresh.has_login());
    assert!(matches!(fresh.hosts().await, Err(CpError::LoginRequired)));
}

#[tokio::test]
async fn logout_removes_local_login_even_when_idp_refuses_revocation() {
    let (base, fake) = serve().await;
    fake.revoke_fails.store(true, Ordering::SeqCst);
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn CredentialVault> = Arc::new(MemoryVault::new());
    let client = CpClient::enroll(dir.path(), vault, &base, "edt_token", None)
        .await
        .unwrap();
    let login = client.start_login().await.unwrap();
    client.finish_login(&login).await.unwrap();

    client.logout().await.unwrap();
    assert_eq!(fake.revoked.lock().unwrap().len(), 1);
    assert!(!client.has_login());
    assert!(matches!(client.hosts().await, Err(CpError::LoginRequired)));
}

#[test]
fn missing_pin_refuses_the_connection() {
    let auth: Authorization = serde_json::from_value(json!({
        "session_id": Uuid::nil(), "connection_token": "t", "expires_at": "x", "mode": "PRIVATE_EXISTING",
        "scopes": [], "host_notified": true, "gateway": null,
        "endpoint": { "address": "10.0.0.5", "port": 3389, "cert_sha256": null }
    }))
    .unwrap();
    assert!(matches!(profile_from(&auth, "x"), Err(CpError::MissingPin)));
}

#[test]
fn account_password_login_comes_from_the_host() {
    let wire = |extra: serde_json::Value| -> Authorization {
        let mut endpoint =
            json!({ "address": "10.0.0.5", "port": 3389, "cert_sha256": "ab".repeat(32) });
        endpoint
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::from_value(json!({
            "session_id": Uuid::nil(), "connection_token": "t", "expires_at": "x",
            "mode": "SHARED_ASSISTANCE", "scopes": [], "host_notified": true, "gateway": null,
            "endpoint": endpoint
        }))
        .unwrap()
    };
    let (tls, _) = profile_from(&wire(json!({ "system_login": true })), "x").unwrap();
    assert!(tls.system_login);
    // CP anterior ao campo: segue exigindo NLA.
    let (old_cp, _) = profile_from(&wire(json!({})), "x").unwrap();
    assert!(!old_cp.system_login);
}

#[test]
fn access_deadline_and_host_idle_reach_the_session_controls() {
    let wire = |extra: serde_json::Value| -> Authorization {
        let mut body = json!({
            "session_id": Uuid::nil(), "connection_token": "t", "expires_at": "2026-12-04T12:05:00Z",
            "mode": "PRIVATE_EXISTING", "scopes": ["view", "control"], "host_notified": true,
            "gateway": null, "endpoint": { "address": "10.0.0.5", "port": 3389, "cert_sha256": "ab" }
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::from_value(body).unwrap()
    };
    let controls = wire(json!({
        "access_valid_until": "2026-12-04T14:00:00Z", "idle_timeout_minutes": 15
    }))
    .controls();
    assert_eq!(controls.expires_at_unix, Some(1_796_392_800));
    assert_eq!(controls.idle_minutes, Some(15));
    assert!(!controls.view_only);
    assert!(controls.validate().is_ok());

    // Acesso sem prazo e CP anterior aos campos: nada além dos escopos.
    for extra in [
        json!({ "access_valid_until": null, "idle_timeout_minutes": null }),
        json!({}),
    ] {
        let controls = wire(extra).controls();
        assert_eq!(controls.expires_at_unix, None);
        assert_eq!(controls.idle_minutes, None);
    }

    let view = wire(json!({ "scopes": ["view"] })).controls();
    assert!(view.view_only, "sem o escopo control, somente visualização");
}
