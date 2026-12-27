//! Ponta a ponta com Keycloak real (T-402): bearer da API e login do console (Authorization Code
//! + PKCE), com MFA comprovado pelo `amr` que o próprio Keycloak emite depois de senha + OTP.
//!
//! Ignorado por padrão porque precisa de um Keycloak descartável. Rode
//! `crates/everydesk-cp/tests/keycloak-e2e.sh`: ele sobe a imagem oficial em loopback com senha de
//! admin aleatória, executa este teste e remove o contêiner. Realm, usuários, senhas e sementes OTP
//! são gerados a cada execução; nada disso fica no repositório.

// Código de teste fora de funções `#[test]`, onde o `allow-unwrap-in-tests` do clippy não alcança.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode, header};
use everydesk_core::policy::PolicyProfile;
use everydesk_cp::AppState;
use everydesk_cp::config::Config;
use everydesk_cp::keys::{CpKeys, random_bytes, random_token};
use everydesk_cp::oidc::OidcVerifier;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

const CLIENT_ID: &str = "everydesk-console";
const REDIRECT_URI: &str = "https://cp.test/console/callback";

struct E2eUser {
    name: &'static str,
    roles: &'static [&'static str],
    password: String,
    otp_secret: Option<String>,
}

impl E2eUser {
    fn new(name: &'static str, roles: &'static [&'static str], otp: bool) -> Self {
        Self {
            name,
            roles,
            password: random_token(),
            otp_secret: otp.then(|| hex_string(&random_bytes::<10>())),
        }
    }

    /// Código TOTP (RFC 6238, SHA-1, 6 dígitos) com a semente gravada no Keycloak; o Keycloak usa
    /// os bytes do texto da semente como chave.
    fn totp(&self) -> Option<String> {
        let secret = self.otp_secret.as_ref()?;
        let counter = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            / 30;
        let key =
            ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret.as_bytes());
        let mac = ring::hmac::sign(&key, &counter.to_be_bytes());
        let mac = mac.as_ref();
        let offset = usize::from(mac[mac.len() - 1] & 0x0f);
        let code = u32::from_be_bytes(mac[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
        Some(format!("{:06}", code % 1_000_000))
    }

    fn representation(&self) -> Value {
        let mut credentials = vec![json!({
            "type": "password", "value": self.password, "temporary": false
        })];
        if let Some(secret) = &self.otp_secret {
            credentials.push(json!({
                "type": "otp",
                "secretData": json!({ "value": secret }).to_string(),
                "credentialData": json!({
                    "subType": "totp", "digits": 6, "counter": 0, "period": 30, "algorithm": "HmacSHA1"
                }).to_string(),
            }));
        }
        json!({
            "username": self.name, "enabled": true, "firstName": self.name, "lastName": "E2E",
            "email": format!("{}@e2e.invalid", self.name), "emailVerified": true,
            "realmRoles": self.roles, "groups": ["/suporte"], "credentials": credentials,
        })
    }
}

fn hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Keycloak {
    base: String,
    http: reqwest::Client,
    admin_token: String,
}

impl Keycloak {
    async fn connect() -> Self {
        let base =
            std::env::var("EVERYDESK_KC_URL").unwrap_or_else(|_| "http://127.0.0.1:18080".into());
        let user = std::env::var("EVERYDESK_KC_ADMIN_USER").unwrap_or_else(|_| "admin".into());
        let password = std::env::var("EVERYDESK_KC_ADMIN_PASSWORD")
            .expect("EVERYDESK_KC_ADMIN_PASSWORD ausente; use tests/keycloak-e2e.sh");
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let response: Value = http
            .post(format!(
                "{base}/realms/master/protocol/openid-connect/token"
            ))
            .form(&[
                ("grant_type", "password"),
                ("client_id", "admin-cli"),
                ("username", user.as_str()),
                ("password", password.as_str()),
            ])
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        Self {
            base,
            http,
            admin_token: response["access_token"].as_str().unwrap().to_owned(),
        }
    }

    async fn admin(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Value {
        let mut request = self
            .http
            .request(method, format!("{}/admin/realms{path}", self.base))
            .bearer_auth(&self.admin_token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert!(status.is_success(), "{path}: {status} {text}");
        serde_json::from_str(&text).unwrap_or(Value::Null)
    }

    async fn create_realm(&self, realm: &str, users: &[E2eUser]) {
        let mapper = |name: &str, kind: &str, config: Value| json!({ "name": name, "protocol": "openid-connect", "protocolMapper": kind, "config": config });
        let representation = json!({
            "realm": realm, "enabled": true, "sslRequired": "none",
            "roles": { "realm": [{ "name": "everydesk-admin" }, { "name": "everydesk-operator" }] },
            "groups": [{ "name": "suporte" }],
            "clients": [{
                "clientId": CLIENT_ID, "publicClient": true, "standardFlowEnabled": true,
                "directAccessGrantsEnabled": true, "redirectUris": [REDIRECT_URI],
                "attributes": { "pkce.code.challenge.method": "S256" },
                "protocolMappers": [
                    mapper("aud-cp", "oidc-audience-mapper", json!({
                        "included.custom.audience": "everydesk-cp",
                        "access.token.claim": "true", "id.token.claim": "false"
                    })),
                    mapper("groups", "oidc-group-membership-mapper", json!({
                        "claim.name": "groups", "full.path": "false",
                        "access.token.claim": "true", "id.token.claim": "true"
                    })),
                    // O console lê papéis do ID token; por padrão o Keycloak só os põe no access token.
                    mapper("realm-roles", "oidc-usermodel-realm-role-mapper", json!({
                        "claim.name": "realm_access.roles", "multivalued": "true",
                        "access.token.claim": "true", "id.token.claim": "true"
                    })),
                    mapper("amr", "oidc-amr-mapper", json!({
                        "access.token.claim": "true", "id.token.claim": "true"
                    })),
                ],
            }],
            "users": users.iter().map(E2eUser::representation).collect::<Vec<_>>(),
        });
        self.admin(reqwest::Method::POST, "", Some(representation))
            .await;
        // Sem valor de referência nas execuções o Keycloak emite `amr` vazio, mesmo com OTP.
        let references = BTreeMap::from([
            ("direct-grant-validate-password", "pwd"),
            ("direct-grant-validate-otp", "otp"),
            ("auth-username-password-form", "pwd"),
            ("auth-otp-form", "otp"),
        ]);
        for flow in ["direct%20grant", "browser"] {
            let executions = self
                .admin(
                    reqwest::Method::GET,
                    &format!("/{realm}/authentication/flows/{flow}/executions"),
                    None,
                )
                .await;
            for execution in executions.as_array().unwrap() {
                let provider = execution["providerId"].as_str().unwrap_or_default();
                if let Some(reference) = references.get(provider) {
                    let id = execution["id"].as_str().unwrap();
                    self.admin(
                        reqwest::Method::POST,
                        &format!("/{realm}/authentication/executions/{id}/config"),
                        Some(json!({
                            "alias": format!("amr-{provider}"),
                            "config": { "default.reference.value": reference }
                        })),
                    )
                    .await;
                }
            }
        }
    }

    async fn password_grant(&self, realm: &str, user: &E2eUser) -> String {
        let mut form = vec![
            ("grant_type", "password".to_owned()),
            ("client_id", CLIENT_ID.to_owned()),
            ("username", user.name.to_owned()),
            ("password", user.password.clone()),
            ("scope", "openid".to_owned()),
        ];
        if let Some(code) = user.totp() {
            form.push(("totp", code));
        }
        let response = self
            .http
            .post(format!(
                "{}/realms/{realm}/protocol/openid-connect/token",
                self.base
            ))
            .form(&form)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let body: Value = response.json().await.unwrap();
        assert!(
            status.is_success(),
            "token de {}: {status} {body}",
            user.name
        );
        body["access_token"].as_str().unwrap().to_owned()
    }

    /// Faz no Keycloak o que o navegador faria (formulário de senha e de OTP) e devolve a URL de
    /// retorno para o callback do console.
    async fn browser_login(&self, authorize_url: &str, user: &E2eUser) -> String {
        let mut cookies = CookieJar::default();
        let page = self.http.get(authorize_url).send().await.unwrap();
        cookies.store(page.headers());
        let html = page.text().await.unwrap();
        let mut response = self
            .http
            .post(form_action(&html))
            .header(header::COOKIE, cookies.header())
            .form(&[
                ("username", user.name),
                ("password", user.password.as_str()),
                ("credentialId", ""),
            ])
            .send()
            .await
            .unwrap();
        cookies.store(response.headers());
        if let Some(code) = user.totp() {
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "esperava o formulário de OTP"
            );
            let html = response.text().await.unwrap();
            response = self
                .http
                .post(form_action(&html))
                .header(header::COOKIE, cookies.header())
                .form(&[("otp", code.as_str()), ("login", "Entrar")])
                .send()
                .await
                .unwrap();
        }
        assert_eq!(
            response.status(),
            StatusCode::FOUND,
            "login de {} não concluiu",
            user.name
        );
        response.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned()
    }
}

#[derive(Default)]
struct CookieJar(BTreeMap<String, String>);

impl CookieJar {
    fn store(&mut self, headers: &HeaderMap) {
        for value in headers.get_all(header::SET_COOKIE) {
            let Some((name, rest)) = value.to_str().ok().and_then(|v| v.split_once('=')) else {
                continue;
            };
            let value = rest.split(';').next().unwrap_or_default();
            if value.is_empty() {
                self.0.remove(name);
            } else {
                self.0.insert(name.to_owned(), value.to_owned());
            }
        }
    }

    fn header(&self) -> String {
        self.0
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// `action` do primeiro formulário da página de login do Keycloak.
fn form_action(html: &str) -> String {
    let form = &html[html.find("<form").expect("página sem formulário")..];
    let start = form.find("action=\"").unwrap() + "action=\"".len();
    let end = start + form[start..].find('"').unwrap();
    form[start..end].replace("&amp;", "&")
}

fn peer() -> ConnectInfo<SocketAddr> {
    ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41000)))
}

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let mut request = builder.body(body).unwrap();
    request.extensions_mut().insert(peer());
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn cookie_pair(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with(&format!("{name}=")))
        .map(|value| value.split(';').next().unwrap().to_owned())
}

/// Login completo no console: `/console/login` → Keycloak (senha e OTP) → `/console/callback`.
async fn console_login(
    app: &Router,
    keycloak: &Keycloak,
    user: &E2eUser,
) -> (StatusCode, Option<String>, String) {
    let (status, headers, _) = call(app, "GET", "/console/login", None, None, None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let login_cookie = cookie_pair(&headers, everydesk_cp::console::LOGIN_COOKIE).unwrap();
    let authorize_url = headers[header::LOCATION].to_str().unwrap().to_owned();
    let callback = keycloak.browser_login(&authorize_url, user).await;
    let query = callback
        .strip_prefix(&format!("{REDIRECT_URI}?"))
        .expect("retorno fora do redirect_uri cadastrado");
    let (status, headers, body) = call(
        app,
        "GET",
        &format!("/console/callback?{query}"),
        None,
        Some(&login_cookie),
        None,
    )
    .await;
    (
        status,
        cookie_pair(&headers, everydesk_cp::console::SESSION_COOKIE),
        body,
    )
}

#[sqlx::test]
#[ignore = "requer Keycloak descartável; rode crates/everydesk-cp/tests/keycloak-e2e.sh"]
async fn keycloak_bearer_and_console_login_enforce_mfa_and_roles(pool: PgPool) {
    everydesk_cp::install_crypto_provider();
    let keycloak = Keycloak::connect().await;
    let realm = format!("everydesk-e2e-{}", hex_string(&random_bytes::<4>()));
    let users = [
        E2eUser::new("adm-api", &["everydesk-admin"], true),
        E2eUser::new("adm-console", &["everydesk-admin"], true),
        E2eUser::new("adm-sem-mfa", &["everydesk-admin"], false),
        E2eUser::new("operador", &["everydesk-operator"], true),
        E2eUser::new("usuario", &[], false),
    ];
    keycloak.create_realm(&realm, &users).await;

    let issuer = format!("{}/realms/{realm}", keycloak.base);
    let config: Config = toml::from_str(&format!(
        r#"
listen = "127.0.0.1:0"
public_url = "https://cp.test"
signing_key_path = "/inexistente"
database_url = "postgres://definido-pelo-sqlx-test"

[oidc]
issuer = "{issuer}"
audience = "everydesk-cp"
client_id = "{CLIENT_ID}"
roles_claim = "realm_access.roles"
groups_claim = "groups"

[oidc.role_mapping]
admin = ["everydesk-admin"]
operator = ["everydesk-operator"]
"#
    ))
    .unwrap();
    config.validate().unwrap();
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let oidc = OidcVerifier::new(config.oidc.clone(), http);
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
    let by_name = |name: &str| users.iter().find(|u| u.name == name).unwrap();

    // Bearer da API (token obtido direto do Keycloak, como um script de automação faria).
    let admin_api = keycloak.password_grant(&realm, by_name("adm-api")).await;
    let token_body = json!({ "kind": "host" });
    let (status, _, body) = call(
        &app,
        "POST",
        "/v1/admin/enrollment-tokens",
        Some(&admin_api),
        None,
        Some(token_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "admin com senha + OTP: {body}");
    // O Keycloak emite `acr` = 1 com ou sem OTP: o MFA vem do `amr` (pwd + otp).
    let assurance: Option<String> =
        sqlx::query_scalar("SELECT mfa_assurance FROM users WHERE display_name = 'adm-api E2E'")
            .fetch_optional(&pool)
            .await
            .unwrap();
    assert_eq!(assurance.as_deref(), Some("acr:1"));

    let admin_no_mfa = keycloak
        .password_grant(&realm, by_name("adm-sem-mfa"))
        .await;
    let (status, _, body) = call(
        &app,
        "POST",
        "/v1/admin/enrollment-tokens",
        Some(&admin_no_mfa),
        None,
        Some(token_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("MFA"), "{body}");

    let operator = keycloak.password_grant(&realm, by_name("operador")).await;
    let (status, _, _) = call(
        &app,
        "GET",
        "/v1/admin/gateways",
        Some(&operator),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "operador com MFA lê gateways");
    let gateway = json!({ "name": "Sede", "host": "gw.e2e.invalid" });
    let (status, _, _) = call(
        &app,
        "POST",
        "/v1/admin/gateways",
        Some(&operator),
        None,
        Some(gateway),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "operador não cadastra gateway"
    );

    let plain = keycloak.password_grant(&realm, by_name("usuario")).await;
    let (status, _, _) = call(&app, "GET", "/v1/sessions", Some(&plain), None, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = call(
        &app,
        "POST",
        "/v1/admin/enrollment-tokens",
        Some(&plain),
        None,
        Some(token_body),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("permissão insuficiente"), "{body}");
    let (status, _, _) = call(
        &app,
        "GET",
        "/v1/sessions",
        Some("token-forjado"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Console: Authorization Code + PKCE contra o Keycloak, com OTP no formulário.
    let (status, session, body) = console_login(&app, &keycloak, by_name("adm-console")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let session = session.expect("cookie de sessão do console");
    let (status, _, body) =
        call(&app, "GET", "/console/gateways", None, Some(&session), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("Novo gateway"),
        "admin com MFA vê as ações de administração"
    );

    let (status, session, _) = console_login(&app, &keycloak, by_name("adm-sem-mfa")).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "admin sem MFA não entra no console"
    );
    assert!(session.is_none());

    keycloak
        .admin(reqwest::Method::DELETE, &format!("/{realm}"), None)
        .await;
}
