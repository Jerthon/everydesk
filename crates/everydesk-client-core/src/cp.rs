//! Cliente do Control Plane no app EveryDesk: registro do dispositivo,
//! login OIDC por device code (RFC 8628), hosts acessíveis, autorização com certificado pré-fixado,
//! `privacy_state` da sessão e pedido de compartilhamento.
//!
//! Segredos só no cofre do sistema: chave Ed25519 do dispositivo e token de renovação. Em disco fica
//! apenas a origem do CP e o id do dispositivo. O token de acesso vive em memória.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer, SigningKey};
use everydesk_core::cert::CertPolicy;
use everydesk_core::mode::SessionMode;
use everydesk_core::profile::{
    ConnectionProfile, GatewayConfig, GatewayTransport, RoutePreference,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::SessionControls;
use crate::vault::{CredentialVault, VaultKey};

#[derive(Debug, thiserror::Error)]
pub enum CpError {
    #[error("URL precisa ser https (http só em loopback): {0}")]
    InsecureUrl(String),
    #[error("este dispositivo não está registrado no Control Plane")]
    NotEnrolled,
    #[error("login no Control Plane necessário")]
    LoginRequired,
    #[error("o código de login expirou antes da confirmação")]
    LoginExpired,
    #[error("login recusado pelo provedor de identidade")]
    LoginDenied,
    #[error("o Control Plane não publica cliente para o app (sem native_client_id)")]
    NoNativeClient,
    #[error("Control Plane recusou ({status}): {code}")]
    Refused { status: u16, code: String },
    #[error("o Control Plane não entregou a impressão do certificado do host; conexão recusada")]
    MissingPin,
    #[error("rede: {0}")]
    Http(String),
    #[error("cofre: {0}")]
    Vault(String),
    #[error("estado local: {0}")]
    Store(String),
    #[error("resposta inválida do servidor: {0}")]
    Protocol(String),
}

impl From<reqwest::Error> for CpError {
    fn from(e: reqwest::Error) -> Self {
        // Sem URL no texto: query de token poderia aparecer em log.
        Self::Http(e.without_url().to_string())
    }
}

/// HTTPS obrigatório; HTTP só em loopback, para testes e CP local.
pub fn validate_url(url: &str) -> Result<String, CpError> {
    let trimmed = url.trim().trim_end_matches('/');
    // O host sai do parser: pelo prefixo do texto, `http://localhost:80@outro.example` passava como
    // loopback, e o pedido ia em claro para `outro.example`.
    let ok = reqwest::Url::parse(trimmed).is_ok_and(|parsed| match parsed.scheme() {
        "https" => true,
        "http" => matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")),
        _ => false,
    });
    if ok {
        Ok(trimmed.to_owned())
    } else {
        Err(CpError::InsecureUrl(trimmed.to_owned()))
    }
}

/// Mesmo formato do CP e do agente (`EDv1`).
pub fn canonical_message(
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    nonce_hex: &str,
    body: &[u8],
) -> String {
    format!(
        "EDv1\n{method}\n{path_and_query}\n{timestamp}\n{nonce_hex}\n{}",
        hex::encode(Sha256::digest(body))
    )
}

#[derive(Debug, Serialize, Deserialize)]
struct Stored {
    url: String,
    device_id: Uuid,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct MyEndpoint {
    pub id: Uuid,
    pub local_id: String,
    pub address: String,
    pub port: u16,
    pub allowed_modes: Vec<String>,
    pub pinned_cert_sha256: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct MyHost {
    pub host_device_id: Uuid,
    pub hostname: Option<String>,
    pub online: bool,
    pub endpoints: Vec<MyEndpoint>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EndpointTarget {
    pub address: String,
    pub port: u16,
    pub cert_sha256: Option<String>,
    /// O host só negocia TLS (KRdp com a senha da conta). Ausente em CP antigo: NLA, como antes.
    #[serde(default)]
    pub system_login: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GatewayTarget {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub transport: GatewayTransport,
    pub route: RoutePreference,
    pub cert_sha256: Option<String>,
}

#[derive(Clone, Deserialize)]
pub struct Authorization {
    pub session_id: Uuid,
    /// Prova de autorização vinculada à chave do dispositivo; tratada como segredo, nunca logada.
    pub connection_token: Zeroizing<String>,
    pub expires_at: String,
    pub mode: SessionMode,
    pub scopes: Vec<String>,
    /// Fim do acesso concedido. Ausente em acesso sem prazo e em CP antigo.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub access_valid_until: Option<time::OffsetDateTime>,
    /// Inatividade da política do host. Ausente em CP antigo: vale só a política do cliente.
    #[serde(default)]
    pub idle_timeout_minutes: Option<u32>,
    pub endpoint: EndpointTarget,
    pub gateway: Option<GatewayTarget>,
    pub host_notified: bool,
}

impl Authorization {
    /// O que o acesso impõe à sessão. `expires_at` fica de fora: é o prazo para conectar, não o da
    /// sessão.
    pub fn controls(&self) -> SessionControls {
        SessionControls {
            expires_at_unix: self.access_valid_until.map(|at| at.unix_timestamp()),
            idle_minutes: self.idle_timeout_minutes,
            ..SessionControls::default()
        }
        .with_scopes(&self.scopes)
    }
}

impl std::fmt::Debug for Authorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authorization")
            .field("session_id", &self.session_id)
            .field("mode", &self.mode)
            .field("endpoint", &self.endpoint)
            .field("gateway", &self.gateway)
            .field("host_notified", &self.host_notified)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct SessionView {
    pub id: Uuid,
    pub privacy_state: Option<String>,
    pub result: String,
    pub ended_at: Option<String>,
    pub deny_reason_code: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ShareResponse {
    pub request_id: Uuid,
    pub status: String,
    pub host_notified: bool,
}

/// O que mostrar ao usuário durante o login por device code. Só o endereço sem o código: o navegador
/// pede o código exibido no app, e é essa conferência que impede autorizar o dispositivo de outra
/// pessoa por um link recebido (RFC 8628, §5.4).
#[derive(Clone)]
pub struct DeviceLogin {
    pub user_code: String,
    pub verification_uri: String,
    device_code: Zeroizing<String>,
    interval: Duration,
    deadline: Instant,
    token_endpoint: String,
    client_id: String,
}

impl std::fmt::Debug for DeviceLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceLogin")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .finish_non_exhaustive()
    }
}

struct Access {
    token: Zeroizing<String>,
    valid_until: Instant,
}

/// Endpoints do IdP, da descoberta OIDC indicada pelo CP.
struct Idp {
    device_endpoint: String,
    token_endpoint: String,
    revocation_endpoint: Option<String>,
    client_id: String,
    scopes: Vec<String>,
}

pub struct CpClient {
    http: reqwest::Client,
    base: String,
    device_id: Uuid,
    key: SigningKey,
    vault: Arc<dyn CredentialVault>,
    access: Mutex<Option<Access>>,
}

impl std::fmt::Debug for CpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CpClient")
            .field("base", &self.base)
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

fn http_client() -> Result<reqwest::Client, CpError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(CpError::from)
}

fn random<const N: usize>() -> Result<[u8; N], CpError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|e| CpError::Store(e.to_string()))?;
    Ok(bytes)
}

async fn json_or_refusal(resp: reqwest::Response) -> Result<Value, CpError> {
    let status = resp.status();
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    if status.is_success() {
        Ok(body)
    } else {
        let code = body["error"]["code"]
            .as_str()
            .or_else(|| body["code"].as_str())
            .or_else(|| body["error"].as_str())
            .unwrap_or("sem código")
            .to_owned();
        Err(CpError::Refused {
            status: status.as_u16(),
            code,
        })
    }
}

impl CpClient {
    pub fn store_path(root: &Path) -> PathBuf {
        root.join("control-plane.json")
    }

    pub fn device_id(&self) -> Uuid {
        self.device_id
    }

    pub fn base_url(&self) -> &str {
        &self.base
    }

    /// `None` quando o dispositivo nunca foi registrado neste perfil de usuário.
    pub fn load(root: &Path, vault: Arc<dyn CredentialVault>) -> Result<Option<Self>, CpError> {
        let text = match std::fs::read_to_string(Self::store_path(root)) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(CpError::Store(e.to_string())),
        };
        let stored: Stored =
            serde_json::from_str(&text).map_err(|e| CpError::Store(e.to_string()))?;
        let seed = vault
            .load(VaultKey::cp_device(stored.device_id))
            .map_err(|e| CpError::Vault(e.to_string()))?
            .ok_or(CpError::NotEnrolled)?;
        let bytes: Zeroizing<Vec<u8>> = Zeroizing::new(
            STANDARD
                .decode(seed.as_bytes())
                .map_err(|_| CpError::Vault("chave do dispositivo corrompida".into()))?,
        );
        let seed: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| CpError::Vault("chave do dispositivo corrompida".into()))?;
        Ok(Some(Self {
            http: http_client()?,
            base: validate_url(&stored.url)?,
            device_id: stored.device_id,
            key: SigningKey::from_bytes(&seed),
            vault,
            access: Mutex::new(None),
        }))
    }

    /// Registro com token de uso único do administrador. A chave nasce aqui e só a pública sai.
    pub async fn enroll(
        root: &Path,
        vault: Arc<dyn CredentialVault>,
        url: &str,
        token: &str,
        hostname: Option<&str>,
    ) -> Result<Self, CpError> {
        let base = validate_url(url)?;
        let http = http_client()?;
        let seed = Zeroizing::new(random::<32>()?);
        let key = SigningKey::from_bytes(&seed);
        let body = json!({
            "token": token,
            "public_key": STANDARD.encode(key.verifying_key().to_bytes()),
            "kind": "client",
            "os": std::env::consts::OS,
            "os_version": std::env::consts::ARCH,
            "logical_hostname": hostname,
        });
        let resp = http
            .post(format!("{base}/v1/devices/enroll"))
            .json(&body)
            .send()
            .await?;
        let value = json_or_refusal(resp).await?;
        let device_id: Uuid = value["device_id"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| CpError::Protocol("enrollment sem device_id".into()))?;
        vault
            .store(
                VaultKey::cp_device(device_id),
                &Zeroizing::new(STANDARD.encode(seed.as_slice())),
            )
            .map_err(|e| CpError::Vault(e.to_string()))?;
        let stored = serde_json::to_vec_pretty(&Stored {
            url: base.clone(),
            device_id,
        })
        .map_err(|e| CpError::Store(e.to_string()))?;
        write_private(&Self::store_path(root), &stored)?;
        Ok(Self {
            http,
            base,
            device_id,
            key,
            vault,
            access: Mutex::new(None),
        })
    }

    async fn idp(&self) -> Result<Idp, CpError> {
        let resp = self
            .http
            .get(format!("{}/v1/cp/oidc", self.base))
            .send()
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(CpError::NoNativeClient);
        }
        let disc = json_or_refusal(resp).await?;
        let issuer = validate_url(disc["issuer"].as_str().unwrap_or_default())?;
        let client_id = disc["client_id"]
            .as_str()
            .ok_or_else(|| CpError::Protocol("descoberta sem client_id".into()))?
            .to_owned();
        let scopes: Vec<String> = disc["scopes"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let resp = self
            .http
            .get(format!("{issuer}/.well-known/openid-configuration"))
            .send()
            .await?;
        let meta = json_or_refusal(resp).await?;
        let device_endpoint = validate_url(
            meta["device_authorization_endpoint"]
                .as_str()
                .ok_or_else(|| CpError::Protocol("IdP sem device code (RFC 8628)".into()))?,
        )?;
        let token_endpoint = validate_url(meta["token_endpoint"].as_str().unwrap_or_default())?;
        // Revogação inválida não impede o login; só faz o logout ficar restrito a este dispositivo.
        let revocation_endpoint = meta["revocation_endpoint"]
            .as_str()
            .and_then(|url| validate_url(url).ok());
        Ok(Idp {
            device_endpoint,
            token_endpoint,
            revocation_endpoint,
            client_id,
            scopes,
        })
    }

    pub async fn start_login(&self) -> Result<DeviceLogin, CpError> {
        let mut idp = self.idp().await?;
        // Sem offline_access não vem refresh token e o login valeria só minutos.
        for needed in ["openid", "offline_access"] {
            if !idp.scopes.iter().any(|s| s == needed) {
                idp.scopes.push(needed.into());
            }
        }
        let resp = self
            .http
            .post(&idp.device_endpoint)
            .form(&[
                ("client_id", idp.client_id.as_str()),
                ("scope", &idp.scopes.join(" ")),
            ])
            .send()
            .await?;
        let v = json_or_refusal(resp).await?;
        let field = |k: &str| v[k].as_str().map(str::to_owned);
        Ok(DeviceLogin {
            user_code: field("user_code")
                .ok_or_else(|| CpError::Protocol("sem user_code".into()))?,
            verification_uri: field("verification_uri")
                .ok_or_else(|| CpError::Protocol("sem verification_uri".into()))?,
            device_code: Zeroizing::new(
                field("device_code").ok_or_else(|| CpError::Protocol("sem device_code".into()))?,
            ),
            interval: Duration::from_secs(v["interval"].as_u64().unwrap_or(5).max(1)),
            deadline: Instant::now() + Duration::from_secs(v["expires_in"].as_u64().unwrap_or(600)),
            token_endpoint: idp.token_endpoint,
            client_id: idp.client_id,
        })
    }

    /// Espera o usuário confirmar no navegador, respeitando `interval`/`slow_down` do IdP.
    pub async fn finish_login(&self, login: &DeviceLogin) -> Result<(), CpError> {
        let mut interval = login.interval;
        loop {
            if Instant::now() >= login.deadline {
                return Err(CpError::LoginExpired);
            }
            tokio::time::sleep(interval).await;
            let resp = self
                .http
                .post(&login.token_endpoint)
                .form(&[
                    ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                    ("device_code", login.device_code.as_str()),
                    ("client_id", login.client_id.as_str()),
                ])
                .send()
                .await?;
            let ok = resp.status().is_success();
            let v: Value = resp.json().await.unwrap_or(Value::Null);
            if ok {
                return self.accept_tokens(&v, &login.token_endpoint, &login.client_id);
            }
            match v["error"].as_str() {
                Some("authorization_pending") => {}
                Some("slow_down") => interval += Duration::from_secs(5),
                Some("expired_token") => return Err(CpError::LoginExpired),
                Some("access_denied") => return Err(CpError::LoginDenied),
                other => {
                    return Err(CpError::Refused {
                        status: 400,
                        code: other.unwrap_or("sem código").to_owned(),
                    });
                }
            }
        }
    }

    fn accept_tokens(
        &self,
        v: &Value,
        token_endpoint: &str,
        client_id: &str,
    ) -> Result<(), CpError> {
        let access = v["access_token"]
            .as_str()
            .ok_or_else(|| CpError::Protocol("sem access_token".into()))?;
        let expires = v["expires_in"].as_u64().unwrap_or(300);
        if let Some(refresh) = v["refresh_token"].as_str() {
            // Endpoint e client_id vão junto: a renovação não depende de nova descoberta.
            let record = Zeroizing::new(
                json!({ "refresh_token": refresh, "token_endpoint": token_endpoint, "client_id": client_id })
                    .to_string(),
            );
            self.vault
                .store(VaultKey::cp_token(self.device_id), &record)
                .map_err(|e| CpError::Vault(e.to_string()))?;
        }
        if let Ok(mut slot) = self.access.lock() {
            *slot = Some(Access {
                token: Zeroizing::new(access.to_owned()),
                // Margem de 30 s para o token não vencer no meio da requisição.
                valid_until: Instant::now() + Duration::from_secs(expires.saturating_sub(30)),
            });
        }
        Ok(())
    }

    async fn bearer(&self) -> Result<Zeroizing<String>, CpError> {
        if let Ok(slot) = self.access.lock()
            && let Some(a) = slot.as_ref()
            && Instant::now() < a.valid_until
        {
            return Ok(a.token.clone());
        }
        let record = self
            .vault
            .load(VaultKey::cp_token(self.device_id))
            .map_err(|e| CpError::Vault(e.to_string()))?
            .ok_or(CpError::LoginRequired)?;
        let rec: Value = serde_json::from_str(&record).map_err(|_| CpError::LoginRequired)?;
        let (Some(refresh), Some(endpoint), Some(client_id)) = (
            rec["refresh_token"].as_str(),
            rec["token_endpoint"].as_str(),
            rec["client_id"].as_str(),
        ) else {
            return Err(CpError::LoginRequired);
        };
        let endpoint = validate_url(endpoint)?;
        let resp = self
            .http
            .post(&endpoint)
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh),
                ("client_id", client_id),
            ])
            .send()
            .await?;
        if !resp.status().is_success() {
            // Refresh recusado (expirado, revogado no IdP): só um login novo resolve.
            let _ = self.vault.delete(VaultKey::cp_token(self.device_id));
            return Err(CpError::LoginRequired);
        }
        let v: Value = resp.json().await?;
        self.accept_tokens(&v, &endpoint, client_id)?;
        self.access
            .lock()
            .ok()
            .and_then(|s| s.as_ref().map(|a| a.token.clone()))
            .ok_or(CpError::LoginRequired)
    }

    /// Há login guardado neste dispositivo. Não consulta o IdP: um refresh revogado lá só aparece na
    /// próxima chamada, que apaga o registro e pede login de novo.
    pub fn has_login(&self) -> bool {
        let fresh_access = self.access.lock().is_ok_and(|slot| {
            slot.as_ref()
                .is_some_and(|a| Instant::now() < a.valid_until)
        });
        fresh_access
            || matches!(
                self.vault.load(VaultKey::cp_token(self.device_id)),
                Ok(Some(_))
            )
    }

    /// Sai neste dispositivo e, quando o IdP publica revogação (RFC 7009), encerra também a sessão
    /// offline lá. A revogação é melhor esforço: sem rede, o login local sai do mesmo jeito.
    pub async fn logout(&self) -> Result<(), CpError> {
        if let Ok(mut slot) = self.access.lock() {
            *slot = None;
        }
        let record = self
            .vault
            .load(VaultKey::cp_token(self.device_id))
            .map_err(|e| CpError::Vault(e.to_string()))?;
        self.vault
            .delete(VaultKey::cp_token(self.device_id))
            .map_err(|e| CpError::Vault(e.to_string()))?;
        if let Some(record) = record {
            // Prazo curto: sair não pode ficar preso a um IdP fora do ar.
            match tokio::time::timeout(Duration::from_secs(10), self.revoke(&record)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "login apagado; o IdP não confirmou a revogação")
                }
                Err(_) => tracing::warn!("login apagado; o IdP não respondeu à revogação a tempo"),
            }
        }
        Ok(())
    }

    async fn revoke(&self, record: &str) -> Result<(), CpError> {
        let rec: Value = serde_json::from_str(record).map_err(|e| CpError::Store(e.to_string()))?;
        let (Some(refresh), Some(client_id)) =
            (rec["refresh_token"].as_str(), rec["client_id"].as_str())
        else {
            return Ok(());
        };
        let Some(endpoint) = self.idp().await?.revocation_endpoint else {
            return Ok(());
        };
        let resp = self
            .http
            .post(&endpoint)
            .form(&[
                ("token", refresh),
                ("token_type_hint", "refresh_token"),
                ("client_id", client_id),
            ])
            .send()
            .await?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(CpError::Refused {
                status: resp.status().as_u16(),
                code: "revogação recusada".into(),
            })
        }
    }

    async fn get(&self, path: &str) -> Result<Value, CpError> {
        let token = self.bearer().await?;
        let resp = self
            .http
            .get(format!("{}{path}", self.base))
            .bearer_auth(token.as_str())
            .send()
            .await?;
        json_or_refusal(resp).await
    }

    /// Bearer do usuário + assinatura do dispositivo: o CP vincula a sessão aos dois.
    async fn send_signed(&self, method: &str, path: &str, body: &Value) -> Result<Value, CpError> {
        let token = self.bearer().await?;
        let bytes = serde_json::to_vec(body).map_err(|e| CpError::Protocol(e.to_string()))?;
        let nonce = hex::encode(random::<16>()?);
        let ts = time::OffsetDateTime::now_utc().unix_timestamp();
        let message = canonical_message(method, path, ts, &nonce, &bytes);
        let signature = STANDARD.encode(self.key.sign(message.as_bytes()).to_bytes());
        let method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| CpError::Protocol(e.to_string()))?;
        let resp = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(token.as_str())
            .header("x-everydesk-device", self.device_id.to_string())
            .header("x-everydesk-timestamp", ts.to_string())
            .header("x-everydesk-nonce", nonce)
            .header("x-everydesk-signature", signature)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(bytes)
            .send()
            .await?;
        json_or_refusal(resp).await
    }

    pub async fn hosts(&self) -> Result<Vec<MyHost>, CpError> {
        serde_json::from_value(self.get("/v1/me/hosts").await?)
            .map_err(|e| CpError::Protocol(e.to_string()))
    }

    /// `mode`: um dos `allowed_modes` do endpoint (T-255); `None` fica com o padrão dele e não manda o campo, que
    /// um CP de antes recusaria.
    pub async fn authorize(
        &self,
        host_device_id: Uuid,
        endpoint_id: Uuid,
        mode: Option<SessionMode>,
    ) -> Result<Authorization, CpError> {
        let mut body = json!({ "host_device_id": host_device_id, "endpoint_id": endpoint_id });
        if let Some(mode) = mode {
            body["mode"] = json!(mode);
        }
        let v = self
            .send_signed("POST", "/v1/sessions/authorize", &body)
            .await?;
        serde_json::from_value(v).map_err(|e| CpError::Protocol(e.to_string()))
    }

    pub async fn session(&self, id: Uuid) -> Result<SessionView, CpError> {
        serde_json::from_value(self.get(&format!("/v1/sessions/{id}")).await?)
            .map_err(|e| CpError::Protocol(e.to_string()))
    }

    /// Só pede: a confirmação final é do titular, no host, com senha (polkit).
    pub async fn share(
        &self,
        id: Uuid,
        scope: &str,
        duration_minutes: u32,
    ) -> Result<ShareResponse, CpError> {
        let body = json!({ "scope": scope, "duration_minutes": duration_minutes });
        let v = self
            .send_signed("POST", &format!("/v1/sessions/{id}/share"), &body)
            .await?;
        serde_json::from_value(v).map_err(|e| CpError::Protocol(e.to_string()))
    }

    pub async fn stop_share(&self, id: Uuid) -> Result<(), CpError> {
        let token = self.bearer().await?;
        let resp = self
            .http
            .delete(format!("{}/v1/sessions/{id}/share", self.base))
            .bearer_auth(token.as_str())
            .send()
            .await?;
        json_or_refusal(resp).await.map(|_| ())
    }
}

/// Perfil de conexão a partir da autorização. Sem impressão fixada pelo CP a conexão não acontece:
/// no fluxo corporativo a fixação vem do CP, nunca de TOFU (ED-CLI-003).
pub fn profile_from(
    auth: &Authorization,
    name: &str,
) -> Result<(ConnectionProfile, Option<String>), CpError> {
    let pin = auth
        .endpoint
        .cert_sha256
        .clone()
        .filter(|p| !p.trim().is_empty())
        .ok_or(CpError::MissingPin)?;
    let mut profile = ConnectionProfile::new(name, auth.endpoint.address.clone());
    profile.target.port = auth.endpoint.port;
    profile.target.mode = auth.mode;
    profile.cert_policy = CertPolicy::Pinned { sha256: pin };
    // Vem do host, pelo CP: no perfil corporativo quem decide aceitar TLS no lugar de NLA não é o cliente.
    profile.system_login = auth.endpoint.system_login;
    let mut gateway_pin = None;
    if let Some(gw) = &auth.gateway {
        profile.gateway = Some(GatewayConfig {
            host: gw.host.clone(),
            port: gw.port,
            transport: gw.transport,
            account: None,
        });
        profile.route = gw.route;
        gateway_pin = gw.cert_sha256.clone();
    }
    Ok((profile, gateway_pin))
}

fn write_private(path: &Path, data: &[u8]) -> Result<(), CpError> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| CpError::Store(e.to_string()))?;
    }
    let tmp = path.with_extension("tmp");
    let mut options = std::fs::OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut f = options
        .open(&tmp)
        .map_err(|e| CpError::Store(e.to_string()))?;
    f.write_all(data)
        .and_then(|()| f.sync_all())
        .map_err(|e| CpError::Store(e.to_string()))?;
    std::fs::rename(&tmp, path).map_err(|e| CpError::Store(e.to_string()))
}

#[cfg(test)]
mod tests;
