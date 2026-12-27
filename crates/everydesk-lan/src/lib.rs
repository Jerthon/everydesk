//! API de status na LAN do host (T-507): opcional e desligada por padrão.
//!
//! Roda num processo próprio, sem privilégio, para a rede nunca falar direto com o agentd. Só clientes
//! pareados entram: TLS 1.3 com certificado de cliente aceito pela impressão SHA-256 cadastrada pelo
//! administrador. Expõe estado de privacidade por endpoint (sem UID, sessão ou IP) e o pedido de
//! compartilhamento, que vira apenas o aviso no painel — quem autoriza é o titular, com senha.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LanConfig {
    pub listen: SocketAddr,
    /// Impressões SHA-256 (hex) dos certificados de cliente pareados.
    #[serde(default)]
    pub paired: Vec<String>,
    #[serde(default = "default_cert")]
    pub cert_path: PathBuf,
    #[serde(default = "default_key")]
    pub key_path: PathBuf,
}

fn default_cert() -> PathBuf {
    "/var/lib/everydesk-lan/server.crt".into()
}

fn default_key() -> PathBuf {
    "/var/lib/everydesk-lan/server.key".into()
}

/// Impressão normalizada: 64 dígitos hex minúsculos, com ou sem `:`.
pub fn normalize_fingerprint(text: &str) -> Option<String> {
    let hex: String = text
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    (hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit())).then_some(hex)
}

pub fn fingerprint(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

impl LanConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let cfg: Self = toml::from_str(&std::fs::read_to_string(path)?)?;
        for fp in &cfg.paired {
            anyhow::ensure!(
                normalize_fingerprint(fp).is_some(),
                "impressão inválida em paired: {fp}"
            );
        }
        Ok(cfg)
    }

    fn pins(&self) -> Vec<String> {
        self.paired
            .iter()
            .filter_map(|p| normalize_fingerprint(p))
            .collect()
    }
}

/// Aceita só certificado de cliente cuja impressão está pareada; a assinatura do handshake continua
/// verificada pelo provedor, então quem não tem a chave privada não passa.
#[derive(Debug)]
pub struct PinnedClients {
    pins: Vec<String>,
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for PinnedClients {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let fp = fingerprint(end_entity.as_ref());
        if self.pins.contains(&fp) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn server_config(
    cert_pem: &[u8],
    key_pem: &[u8],
    paired: &LanConfig,
) -> anyhow::Result<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem).collect::<Result<_, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem)?;
    let verifier = Arc::new(PinnedClients {
        pins: paired.pins(),
        provider: provider.clone(),
    });
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    Ok(Arc::new(config))
}

/// O que o serviço pede ao agentd; trait para os testes não dependerem do barramento de sistema.
#[async_trait]
pub trait AgentApi: Send + Sync {
    async fn lan_status(&self) -> Result<String, String>;
    async fn lan_share_request(
        &self,
        endpoint: &str,
        scope: &str,
        minutes: u32,
    ) -> Result<(), String>;
}

#[derive(Debug)]
pub struct DbusAgent {
    conn: zbus::Connection,
}

impl DbusAgent {
    pub async fn system() -> anyhow::Result<Self> {
        Ok(Self {
            conn: zbus::Connection::system().await?,
        })
    }
}

#[async_trait]
impl AgentApi for DbusAgent {
    async fn lan_status(&self) -> Result<String, String> {
        let proxy = everydesk_probe::agent_api::Agent1Proxy::new(&self.conn)
            .await
            .map_err(|e| e.to_string())?;
        proxy.lan_status().await.map_err(|e| e.to_string())
    }

    async fn lan_share_request(
        &self,
        endpoint: &str,
        scope: &str,
        minutes: u32,
    ) -> Result<(), String> {
        let proxy = everydesk_probe::agent_api::Agent1Proxy::new(&self.conn)
            .await
            .map_err(|e| e.to_string())?;
        proxy
            .lan_share_request(endpoint, scope, minutes)
            .await
            .map_err(|e| e.to_string())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareBody {
    endpoint: String,
    scope: String,
    minutes: u32,
}

fn error(status: StatusCode, code: &str) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": { "code": code } })),
    )
        .into_response()
}

async fn status(State(agent): State<Arc<dyn AgentApi>>) -> Response {
    match agent.lan_status().await {
        Ok(text) => match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(v) => Json(v).into_response(),
            Err(_) => error(StatusCode::BAD_GATEWAY, "resposta inválida do agente"),
        },
        // Detalhe do erro fica no log local; a rede só vê que o agente não respondeu.
        Err(e) => {
            tracing::warn!(error = %e, "agente indisponível");
            error(StatusCode::SERVICE_UNAVAILABLE, "agente indisponível")
        }
    }
}

async fn share(State(agent): State<Arc<dyn AgentApi>>, Json(body): Json<ShareBody>) -> Response {
    if body.endpoint.len() > 64 || !(5..=60).contains(&body.minutes) {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "pedido inválido");
    }
    match agent
        .lan_share_request(&body.endpoint, &body.scope, body.minutes)
        .await
    {
        Ok(()) => (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({ "status": "aviso enviado ao titular" })),
        )
            .into_response(),
        Err(e) if e.contains("ED-PRIV-012") => error(StatusCode::CONFLICT, "ED-PRIV-012"),
        Err(e) => {
            tracing::warn!(error = %e, "pedido de compartilhamento recusado");
            error(StatusCode::CONFLICT, "pedido recusado pelo agente")
        }
    }
}

pub fn router(agent: Arc<dyn AgentApi>) -> Router {
    Router::new()
        .route("/v1/status", get(status))
        .route("/v1/share", post(share))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(agent)
}

pub async fn serve(
    listen: SocketAddr,
    tls: Arc<ServerConfig>,
    agent: Arc<dyn AgentApi>,
) -> std::io::Result<()> {
    axum_server::bind_rustls(
        listen,
        axum_server::tls_rustls::RustlsConfig::from_config(tls),
    )
    .serve(router(agent).into_make_service())
    .await
}

#[cfg(test)]
mod tests;
