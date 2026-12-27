//! Status do host direto pela LAN, sem Control Plane (T-507): mTLS com identidade de
//! cliente própria e o certificado do host fixado pela impressão SHA-256 informada pelo administrador.
//!
//! A chave privada da identidade fica no cofre do sistema; em disco só o certificado público, cuja
//! impressão o administrador cola em `paired` no host.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::vault::{CredentialVault, VaultKey};

#[derive(Debug, thiserror::Error)]
pub enum LanError {
    #[error("impressão do host inválida: esperado SHA-256 com 64 dígitos hex")]
    InvalidPin,
    #[error("identidade LAN: {0}")]
    Identity(String),
    #[error("cofre: {0}")]
    Vault(String),
    #[error("host recusou ({status}): {code}")]
    Refused { status: u16, code: String },
    #[error("rede: {0}")]
    Http(String),
}

impl From<reqwest::Error> for LanError {
    fn from(e: reqwest::Error) -> Self {
        Self::Http(e.without_url().to_string())
    }
}

pub fn normalize_pin(text: &str) -> Option<String> {
    let hex: String = text
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    (hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit())).then_some(hex)
}

fn fingerprint(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

pub struct LanIdentity {
    cert_pem: String,
    key_pem: Zeroizing<String>,
}

impl std::fmt::Debug for LanIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LanIdentity")
            .field("fingerprint", &self.fingerprint().ok())
            .finish_non_exhaustive()
    }
}

impl LanIdentity {
    fn cert_path(root: &Path) -> PathBuf {
        root.join("lan-client.crt")
    }

    /// Cria no primeiro uso; depois reaproveita, para o pareamento no host continuar valendo.
    pub fn load_or_create(root: &Path, vault: &dyn CredentialVault) -> Result<Self, LanError> {
        let key = vault
            .load(VaultKey::lan_identity())
            .map_err(|e| LanError::Vault(e.to_string()))?;
        if let (Some(key_pem), Ok(cert_pem)) = (key, std::fs::read_to_string(Self::cert_path(root)))
        {
            return Ok(Self { cert_pem, key_pem });
        }
        let generated = rcgen::generate_simple_self_signed(vec!["everydesk-client".to_owned()])
            .map_err(|e| LanError::Identity(e.to_string()))?;
        let key_pem = Zeroizing::new(generated.signing_key.serialize_pem());
        vault
            .store(VaultKey::lan_identity(), &key_pem)
            .map_err(|e| LanError::Vault(e.to_string()))?;
        let cert_pem = generated.cert.pem();
        std::fs::create_dir_all(root).map_err(|e| LanError::Identity(e.to_string()))?;
        std::fs::write(Self::cert_path(root), &cert_pem)
            .map_err(|e| LanError::Identity(e.to_string()))?;
        Ok(Self { cert_pem, key_pem })
    }

    fn certs(&self) -> Result<Vec<CertificateDer<'static>>, LanError> {
        CertificateDer::pem_slice_iter(self.cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| LanError::Identity(e.to_string()))
    }

    /// O que o administrador cola em `paired` no `/etc/everydesk/lan.toml` do host.
    pub fn fingerprint(&self) -> Result<String, LanError> {
        self.certs()?
            .first()
            .map(|c| fingerprint(c.as_ref()))
            .ok_or_else(|| LanError::Identity("certificado ausente".into()))
    }
}

/// Confia só no certificado do host com a impressão fixada: sem CA e sem nome, como o pin do RDP.
#[derive(Debug)]
struct PinnedHost {
    pin: String,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedHost {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if fingerprint(end_entity.as_ref()) == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanEndpointStatus {
    pub endpoint: String,
    pub privacy_state: String,
    pub handoff: String,
    pub since_ms: u64,
}

#[derive(Debug)]
pub struct LanClient {
    http: reqwest::Client,
    base: String,
}

impl LanClient {
    /// `address` é `host:porta`; `server_pin`, a impressão que `everydesk-lan fingerprint` mostra no host.
    pub fn new(identity: &LanIdentity, address: &str, server_pin: &str) -> Result<Self, LanError> {
        let pin = normalize_pin(server_pin).ok_or(LanError::InvalidPin)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let key = PrivateKeyDer::from_pem_slice(identity.key_pem.as_bytes())
            .map_err(|e| LanError::Identity(e.to_string()))?;
        let tls = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| LanError::Identity(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedHost { pin, provider }))
            .with_client_auth_cert(identity.certs()?, key)
            .map_err(|e| LanError::Identity(e.to_string()))?;
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            http,
            base: format!("https://{address}"),
        })
    }

    async fn check(resp: reqwest::Response) -> Result<reqwest::Response, LanError> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        Err(LanError::Refused {
            status: status.as_u16(),
            code: body["error"]["code"]
                .as_str()
                .unwrap_or("sem código")
                .to_owned(),
        })
    }

    pub async fn status(&self) -> Result<Vec<LanEndpointStatus>, LanError> {
        let resp = self
            .http
            .get(format!("{}/v1/status", self.base))
            .send()
            .await?;
        Ok(Self::check(resp).await?.json().await?)
    }

    /// Só o aviso: a autorização é do titular, na sessão remota, com senha.
    pub async fn request_share(
        &self,
        endpoint: &str,
        scope: &str,
        minutes: u32,
    ) -> Result<(), LanError> {
        let resp = self
            .http
            .post(format!("{}/v1/share", self.base))
            .json(&serde_json::json!({ "endpoint": endpoint, "scope": scope, "minutes": minutes }))
            .send()
            .await?;
        Self::check(resp).await.map(|_| ())
    }
}
