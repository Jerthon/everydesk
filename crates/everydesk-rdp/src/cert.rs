use std::fmt;

use everydesk_core::ReasonCode;
use everydesk_core::cert::PresentedCert;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertTarget {
    Host,
    Gateway,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertContext {
    pub target: CertTarget,
    pub server_name: String,
    pub port: u16,
}

/// Certificado do servidor como apurado pelo motor, com a verificação de cadeia e de nome já feitas.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerCertificate {
    pub der: Vec<u8>,
    /// SHA-256 do DER, hexadecimal minúsculo.
    pub sha256: String,
    pub subject: String,
    pub issuer: String,
    pub not_before_unix: Option<i64>,
    pub not_after_unix: Option<i64>,
    pub chain_trusted: bool,
    pub hostname_matches: bool,
}

impl PeerCertificate {
    /// Ponte para `everydesk_core::cert::decide`.
    pub fn presented(&self) -> PresentedCert {
        PresentedCert {
            sha256: self.sha256.clone(),
            chain_trusted: self.chain_trusted,
            hostname_matches: self.hostname_matches,
        }
    }
}

impl fmt::Debug for PeerCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerCertificate")
            .field("sha256", &self.sha256)
            .field("subject", &self.subject)
            .field("issuer", &self.issuer)
            .field("not_before_unix", &self.not_before_unix)
            .field("not_after_unix", &self.not_after_unix)
            .field("chain_trusted", &self.chain_trusted)
            .field("hostname_matches", &self.hostname_matches)
            .field("der_len", &self.der.len())
            .finish()
    }
}

pub fn sha256_fingerprint(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

/// Veredito final, já com a decisão do usuário. Não existe variante "ignorar".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertVerdict {
    Accept,
    Reject(ReasonCode),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_lowercase_sha256() {
        assert_eq!(
            sha256_fingerprint(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
