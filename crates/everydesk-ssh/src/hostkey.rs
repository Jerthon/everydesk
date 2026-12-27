use std::str::FromStr as _;

use everydesk_core::ReasonCode;
use everydesk_core::cert::normalize_fingerprint;
use russh::keys::ssh_key::Fingerprint;
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{Algorithm, HashAlg, PublicKey, PublicKeyOrCertificate};
use serde::{Deserialize, Serialize};

/// Chave apresentada pelo servidor, pronta para exibição e comparação fora de banda.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostKeyInfo {
    /// Nome OpenSSH do algoritmo (`ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa`).
    pub algorithm: String,
    /// Forma do `ssh-keygen -lf`, que o administrador consegue conferir no host.
    pub fingerprint: String,
    /// O mesmo hash em hexadecimal minúsculo, a forma guardada no perfil.
    pub sha256_hex: String,
}

impl HostKeyInfo {
    pub fn of(key: &PublicKey) -> Self {
        Self::of_key_data(key.key_data())
    }

    fn of_key_data(key: &KeyData) -> Self {
        let fingerprint = key.fingerprint(HashAlg::Sha256);
        Self {
            algorithm: key.algorithm().as_str().to_owned(),
            fingerprint: fingerprint.to_string(),
            sha256_hex: hex::encode(fingerprint.as_bytes()),
        }
    }

    /// O cliente não anuncia algoritmos de certificado, então o servidor apresenta a chave pura;
    /// se ainda assim vier certificado, a fixação vale para a chave certificada.
    pub(crate) fn from_presented(presented: &PublicKeyOrCertificate) -> Self {
        match presented {
            PublicKeyOrCertificate::PublicKey { key, .. } => Self::of(key),
            PublicKeyOrCertificate::Certificate(cert) => Self::of_key_data(cert.public_key()),
        }
    }
}

/// Impressão fixada no perfil. Não é segredo; o algoritmo entra para o cliente pedir ao servidor
/// justamente a chave fixada, evitando alarme falso de troca quando o host tem várias chaves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostKeyPin {
    pub algorithm: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HostKeyPinError {
    #[error("algoritmo de chave SSH desconhecido: {0}")]
    Algorithm(String),
    #[error("impressão SHA-256 inválida")]
    Fingerprint,
}

impl HostKeyPin {
    pub fn of(info: &HostKeyInfo) -> Self {
        Self {
            algorithm: info.algorithm.clone(),
            sha256: info.sha256_hex.clone(),
        }
    }

    /// Pré-fixação pelo administrador: aceita a forma `SHA256:` do OpenSSH ou hexadecimal.
    pub fn parse(algorithm: &str, fingerprint: &str) -> Result<Self, HostKeyPinError> {
        let algorithm = Algorithm::from_str(algorithm.trim())
            .map_err(|_| HostKeyPinError::Algorithm(algorithm.trim().to_owned()))?;
        let fingerprint = fingerprint.trim();
        let sha256 = if fingerprint.starts_with("SHA256:") {
            let parsed =
                Fingerprint::from_str(fingerprint).map_err(|_| HostKeyPinError::Fingerprint)?;
            hex::encode(parsed.as_bytes())
        } else {
            normalize_fingerprint(fingerprint)
        };
        if sha256.len() != 64 {
            return Err(HostKeyPinError::Fingerprint);
        }
        Ok(Self {
            algorithm: algorithm.as_str().to_owned(),
            sha256,
        })
    }

    pub(crate) fn algorithm(&self) -> Option<Algorithm> {
        Algorithm::from_str(&self.algorithm).ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyDecision {
    Accept,
    /// Chave desconhecida: só a confirmação explícita desta impressão fixa e libera.
    OfferPin,
    Reject(ReasonCode),
}

/// Mesmas regras do certificado RDP: não existe caminho de "ignorar".
pub fn decide(
    pin: Option<&HostKeyPin>,
    presented: &HostKeyInfo,
    allow_tofu: bool,
) -> HostKeyDecision {
    match pin {
        Some(pin)
            if normalize_fingerprint(&pin.sha256) == presented.sha256_hex
                && pin.algorithm == presented.algorithm =>
        {
            HostKeyDecision::Accept
        }
        Some(_) => HostKeyDecision::Reject(ReasonCode::SshHostKeyChanged),
        None if allow_tofu => HostKeyDecision::OfferPin,
        None => HostKeyDecision::Reject(ReasonCode::SshHostKeyUnknown),
    }
}

/// Coloca a família do algoritmo fixado na frente das preferências do cliente; o servidor escolhe o
/// primeiro que tiver, então apresenta a chave fixada. As demais seguem na lista para não impedir
/// a conexão quando a fixação é de outro tipo de chave do mesmo host.
pub(crate) fn preferred_host_keys(
    defaults: &[Algorithm],
    pin: Option<&HostKeyPin>,
) -> Vec<Algorithm> {
    let Some(pinned) = pin.and_then(HostKeyPin::algorithm) else {
        return defaults.to_vec();
    };
    let same_family = |candidate: &Algorithm| match (&pinned, candidate) {
        // A chave RSA é uma só; o que varia é o hash da assinatura.
        (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }) => true,
        (left, right) => left == right,
    };
    let (mut first, rest): (Vec<_>, Vec<_>) = defaults.iter().cloned().partition(same_family);
    if first.is_empty() {
        first.push(pinned.clone());
    }
    first.extend(rest);
    first
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(sha: &str) -> HostKeyInfo {
        HostKeyInfo {
            algorithm: "ssh-ed25519".to_owned(),
            fingerprint: "SHA256:x".to_owned(),
            sha256_hex: sha.to_owned(),
        }
    }

    const SHA: &str = "6f9b2a6b3c8d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091";

    #[test]
    fn decision_matches_rdp_certificate_rules() {
        let pin = HostKeyPin {
            algorithm: "ssh-ed25519".to_owned(),
            sha256: SHA.to_uppercase(),
        };
        assert_eq!(
            decide(Some(&pin), &info(SHA), false),
            HostKeyDecision::Accept
        );
        let other = info(&SHA.replace('6', "7"));
        assert_eq!(
            decide(Some(&pin), &other, true),
            HostKeyDecision::Reject(ReasonCode::SshHostKeyChanged)
        );
        assert_eq!(decide(None, &info(SHA), true), HostKeyDecision::OfferPin);
        assert_eq!(
            decide(None, &info(SHA), false),
            HostKeyDecision::Reject(ReasonCode::SshHostKeyUnknown)
        );
    }

    #[test]
    fn same_hash_with_other_algorithm_is_a_change() {
        let pin = HostKeyPin {
            algorithm: "ecdsa-sha2-nistp256".to_owned(),
            sha256: SHA.to_owned(),
        };
        assert_eq!(
            decide(Some(&pin), &info(SHA), true),
            HostKeyDecision::Reject(ReasonCode::SshHostKeyChanged)
        );
    }

    #[test]
    fn parses_openssh_and_hex_fingerprints() {
        let hex_pin = HostKeyPin::parse("ssh-ed25519", &SHA.to_uppercase()).unwrap();
        assert_eq!(hex_pin.sha256, SHA);
        let key =
            russh::keys::PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519)
                .unwrap();
        let info = HostKeyInfo::of(key.public_key());
        assert!(info.fingerprint.starts_with("SHA256:"));
        let parsed = HostKeyPin::parse("ssh-ed25519", &info.fingerprint).unwrap();
        assert_eq!(parsed, HostKeyPin::of(&info));
        assert!(HostKeyPin::parse("ssh-ed25519", "abcd").is_err());
        assert!(HostKeyPin::parse("nao-existe", SHA).is_err());
    }

    #[test]
    fn pinned_family_goes_first() {
        let defaults = vec![
            Algorithm::Ed25519,
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
        ];
        let pin = HostKeyPin {
            algorithm: "ssh-rsa".to_owned(),
            sha256: SHA.to_owned(),
        };
        let order = preferred_host_keys(&defaults, Some(&pin));
        assert_eq!(order.len(), 3);
        assert!(matches!(order[0], Algorithm::Rsa { .. }));
        assert!(matches!(order[1], Algorithm::Rsa { .. }));
        assert_eq!(order[2], Algorithm::Ed25519);
        assert_eq!(preferred_host_keys(&defaults, None), defaults);
    }
}
