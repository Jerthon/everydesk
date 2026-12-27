use serde::{Deserialize, Serialize};

use crate::reason::ReasonCode;

/// Política de certificado do perfil.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CertPolicy {
    SystemCa,
    EnterpriseCa { ca_id: String },
    Pinned { sha256: String },
}

/// O que o motor RDP apurou sobre o certificado apresentado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedCert {
    pub sha256: String,
    pub chain_trusted: bool,
    pub hostname_matches: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertDecision {
    Accept,
    /// Certificado não confiável: o usuário pode fixar explicitamente esta impressão.
    OfferPin {
        sha256: String,
    },
    Reject(ReasonCode),
}

/// Não existe caminho de "ignorar": ou é confiável, ou é fixado explicitamente, ou é recusado.
pub fn decide(policy: &CertPolicy, presented: &PresentedCert, allow_tofu: bool) -> CertDecision {
    let fingerprint = normalize_fingerprint(&presented.sha256);
    match policy {
        CertPolicy::Pinned { sha256 } => {
            if normalize_fingerprint(sha256) == fingerprint {
                CertDecision::Accept
            } else {
                CertDecision::Reject(ReasonCode::CertPinMismatch)
            }
        }
        CertPolicy::SystemCa | CertPolicy::EnterpriseCa { .. } => {
            if presented.chain_trusted && !presented.hostname_matches {
                CertDecision::Reject(ReasonCode::CertHostnameMismatch)
            } else if presented.chain_trusted {
                CertDecision::Accept
            } else if allow_tofu {
                CertDecision::OfferPin {
                    sha256: fingerprint,
                }
            } else {
                CertDecision::Reject(ReasonCode::CertTofuForbidden)
            }
        }
    }
}

/// Aceita impressões com ou sem `:` e em qualquer caixa, comparando sempre em hexadecimal minúsculo.
pub fn normalize_fingerprint(raw: &str) -> String {
    raw.chars()
        .filter(char::is_ascii_hexdigit)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Forma `AA:BB:...` para exibição e comparação fora de banda.
pub fn format_fingerprint(raw: &str) -> String {
    let hex = normalize_fingerprint(raw).to_ascii_uppercase();
    hex.as_bytes()
        .chunks(2)
        .map(|pair| String::from_utf8_lossy(pair).into_owned())
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "AB:CD:EF:01";

    fn presented(trusted: bool, hostname: bool) -> PresentedCert {
        PresentedCert {
            sha256: "abcdef01".into(),
            chain_trusted: trusted,
            hostname_matches: hostname,
        }
    }

    #[test]
    fn trusted_chain_with_matching_name_is_accepted() {
        assert_eq!(
            decide(&CertPolicy::SystemCa, &presented(true, true), false),
            CertDecision::Accept
        );
    }

    #[test]
    fn hostname_mismatch_is_never_overridable() {
        assert_eq!(
            decide(&CertPolicy::SystemCa, &presented(true, false), true),
            CertDecision::Reject(ReasonCode::CertHostnameMismatch)
        );
    }

    #[test]
    fn untrusted_offers_pin_only_when_policy_allows() {
        assert_eq!(
            decide(&CertPolicy::SystemCa, &presented(false, false), true),
            CertDecision::OfferPin {
                sha256: "abcdef01".into()
            }
        );
        assert_eq!(
            decide(&CertPolicy::SystemCa, &presented(false, false), false),
            CertDecision::Reject(ReasonCode::CertTofuForbidden)
        );
    }

    #[test]
    fn pinned_certificate_must_match_exactly() {
        let pinned = CertPolicy::Pinned { sha256: FP.into() };
        assert_eq!(
            decide(&pinned, &presented(false, false), false),
            CertDecision::Accept
        );
        let other = PresentedCert {
            sha256: "abcdef02".into(),
            ..presented(false, false)
        };
        assert_eq!(
            decide(&pinned, &other, true),
            CertDecision::Reject(ReasonCode::CertPinMismatch)
        );
    }

    #[test]
    fn fingerprint_formatting() {
        assert_eq!(format_fingerprint("abcdef01"), "AB:CD:EF:01");
        assert_eq!(normalize_fingerprint("AB:cd:EF:01"), "abcdef01");
    }
}
