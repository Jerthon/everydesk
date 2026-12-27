use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::environment::EnvironmentFingerprint;
use crate::mode::{BackendId, CurtainMechanism, Feature, SessionMode};
use crate::reason::ReasonCode;

/// Resultado de laboratório registrado na matriz de compatibilidade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HomologationResult {
    Pass,
    Partial,
    Fail,
    Unsupported,
}

/// Disponibilidade em runtime no host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CapabilityStatus {
    Supported,
    Partial { reason: ReasonCode },
    Unsupported { reason: ReasonCode },
}

impl CapabilityStatus {
    pub const fn is_supported(&self) -> bool {
        matches!(self, Self::Supported)
    }

    pub const fn is_available(&self) -> bool {
        matches!(self, Self::Supported | Self::Partial { .. })
    }

    pub const fn reason(&self) -> Option<ReasonCode> {
        match self {
            Self::Supported => None,
            Self::Partial { reason } | Self::Unsupported { reason } => Some(*reason),
        }
    }

    const fn rank(&self) -> u8 {
        match self {
            Self::Supported => 2,
            Self::Partial { .. } => 1,
            Self::Unsupported { .. } => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendCapabilities {
    pub backend: BackendId,
    pub version: Option<String>,
    pub matrix_entry: Option<String>,
    pub curtain_mechanism: Option<CurtainMechanism>,
    pub modes: BTreeMap<SessionMode, CapabilityStatus>,
    pub features: BTreeMap<Feature, CapabilityStatus>,
    /// Fato estático do adaptador: sem NLA o cliente EveryDesk recusa em vez de rebaixar (ED-BKD-007).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_nla: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remediation {
    pub code: ReasonCode,
    pub message: String,
    pub detail: Option<String>,
}

impl Remediation {
    pub fn new(code: ReasonCode, detail: Option<String>) -> Self {
        let message = match code.remediation() {
            Some(rem) => format!("{} {}", code.message(), rem),
            None => code.message().to_owned(),
        };
        Self {
            code,
            message,
            detail,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCapabilities {
    pub schema_version: u32,
    pub environment: EnvironmentFingerprint,
    pub backends: Vec<BackendCapabilities>,
    pub remediation: Vec<Remediation>,
}

impl HostCapabilities {
    pub const SCHEMA_VERSION: u32 = 1;

    pub fn backend(&self, id: BackendId) -> Option<&BackendCapabilities> {
        self.backends.iter().find(|b| b.backend == id)
    }

    pub fn status(&self, backend: BackendId, mode: SessionMode) -> CapabilityStatus {
        self.backend(backend)
            .and_then(|b| b.modes.get(&mode).copied())
            .unwrap_or(CapabilityStatus::Unsupported {
                reason: ReasonCode::BackendMissing,
            })
    }

    pub fn feature(&self, backend: BackendId, feature: Feature) -> CapabilityStatus {
        self.backend(backend)
            .and_then(|b| b.features.get(&feature).copied())
            .unwrap_or(CapabilityStatus::Unsupported {
                reason: ReasonCode::BackendMissing,
            })
    }

    /// Melhor status entre os backends instalados, para exibição agregada.
    pub fn mode_status(&self, mode: SessionMode) -> CapabilityStatus {
        self.backends
            .iter()
            .filter_map(|b| b.modes.get(&mode).copied())
            .max_by_key(CapabilityStatus::rank)
            .unwrap_or(CapabilityStatus::Unsupported {
                reason: ReasonCode::BackendMissing,
            })
    }

    pub fn private_existing_supported(&self) -> bool {
        self.mode_status(SessionMode::PrivateExisting)
            .is_supported()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_serializes_with_reason_code() {
        let status = CapabilityStatus::Unsupported {
            reason: ReasonCode::PrivModeUnavailable,
        };
        let json = serde_json::to_string(&status).unwrap();
        assert_eq!(json, r#"{"status":"UNSUPPORTED","reason":"ED-PRIV-001"}"#);
        assert_eq!(
            serde_json::to_string(&CapabilityStatus::Supported).unwrap(),
            r#"{"status":"SUPPORTED"}"#
        );
    }

    #[test]
    fn aggregate_takes_best_backend() {
        let mut krdp = BTreeMap::new();
        krdp.insert(
            SessionMode::PrivateExisting,
            CapabilityStatus::Unsupported {
                reason: ReasonCode::PrivModeUnavailable,
            },
        );
        let mut grd = BTreeMap::new();
        grd.insert(SessionMode::PrivateExisting, CapabilityStatus::Supported);
        let caps = HostCapabilities {
            schema_version: HostCapabilities::SCHEMA_VERSION,
            environment: EnvironmentFingerprint::default(),
            backends: vec![
                BackendCapabilities {
                    backend: BackendId::Krdp,
                    version: None,
                    matrix_entry: None,
                    curtain_mechanism: None,
                    modes: krdp,
                    features: BTreeMap::new(),
                    transport_nla: None,
                },
                BackendCapabilities {
                    backend: BackendId::Grd,
                    version: None,
                    matrix_entry: None,
                    curtain_mechanism: None,
                    modes: grd,
                    features: BTreeMap::new(),
                    transport_nla: None,
                },
            ],
            remediation: vec![],
        };
        assert!(caps.private_existing_supported());
        assert!(
            !caps
                .status(BackendId::Krdp, SessionMode::PrivateExisting)
                .is_supported()
        );
        assert_eq!(
            caps.status(BackendId::Xrdp, SessionMode::RemoteLogin)
                .reason(),
            Some(ReasonCode::BackendMissing)
        );
    }
}
