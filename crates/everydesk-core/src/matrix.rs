use std::collections::{BTreeMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::capability::{
    BackendCapabilities, CapabilityStatus, HomologationResult, HostCapabilities, Remediation,
};
use crate::environment::{EnvironmentFingerprint, GpuVendor};
use crate::mode::{BackendId, CurtainMechanism, Feature, SessionMode};
use crate::reason::ReasonCode;
use crate::version::{NamePattern, VersionReq};

#[derive(Debug, thiserror::Error)]
pub enum MatrixError {
    #[error("nenhuma chave confiável configurada para verificar a matriz")]
    NoTrustedKey,
    #[error("chave pública inválida: {0}")]
    InvalidKey(String),
    #[error("assinatura inválida ou de chave não confiável")]
    InvalidSignature,
    #[error("matriz não é UTF-8")]
    NotUtf8,
    #[error("matriz malformada: {0}")]
    Parse(String),
    #[error("matriz inválida: {0}")]
    Invalid(String),
}

impl MatrixError {
    pub fn reason(&self) -> ReasonCode {
        match self {
            Self::NoTrustedKey => ReasonCode::MatrixNoTrustedKey,
            Self::InvalidKey(_) | Self::InvalidSignature => ReasonCode::MatrixSignatureInvalid,
            Self::NotUtf8 | Self::Parse(_) | Self::Invalid(_) => ReasonCode::MatrixInvalid,
        }
    }
}

/// Chaves minisign aceitas para a matriz (ADR-021).
#[derive(Default)]
pub struct TrustedKeys {
    keys: Vec<minisign_verify::PublicKey>,
}

impl fmt::Debug for TrustedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustedKeys")
            .field("count", &self.keys.len())
            .finish()
    }
}

impl TrustedKeys {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_base64(&mut self, key: &str) -> Result<(), MatrixError> {
        let key = minisign_verify::PublicKey::from_base64(key.trim())
            .map_err(|e| MatrixError::InvalidKey(e.to_string()))?;
        self.keys.push(key);
        Ok(())
    }

    /// Formato de arquivo `.pub` do minisign (comentário + chave).
    pub fn add_public_key_file(&mut self, content: &str) -> Result<(), MatrixError> {
        let key = minisign_verify::PublicKey::decode(content)
            .map_err(|e| MatrixError::InvalidKey(e.to_string()))?;
        self.keys.push(key);
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn verify(&self, data: &[u8], signature: &str) -> Result<(), MatrixError> {
        if self.keys.is_empty() {
            return Err(MatrixError::NoTrustedKey);
        }
        let signature = minisign_verify::Signature::decode(signature)
            .map_err(|_| MatrixError::InvalidSignature)?;
        if self
            .keys
            .iter()
            .any(|key| key.verify(data, &signature, false).is_ok())
        {
            Ok(())
        } else {
            Err(MatrixError::InvalidSignature)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Matrix {
    pub schema_version: u32,
    #[serde(default, rename = "entry")]
    pub entries: Vec<MatrixEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatrixEntry {
    pub id: String,
    pub distro: DistroReq,
    #[serde(default)]
    pub desktop: NamePattern,
    #[serde(default)]
    pub compositor: Option<ComponentReq>,
    pub backend: BackendReq,
    #[serde(default)]
    pub display_manager: Option<ComponentReq>,
    #[serde(default)]
    pub kernel: Option<VersionReq>,
    #[serde(default)]
    pub gpu: Vec<GpuReq>,
    #[serde(default)]
    pub curtain_mechanism: Option<CurtainMechanism>,
    #[serde(default)]
    pub evidence: Option<String>,
    #[serde(default)]
    pub results: BTreeMap<String, HomologationResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistroReq {
    pub id: String,
    #[serde(default)]
    pub version: VersionReq,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentReq {
    pub name: NamePattern,
    #[serde(default)]
    pub version: VersionReq,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendReq {
    pub id: BackendId,
    #[serde(default)]
    pub version: VersionReq,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuReq {
    pub vendor: GpuVendor,
    #[serde(default)]
    pub driver: NamePattern,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResultKey {
    Mode(SessionMode),
    Feature(Feature),
}

fn parse_result_key(key: &str) -> Option<ResultKey> {
    key.parse::<SessionMode>()
        .ok()
        .filter(|m| m.is_endpoint_mode())
        .map(ResultKey::Mode)
        .or_else(|| key.parse::<Feature>().ok().map(ResultKey::Feature))
}

/// Fatos de runtime por backend instalado. A disponibilidade sai deles (T-139); a matriz só registra
/// limitações conhecidas e nunca libera o que a sonda recusa.
#[derive(Debug, Clone, Default)]
pub struct RuntimeFacts {
    pub backends: Vec<BackendRuntime>,
}

/// O que a sonda do adaptador declarou (`BackendProbe`).
#[derive(Debug, Clone)]
pub struct BackendRuntime {
    pub backend: BackendId,
    pub version: Option<String>,
    pub probe: Result<(), ReasonCode>,
    pub curtain_mechanism: Option<CurtainMechanism>,
    pub modes: BTreeMap<SessionMode, CapabilityStatus>,
    pub features: BTreeMap<Feature, CapabilityStatus>,
    pub transport_nla: Option<bool>,
}

impl Matrix {
    pub const SCHEMA_VERSION: u32 = 1;

    pub fn parse(text: &str) -> Result<Self, MatrixError> {
        let matrix: Matrix = toml::from_str(text).map_err(|e| MatrixError::Parse(e.to_string()))?;
        matrix.validate()?;
        Ok(matrix)
    }

    /// Única forma de carregar a matriz em produção: assinatura antes de interpretar o conteúdo.
    pub fn load_verified(
        data: &[u8],
        signature: &str,
        keys: &TrustedKeys,
    ) -> Result<Self, MatrixError> {
        keys.verify(data, signature)?;
        let text = std::str::from_utf8(data).map_err(|_| MatrixError::NotUtf8)?;
        Self::parse(text)
    }

    fn validate(&self) -> Result<(), MatrixError> {
        if self.schema_version != Self::SCHEMA_VERSION {
            return Err(MatrixError::Invalid(format!(
                "schema_version {} não suportado",
                self.schema_version
            )));
        }
        let mut ids = HashSet::new();
        for entry in &self.entries {
            if entry.id.trim().is_empty() || !ids.insert(entry.id.as_str()) {
                return Err(MatrixError::Invalid(format!(
                    "id de entrada vazio ou duplicado: '{}'",
                    entry.id
                )));
            }
            for (key, result) in &entry.results {
                let Some(parsed) = parse_result_key(key) else {
                    return Err(MatrixError::Invalid(format!(
                        "entrada '{}': chave de resultado desconhecida '{key}'",
                        entry.id
                    )));
                };
                // Sem mecanismo declarado não há como verificar a cortina em runtime.
                if parsed == ResultKey::Mode(SessionMode::PrivateExisting)
                    && matches!(
                        result,
                        HomologationResult::Pass | HomologationResult::Partial
                    )
                    && entry.curtain_mechanism.is_none()
                {
                    return Err(MatrixError::Invalid(format!(
                        "entrada '{}': PRIVATE_EXISTING aprovado sem curtain_mechanism",
                        entry.id
                    )));
                }
                if let ResultKey::Mode(mode) = parsed
                    && !entry.backend.id.modes_offered().contains(&mode)
                {
                    return Err(MatrixError::Invalid(format!(
                        "entrada '{}': backend {} não oferece {mode}",
                        entry.id, entry.backend.id
                    )));
                }
            }
        }
        Ok(())
    }

    /// A primeira entrada que casa vale; a ordem do arquivo é parte do contrato.
    pub fn matching_entry(
        &self,
        env: &EnvironmentFingerprint,
        backend: BackendId,
        backend_version: Option<&str>,
    ) -> Option<&MatrixEntry> {
        self.entries
            .iter()
            .find(|e| e.matches(env, backend, backend_version))
    }

    pub fn evaluate(
        &self,
        env: &EnvironmentFingerprint,
        runtime: &RuntimeFacts,
    ) -> HostCapabilities {
        let mut backends = Vec::new();
        let mut remediation = Vec::new();
        for rt in &runtime.backends {
            let entry = self.matching_entry(env, rt.backend, rt.version.as_deref());
            if let Err(code) = rt.probe {
                remediation.push(Remediation::new(
                    code,
                    Some(format!("backend {}", rt.backend)),
                ));
            }
            backends.push(evaluate_backend(entry, rt));
        }
        HostCapabilities {
            schema_version: HostCapabilities::SCHEMA_VERSION,
            environment: env.clone(),
            backends,
            remediation,
        }
    }
}

impl MatrixEntry {
    pub fn matches(
        &self,
        env: &EnvironmentFingerprint,
        backend: BackendId,
        backend_version: Option<&str>,
    ) -> bool {
        if self.backend.id != backend || !self.backend.version.matches_str(backend_version) {
            return false;
        }
        if !self.distro.id.eq_ignore_ascii_case(&env.distro_id)
            || !self.distro.version.matches_str(Some(&env.distro_version))
        {
            return false;
        }
        if !self.desktop.is_any()
            && !env
                .desktop
                .as_deref()
                .is_some_and(|d| self.desktop.matches(d))
        {
            return false;
        }
        if let Some(req) = &self.compositor {
            let ok = env.compositor.as_ref().is_some_and(|c| {
                req.name.matches(&c.name) && req.version.matches_str(c.version.as_deref())
            });
            if !ok {
                return false;
            }
        }
        if let Some(req) = &self.display_manager {
            let ok = env.display_manager.as_ref().is_some_and(|c| {
                req.name.matches(&c.name) && req.version.matches_str(c.version.as_deref())
            });
            if !ok {
                return false;
            }
        }
        if let Some(req) = &self.kernel
            && !req.matches_str(Some(&env.kernel))
        {
            return false;
        }
        if !self.gpu.is_empty() {
            // Todas as GPUs presentes precisam estar cobertas: híbridos Intel+NVIDIA exigem entrada própria.
            if env.gpus.is_empty() {
                return false;
            }
            let covered = env.gpus.iter().all(|gpu| {
                self.gpu
                    .iter()
                    .any(|req| req.vendor == gpu.vendor && req.driver.matches(&gpu.driver))
            });
            if !covered {
                return false;
            }
        }
        true
    }

    fn result(&self, key: &str) -> Option<HomologationResult> {
        self.results
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| *v)
    }
}

/// Resultado explícito da matriz vale sobre a sonda, mas nunca libera o que a sonda recusa.
fn with_result(result: Option<HomologationResult>, runtime: CapabilityStatus) -> CapabilityStatus {
    match result {
        None => runtime,
        Some(HomologationResult::Fail | HomologationResult::Unsupported) => {
            CapabilityStatus::Unsupported {
                reason: ReasonCode::PrivKnownIncompatible,
            }
        }
        Some(_) if !runtime.is_available() => runtime,
        Some(HomologationResult::Partial) => CapabilityStatus::Partial {
            reason: ReasonCode::PrivKnownPartial,
        },
        Some(HomologationResult::Pass) => CapabilityStatus::Supported,
    }
}

/// O recurso que o adaptador não declara é do servidor RDP, que o negocia com o cliente na conexão: vale como
/// suportado. O compartilhamento com a tela física é do adaptador, e sem declaração ele não sabe fazer.
fn undeclared_feature(feature: Feature) -> CapabilityStatus {
    match feature {
        Feature::SharedAssistanceInPlace | Feature::SharedAssistanceReconnect => {
            CapabilityStatus::Unsupported {
                reason: ReasonCode::PrivShareUnsupported,
            }
        }
        _ => CapabilityStatus::Supported,
    }
}

fn evaluate_backend(entry: Option<&MatrixEntry>, rt: &BackendRuntime) -> BackendCapabilities {
    let result = |key: &str| entry.and_then(|e| e.result(key));
    let probed = |declared: Option<&CapabilityStatus>, missing: CapabilityStatus| match rt.probe {
        Err(reason) => CapabilityStatus::Unsupported { reason },
        Ok(()) => declared.copied().unwrap_or(missing),
    };
    // Resultado explícito do privado traz o mecanismo validado da entrada; sem ele vale o do adaptador.
    let curtain_mechanism = match result(SessionMode::PrivateExisting.as_str()) {
        Some(_) => entry.and_then(|e| e.curtain_mechanism),
        None => rt.curtain_mechanism,
    };
    let modes = rt
        .backend
        .modes_offered()
        .iter()
        .map(|mode| {
            let runtime = probed(
                rt.modes.get(mode),
                CapabilityStatus::Unsupported {
                    reason: ReasonCode::BackendModeUnavailable,
                },
            );
            let status = match with_result(result(mode.as_str()), runtime) {
                // Sem mecanismo de cortina a sessão continuaria na tela física.
                status
                    if *mode == SessionMode::PrivateExisting
                        && status.is_available()
                        && curtain_mechanism.is_none() =>
                {
                    CapabilityStatus::Unsupported {
                        reason: ReasonCode::PrivModeUnavailable,
                    }
                }
                status => status,
            };
            (*mode, status)
        })
        .collect();
    let features = Feature::ALL
        .into_iter()
        .map(|feature| {
            let runtime = probed(rt.features.get(&feature), undeclared_feature(feature));
            (feature, with_result(result(feature.as_str()), runtime))
        })
        .collect();
    BackendCapabilities {
        backend: rt.backend,
        version: rt.version.clone(),
        matrix_entry: entry.map(|e| e.id.clone()),
        curtain_mechanism,
        modes,
        features,
        transport_nla: rt.transport_nla,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::environment::{BackendInstall, Component, GpuInfo};

    const SAMPLE: &str = r#"
schema_version = 1

[[entry]]
id = "kde-fedora-krdp-intel"
distro = { id = "fedora", version = ">=45" }
desktop = "KDE"
compositor = { name = "kwin_wayland", version = ">=6.8.2, <6.9" }
backend = { id = "krdp", version = ">=6.8.2, <6.9" }
gpu = [{ vendor = "intel", driver = "i915|xe" }]
curtain_mechanism = "SeatSwitch"
evidence = "evidence/kde-fedora-intel/"

[entry.results]
PRIVATE_EXISTING = "PASS"
SHARED_ASSISTANCE = "UNSUPPORTED"
VIRTUAL_HEADLESS = "PARTIAL"
AUDIO_OUT = "PASS"
AUDIO_IN = "PARTIAL"
"#;

    fn env(distro_version: &str, plasma: &str) -> EnvironmentFingerprint {
        EnvironmentFingerprint {
            distro_id: "fedora".into(),
            distro_version: distro_version.into(),
            kernel: "7.1.8".into(),
            desktop: Some("KDE".into()),
            session_type: Some("wayland".into()),
            compositor: Some(Component {
                name: "kwin_wayland".into(),
                version: Some(plasma.into()),
            }),
            display_manager: None,
            gpus: vec![GpuInfo {
                vendor: GpuVendor::Intel,
                driver: "i915".into(),
                driver_version: None,
            }],
            backends: vec![BackendInstall {
                backend: BackendId::Krdp,
                version: plasma.into(),
            }],
            mac: Default::default(),
        }
    }

    /// KRdp 6.8 com Plasma Login, como a sonda do adaptador declara.
    fn krdp(version: &str, probe: Result<(), ReasonCode>) -> BackendRuntime {
        let unavailable = CapabilityStatus::Unsupported {
            reason: ReasonCode::BackendModeUnavailable,
        };
        BackendRuntime {
            backend: BackendId::Krdp,
            version: Some(version.into()),
            probe,
            curtain_mechanism: Some(CurtainMechanism::SeatSwitch),
            modes: BTreeMap::from([
                (SessionMode::PrivateExisting, CapabilityStatus::Supported),
                (SessionMode::SharedAssistance, CapabilityStatus::Supported),
                (SessionMode::VirtualHeadless, CapabilityStatus::Supported),
            ]),
            features: BTreeMap::from([
                (
                    Feature::SharedAssistanceInPlace,
                    CapabilityStatus::Unsupported {
                        reason: ReasonCode::PrivShareUnsupported,
                    },
                ),
                (
                    Feature::SharedAssistanceReconnect,
                    CapabilityStatus::Supported,
                ),
                (Feature::Multimonitor, unavailable),
            ]),
            transport_nla: Some(true),
        }
    }

    fn runtime(version: &str, probe: Result<(), ReasonCode>) -> RuntimeFacts {
        RuntimeFacts {
            backends: vec![krdp(version, probe)],
        }
    }

    #[test]
    fn explicit_results_apply_over_the_probe() {
        let m = Matrix::parse(SAMPLE).unwrap();
        let caps = m.evaluate(&env("45", "6.8.3"), &runtime("6.8.3", Ok(())));
        let krdp = caps.backend(BackendId::Krdp).unwrap();
        assert_eq!(krdp.matrix_entry.as_deref(), Some("kde-fedora-krdp-intel"));
        assert_eq!(krdp.curtain_mechanism, Some(CurtainMechanism::SeatSwitch));
        assert!(caps.private_existing_supported());
        assert_eq!(
            caps.status(BackendId::Krdp, SessionMode::SharedAssistance)
                .reason(),
            Some(ReasonCode::PrivKnownIncompatible)
        );
        assert_eq!(
            caps.status(BackendId::Krdp, SessionMode::VirtualHeadless),
            CapabilityStatus::Partial {
                reason: ReasonCode::PrivKnownPartial
            }
        );
        assert!(
            caps.feature(BackendId::Krdp, Feature::AudioOut)
                .is_supported()
        );
        assert!(caps.remediation.is_empty());
    }

    #[test]
    fn combination_outside_the_matrix_follows_the_probe() {
        let m = Matrix::parse(SAMPLE).unwrap();
        let caps = m.evaluate(&env("44", "6.8.3"), &runtime("6.8.3", Ok(())));
        let krdp = caps.backend(BackendId::Krdp).unwrap();
        assert_eq!(krdp.matrix_entry, None);
        assert_eq!(krdp.curtain_mechanism, Some(CurtainMechanism::SeatSwitch));
        assert!(caps.private_existing_supported());
        assert!(
            caps.status(BackendId::Krdp, SessionMode::SharedAssistance)
                .is_supported()
        );
        assert!(
            caps.feature(BackendId::Krdp, Feature::SharedAssistanceReconnect)
                .is_supported()
        );
        assert_eq!(
            caps.feature(BackendId::Krdp, Feature::SharedAssistanceInPlace)
                .reason(),
            Some(ReasonCode::PrivShareUnsupported)
        );
        assert!(
            caps.feature(BackendId::Krdp, Feature::AudioIn)
                .is_supported()
        );
        assert!(caps.remediation.is_empty());
    }

    #[test]
    fn runtime_probe_can_veto_matrix_entry() {
        let m = Matrix::parse(SAMPLE).unwrap();
        let caps = m.evaluate(
            &env("45", "6.8.3"),
            &runtime("6.8.3", Err(ReasonCode::MacDenial)),
        );
        assert_eq!(
            caps.status(BackendId::Krdp, SessionMode::PrivateExisting)
                .reason(),
            Some(ReasonCode::MacDenial)
        );
        assert_eq!(
            caps.feature(BackendId::Krdp, Feature::AudioOut).reason(),
            Some(ReasonCode::MacDenial)
        );
        assert!(
            caps.remediation
                .iter()
                .any(|r| r.code == ReasonCode::MacDenial)
        );
    }

    #[test]
    fn matrix_pass_never_grants_what_the_adapter_refuses() {
        let m = Matrix::parse(SAMPLE).unwrap();
        let mut rt = krdp("6.8.3", Ok(()));
        rt.modes.insert(
            SessionMode::PrivateExisting,
            CapabilityStatus::Unsupported {
                reason: ReasonCode::BackendModeUnavailable,
            },
        );
        rt.modes.remove(&SessionMode::VirtualHeadless);
        let caps = m.evaluate(&env("45", "6.8.3"), &RuntimeFacts { backends: vec![rt] });
        assert_eq!(
            caps.status(BackendId::Krdp, SessionMode::PrivateExisting)
                .reason(),
            Some(ReasonCode::BackendModeUnavailable)
        );
        assert_eq!(
            caps.status(BackendId::Krdp, SessionMode::VirtualHeadless)
                .reason(),
            Some(ReasonCode::BackendModeUnavailable)
        );
    }

    #[test]
    fn private_mode_needs_a_curtain_mechanism() {
        let m = Matrix::parse(SAMPLE).unwrap();
        let mut rt = krdp("6.8.3", Ok(()));
        rt.curtain_mechanism = None;
        let caps = m.evaluate(&env("44", "6.8.3"), &RuntimeFacts { backends: vec![rt] });
        assert_eq!(
            caps.status(BackendId::Krdp, SessionMode::PrivateExisting)
                .reason(),
            Some(ReasonCode::PrivModeUnavailable)
        );
        assert!(
            caps.status(BackendId::Krdp, SessionMode::SharedAssistance)
                .is_supported()
        );
    }

    #[test]
    fn only_channels_are_supported_without_a_declaration() {
        let m = Matrix {
            schema_version: Matrix::SCHEMA_VERSION,
            entries: Vec::new(),
        };
        let mut rt = krdp("6.8.3", Ok(()));
        rt.modes.clear();
        rt.features.clear();
        let caps = m.evaluate(&env("44", "6.8.3"), &RuntimeFacts { backends: vec![rt] });
        for mode in BackendId::Krdp.modes_offered() {
            assert_eq!(
                caps.status(BackendId::Krdp, *mode).reason(),
                Some(ReasonCode::BackendModeUnavailable)
            );
        }
        for feature in Feature::ALL {
            let shares = matches!(
                feature,
                Feature::SharedAssistanceInPlace | Feature::SharedAssistanceReconnect
            );
            assert_eq!(
                caps.feature(BackendId::Krdp, feature).is_supported(),
                !shares,
                "{feature:?}"
            );
        }
    }

    #[test]
    fn unknown_gpu_is_not_covered() {
        let m = Matrix::parse(SAMPLE).unwrap();
        let mut e = env("45", "6.8.3");
        e.gpus.push(GpuInfo {
            vendor: GpuVendor::Nvidia,
            driver: "nvidia".into(),
            driver_version: None,
        });
        assert!(
            m.matching_entry(&e, BackendId::Krdp, Some("6.8.3"))
                .is_none()
        );
        assert!(
            m.matching_entry(&env("45", "6.8.3"), BackendId::Krdp, Some("6.8.3"))
                .is_some()
        );
    }

    const PENDING_ENTRY: &str = r#"
schema_version = 1

[[entry]]
id = "kde-krdp-pendente"
distro = { id = "fedora", version = "44" }
desktop = "KDE"
backend = { id = "krdp", version = ">=6.8, <6.9" }
curtain_mechanism = "SeatSwitch"

[entry.results]
SHARED_ASSISTANCE_IN_PLACE = "UNSUPPORTED"
"#;

    #[test]
    fn entry_without_result_follows_the_probe_and_keeps_explicit_ones() {
        let m = Matrix::parse(PENDING_ENTRY).unwrap();
        let caps = m.evaluate(&env("44", "6.8.3"), &runtime("6.8.3", Ok(())));
        let krdp = caps.backend(BackendId::Krdp).unwrap();
        assert_eq!(krdp.matrix_entry.as_deref(), Some("kde-krdp-pendente"));
        assert!(
            caps.status(BackendId::Krdp, SessionMode::PrivateExisting)
                .is_supported()
        );
        assert_eq!(krdp.curtain_mechanism, Some(CurtainMechanism::SeatSwitch));
        assert_eq!(
            caps.feature(BackendId::Krdp, Feature::SharedAssistanceInPlace)
                .reason(),
            Some(ReasonCode::PrivKnownIncompatible)
        );
        assert!(
            caps.feature(BackendId::Krdp, Feature::SharedAssistanceReconnect)
                .is_supported()
        );
        assert_eq!(krdp.transport_nla, Some(true));
    }

    #[test]
    fn explicit_failure_is_never_overridden() {
        let shipped = include_str!("../../../homologation/matrix/matrix.toml");
        let m = Matrix::parse(shipped).unwrap();
        let caps = m.evaluate(&env("44", "6.7.4"), &runtime("6.7.4", Ok(())));
        assert_eq!(
            caps.status(BackendId::Krdp, SessionMode::PrivateExisting)
                .reason(),
            Some(ReasonCode::PrivKnownIncompatible)
        );
    }

    #[test]
    fn rejects_private_pass_without_curtain_mechanism() {
        let text = SAMPLE.replace("curtain_mechanism = \"SeatSwitch\"\n", "");
        assert!(matches!(Matrix::parse(&text), Err(MatrixError::Invalid(_))));
    }

    #[test]
    fn rejects_unknown_result_keys_and_modes_not_offered() {
        let typo = SAMPLE.replace("AUDIO_IN", "AUDIO_INN");
        assert!(matches!(Matrix::parse(&typo), Err(MatrixError::Invalid(_))));
        let not_offered =
            SAMPLE.replace("VIRTUAL_HEADLESS = \"PARTIAL\"", "REMOTE_LOGIN = \"PASS\"");
        assert!(matches!(
            Matrix::parse(&not_offered),
            Err(MatrixError::Invalid(_))
        ));
    }

    #[test]
    fn shipped_matrix_is_valid_and_passes_only_with_evidence() {
        let shipped = include_str!("../../../homologation/matrix/matrix.toml");
        let m = Matrix::parse(shipped).unwrap();
        for entry in &m.entries {
            // PASS é afirmação de laboratório: sem pacote de evidências não entra.
            for (key, result) in &entry.results {
                assert!(
                    *result != HomologationResult::Pass
                        || entry
                            .evidence
                            .as_deref()
                            .is_some_and(|e| e.starts_with("evidence/")),
                    "{} aprova {key} sem evidência de laboratório",
                    entry.id
                );
            }
        }
        // O host de desenvolvimento (Fedora 44, Plasma 6.7.4) cai na entrada de reprovação, com motivo explícito.
        let caps = m.evaluate(&env("44", "6.7.4"), &runtime("6.7.4", Ok(())));
        assert_eq!(
            caps.status(BackendId::Krdp, SessionMode::PrivateExisting)
                .reason(),
            Some(ReasonCode::PrivKnownIncompatible)
        );
    }

    #[test]
    fn signature_is_required_and_checked() {
        let keypair = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let signature = minisign::sign(
            Some(&keypair.pk),
            &keypair.sk,
            Cursor::new(SAMPLE.as_bytes()),
            None,
            None,
        )
        .unwrap()
        .into_string();
        let mut keys = TrustedKeys::new();
        assert!(matches!(
            Matrix::load_verified(SAMPLE.as_bytes(), &signature, &keys),
            Err(MatrixError::NoTrustedKey)
        ));
        keys.add_base64(&keypair.pk.to_base64()).unwrap();
        assert!(Matrix::load_verified(SAMPLE.as_bytes(), &signature, &keys).is_ok());

        let tampered = SAMPLE.replace("\"PARTIAL\"", "\"PASS\"");
        assert!(matches!(
            Matrix::load_verified(tampered.as_bytes(), &signature, &keys),
            Err(MatrixError::InvalidSignature)
        ));
    }
}
