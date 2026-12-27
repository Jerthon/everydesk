use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyProfile {
    Personal,
    Corporate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectionalPolicy {
    pub client_to_host: bool,
    pub host_to_client: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("política malformada: {0}")]
    Parse(String),
    #[error("'{0}' é invariante de privacidade e não pode ser desativado")]
    ImmutableField(&'static str),
    #[error("'{field}' fora do intervalo {min}..={max}")]
    OutOfRange {
        field: &'static str,
        min: u32,
        max: u32,
    },
    #[error("microfone físico do host é recurso P2 e não está disponível")]
    HostMicrophoneUnavailable,
    #[error("schema_version {0} não suportado")]
    UnsupportedSchema(u32),
    #[error("file_transfer: {0}")]
    FileTransfer(String),
}

/// Política aplicada pelo agente e distribuída pelo Control Plane.
/// Invariantes de privacidade existem no documento só para serem auditáveis: valem sempre `true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    pub schema_version: u32,
    pub profile: PolicyProfile,
    #[serde(default)]
    pub version: u64,
    #[serde(default = "always_true")]
    pub physical_screen_private_by_default: bool,
    #[serde(default = "always_true")]
    pub fail_closed_on_curtain_loss: bool,
    #[serde(default = "always_true")]
    pub share_requires_remote_consent: bool,
    #[serde(default = "always_true")]
    pub lock_on_disconnect: bool,
    #[serde(default = "always_true")]
    pub local_input_blocked: bool,
    pub local_audio_muted: bool,
    pub allow_takeover_unlocked: bool,
    pub clipboard: DirectionalPolicy,
    pub audio_out: bool,
    pub microphone_in: bool,
    /// Câmera de quem acessa como câmera deste computador (MS-RDPECAM, T-243). Política anterior a ela
    /// não a menciona e segue liberando, como o microfone.
    #[serde(default = "always_true")]
    pub camera_in: bool,
    #[serde(default)]
    pub host_microphone: bool,
    pub physical_share_allowed: bool,
    pub share_max_minutes: u32,
    pub allow_tofu: bool,
    #[serde(default)]
    pub idle_timeout_minutes: Option<u32>,
    #[serde(default)]
    pub telemetry: bool,
    /// O modo laboratório não existe mais (T-139): o campo é aceito e descartado, para não recusar as
    /// políticas de antes (arquivo do host e documentos do Control Plane).
    #[serde(default, rename = "lab_mode_allowed", skip_serializing)]
    pub legacy_lab_mode_allowed: Option<bool>,
    pub inhibit_sleep_during_remote: bool,
    pub handoff_timeout_secs: u32,
    pub audit_retention_days: u32,
    /// Redireção de unidade (T-501); desligada por padrão nos dois perfis.
    #[serde(default)]
    pub file_transfer: crate::transfer::FileTransferPolicy,
}

fn always_true() -> bool {
    true
}

impl PolicyDocument {
    pub const SCHEMA_VERSION: u32 = 1;

    pub fn defaults(profile: PolicyProfile) -> Self {
        let corporate = profile == PolicyProfile::Corporate;
        Self {
            schema_version: Self::SCHEMA_VERSION,
            profile,
            version: 0,
            physical_screen_private_by_default: true,
            fail_closed_on_curtain_loss: true,
            share_requires_remote_consent: true,
            lock_on_disconnect: true,
            local_input_blocked: true,
            local_audio_muted: true,
            allow_takeover_unlocked: true,
            clipboard: DirectionalPolicy {
                client_to_host: !corporate,
                host_to_client: !corporate,
            },
            audio_out: true,
            microphone_in: true,
            camera_in: true,
            host_microphone: false,
            physical_share_allowed: true,
            share_max_minutes: 60,
            allow_tofu: !corporate,
            idle_timeout_minutes: corporate.then_some(60),
            telemetry: false,
            legacy_lab_mode_allowed: None,
            inhibit_sleep_during_remote: true,
            handoff_timeout_secs: 15,
            audit_retention_days: if corporate { 180 } else { 90 },
            file_transfer: crate::transfer::FileTransferPolicy::default(),
        }
    }

    pub fn from_toml(text: &str) -> Result<Self, PolicyError> {
        let doc: Self = toml::from_str(text).map_err(|e| PolicyError::Parse(e.to_string()))?;
        doc.validate()?;
        Ok(doc)
    }

    pub fn from_json(text: &str) -> Result<Self, PolicyError> {
        let doc: Self =
            serde_json::from_str(text).map_err(|e| PolicyError::Parse(e.to_string()))?;
        doc.validate()?;
        Ok(doc)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema_version != Self::SCHEMA_VERSION {
            return Err(PolicyError::UnsupportedSchema(self.schema_version));
        }
        let immutable = [
            (
                "physical_screen_private_by_default",
                self.physical_screen_private_by_default,
            ),
            (
                "fail_closed_on_curtain_loss",
                self.fail_closed_on_curtain_loss,
            ),
            (
                "share_requires_remote_consent",
                self.share_requires_remote_consent,
            ),
            ("lock_on_disconnect", self.lock_on_disconnect),
            ("local_input_blocked", self.local_input_blocked),
        ];
        if let Some((field, _)) = immutable.iter().find(|(_, value)| !value) {
            return Err(PolicyError::ImmutableField(field));
        }
        if self.host_microphone {
            return Err(PolicyError::HostMicrophoneUnavailable);
        }
        check_range("handoff_timeout_secs", self.handoff_timeout_secs, 5, 60)?;
        check_range("share_max_minutes", self.share_max_minutes, 1, 240)?;
        check_range("audit_retention_days", self.audit_retention_days, 1, 3650)?;
        if let Some(minutes) = self.idle_timeout_minutes {
            check_range("idle_timeout_minutes", minutes, 1, 1440)?;
        }
        self.file_transfer
            .validate()
            .map_err(PolicyError::FileTransfer)?;
        Ok(())
    }

    pub fn share_max_secs(&self) -> u32 {
        self.share_max_minutes.saturating_mul(60)
    }
}

fn check_range(field: &'static str, value: u32, min: u32, max: u32) -> Result<(), PolicyError> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(PolicyError::OutOfRange { field, min, max })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        PolicyDocument::defaults(PolicyProfile::Personal)
            .validate()
            .unwrap();
        PolicyDocument::defaults(PolicyProfile::Corporate)
            .validate()
            .unwrap();
    }

    #[test]
    fn corporate_defaults_follow_spec() {
        let p = PolicyDocument::defaults(PolicyProfile::Corporate);
        assert!(!p.clipboard.client_to_host && !p.clipboard.host_to_client);
        assert!(!p.allow_tofu);
        assert_eq!(p.idle_timeout_minutes, Some(60));
    }

    #[test]
    fn privacy_invariants_cannot_be_disabled() {
        let mut p = PolicyDocument::defaults(PolicyProfile::Personal);
        p.fail_closed_on_curtain_loss = false;
        assert_eq!(
            p.validate(),
            Err(PolicyError::ImmutableField("fail_closed_on_curtain_loss"))
        );
        let text = toml::to_string(&PolicyDocument::defaults(PolicyProfile::Personal))
            .unwrap()
            .replace("local_input_blocked = true", "local_input_blocked = false");
        assert_eq!(
            PolicyDocument::from_toml(&text),
            Err(PolicyError::ImmutableField("local_input_blocked"))
        );
    }

    #[test]
    fn old_lab_mode_field_is_accepted_and_dropped() {
        let corporate =
            toml::to_string(&PolicyDocument::defaults(PolicyProfile::Corporate)).unwrap();
        assert!(!corporate.contains("lab_mode"));
        let old =
            PolicyDocument::from_toml(&format!("lab_mode_allowed = true\n{corporate}")).unwrap();
        assert_eq!(old.legacy_lab_mode_allowed, Some(true));
        assert!(!toml::to_string(&old).unwrap().contains("lab_mode"));
        let json = serde_json::to_value(&old).unwrap();
        assert!(json.get("lab_mode_allowed").is_none());
        let mut value = json;
        value["lab_mode_allowed"] = serde_json::Value::Bool(false);
        assert!(PolicyDocument::from_json(&value.to_string()).is_ok());
    }

    #[test]
    fn a_policy_from_before_the_camera_allows_it() {
        let mut value =
            serde_json::to_value(PolicyDocument::defaults(PolicyProfile::Corporate)).unwrap();
        value.as_object_mut().unwrap().remove("camera_in");
        assert!(
            PolicyDocument::from_json(&value.to_string())
                .unwrap()
                .camera_in
        );
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let text = toml::to_string(&PolicyDocument::defaults(PolicyProfile::Personal)).unwrap()
            + "\nbypass_curtain = true\n";
        assert!(matches!(
            PolicyDocument::from_toml(&text),
            Err(PolicyError::Parse(_))
        ));
    }

    #[test]
    fn json_round_trip() {
        let p = PolicyDocument::defaults(PolicyProfile::Corporate);
        let json = serde_json::to_string(&p).unwrap();
        assert_eq!(PolicyDocument::from_json(&json).unwrap(), p);
    }
}
