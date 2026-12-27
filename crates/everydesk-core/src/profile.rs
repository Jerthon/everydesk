use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::cert::CertPolicy;
use crate::identity::Identity;
use crate::mode::SessionMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutePreference {
    GatewayAlways,
    ExternalOnly,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayTransport {
    Auto,
    Http,
    Websocket,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub host: String,
    pub port: u16,
    /// Modo de quem não escolhe outro ao conectar.
    pub mode: SessionMode,
    /// Demais modos que o endpoint oferece: com eles o app pergunta o modo ao conectar e o pede ao servidor
    /// próprio (T-255). Perfis de antes não têm o campo.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_modes: Vec<SessionMode>,
}

impl Target {
    pub fn modes(&self) -> impl Iterator<Item = SessionMode> + '_ {
        std::iter::once(self.mode).chain(self.extra_modes.iter().copied())
    }

    pub fn offers(&self, mode: SessionMode) -> bool {
        self.modes().any(|m| m == mode)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    pub host: String,
    pub port: u16,
    pub transport: GatewayTransport,
    /// Conta do gateway: domínio de confiança independente da conta do host (SEC-12).
    pub account: Option<Identity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioOutput {
    Local,
    Remote,
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AudioPrefs {
    pub output: AudioOutput,
    pub microphone: bool,
    pub output_device: Option<String>,
    pub input_device: Option<String>,
}

/// Câmera deste computador como câmera do host (MS-RDPECAM, T-243). Desligada por padrão: a imagem só
/// sai com a escolha explícita no perfil.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CameraPrefs {
    pub enabled: bool,
    /// Identificador da câmera escolhida; `None` usa a primeira que servir.
    #[serde(default)]
    pub device: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClipboardPrefs {
    pub client_to_host: bool,
    pub host_to_client: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayPrefs {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub scale_percent: u16,
    pub multimonitor: bool,
    pub dynamic_resolution: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProfile {
    Auto,
    CrispText,
    DataSaver,
    SmoothVideo,
    LowLatency,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodecPreference {
    All,
    Avc444First,
    Avc420Only,
    Avc420And444,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UdpPreference {
    IfNegotiated,
    Preferred,
}

/// Alavancas que o cliente controla; o codificador é do servidor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientKnobs {
    pub codecs: CodecPreference,
    pub color_depth: u8,
    /// `None` = adaptativo.
    pub disable_wallpaper: Option<bool>,
    pub disable_animations: Option<bool>,
    pub frame_queue_depth: Option<u8>,
    pub max_resolution_scale_percent: u8,
    pub udp: UdpPreference,
}

impl NetworkProfile {
    pub const fn knobs(self) -> ClientKnobs {
        match self {
            Self::Auto => ClientKnobs {
                codecs: CodecPreference::All,
                color_depth: 32,
                disable_wallpaper: None,
                disable_animations: None,
                frame_queue_depth: None,
                max_resolution_scale_percent: 100,
                udp: UdpPreference::IfNegotiated,
            },
            Self::CrispText => ClientKnobs {
                codecs: CodecPreference::Avc444First,
                color_depth: 32,
                disable_wallpaper: Some(true),
                disable_animations: Some(true),
                frame_queue_depth: Some(2),
                max_resolution_scale_percent: 100,
                udp: UdpPreference::IfNegotiated,
            },
            Self::DataSaver => ClientKnobs {
                codecs: CodecPreference::Avc420Only,
                color_depth: 16,
                disable_wallpaper: Some(true),
                disable_animations: Some(true),
                frame_queue_depth: Some(1),
                max_resolution_scale_percent: 75,
                udp: UdpPreference::IfNegotiated,
            },
            Self::SmoothVideo => ClientKnobs {
                codecs: CodecPreference::Avc420And444,
                color_depth: 32,
                disable_wallpaper: Some(false),
                disable_animations: Some(false),
                frame_queue_depth: Some(3),
                max_resolution_scale_percent: 100,
                udp: UdpPreference::Preferred,
            },
            Self::LowLatency => ClientKnobs {
                codecs: CodecPreference::Avc420Only,
                color_depth: 32,
                disable_wallpaper: Some(true),
                disable_animations: Some(true),
                frame_queue_depth: Some(1),
                max_resolution_scale_percent: 100,
                udp: UdpPreference::Preferred,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    #[error("nome do perfil vazio")]
    EmptyName,
    #[error("host inválido: {0}")]
    InvalidHost(String),
    #[error("porta inválida")]
    InvalidPort,
    #[error("escala fora de 100..=300%")]
    InvalidScale,
    #[error("o gateway exige host e porta válidos")]
    InvalidGateway,
    #[error("reutilizar credenciais exige gateway configurado")]
    ReuseWithoutGateway,
    #[error("schema_version {0} não suportado")]
    UnsupportedSchema(u32),
    #[error("com mais de um modo, cada um aparece uma vez e nenhum é AUTO")]
    InvalidModes,
}

/// Perfil de conexão. Nunca contém segredos: senhas ficam no cofre do SO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionProfile {
    pub schema_version: u32,
    pub id: Uuid,
    pub name: String,
    pub target: Target,
    pub host_account: Option<Identity>,
    pub gateway: Option<GatewayConfig>,
    #[serde(default)]
    pub gateway_reuse_host_credentials: bool,
    pub cert_policy: CertPolicy,
    pub audio: AudioPrefs,
    /// Perfis de antes da câmera não têm o campo e seguem sem ela.
    #[serde(default)]
    pub camera: CameraPrefs,
    pub clipboard: ClipboardPrefs,
    pub display: DisplayPrefs,
    pub network_profile: NetworkProfile,
    pub route: RoutePreference,
    /// Host que autentica pela senha da conta do sistema (KRdp com `SystemUserEnabled`), o que só existe
    /// sem NLA: aceita TLS e envia a credencial depois de o certificado ser verificado.
    #[serde(default)]
    pub system_login: bool,
}

impl ConnectionProfile {
    pub const SCHEMA_VERSION: u32 = 1;
    pub const DEFAULT_RDP_PORT: u16 = 3389;
    pub const DEFAULT_GATEWAY_PORT: u16 = 443;

    pub fn new(name: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION,
            id: Uuid::new_v4(),
            name: name.into(),
            target: Target {
                host: host.into(),
                port: Self::DEFAULT_RDP_PORT,
                mode: SessionMode::Auto,
                extra_modes: Vec::new(),
            },
            host_account: None,
            gateway: None,
            gateway_reuse_host_credentials: false,
            cert_policy: CertPolicy::SystemCa,
            audio: AudioPrefs {
                output: AudioOutput::Local,
                microphone: false,
                output_device: None,
                input_device: None,
            },
            camera: CameraPrefs::default(),
            clipboard: ClipboardPrefs {
                client_to_host: true,
                host_to_client: true,
            },
            display: DisplayPrefs {
                width: None,
                height: None,
                scale_percent: 100,
                multimonitor: false,
                dynamic_resolution: true,
            },
            network_profile: NetworkProfile::Auto,
            route: RoutePreference::Never,
            system_login: false,
        }
    }

    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.schema_version != Self::SCHEMA_VERSION {
            return Err(ProfileError::UnsupportedSchema(self.schema_version));
        }
        if self.name.trim().is_empty() {
            return Err(ProfileError::EmptyName);
        }
        if !is_valid_host(&self.target.host) {
            return Err(ProfileError::InvalidHost(self.target.host.clone()));
        }
        if self.target.port == 0 {
            return Err(ProfileError::InvalidPort);
        }
        if !(100..=300).contains(&self.display.scale_percent) {
            return Err(ProfileError::InvalidScale);
        }
        if !self.target.extra_modes.is_empty() {
            let modes: Vec<SessionMode> = self.target.modes().collect();
            let repeated = (1..modes.len()).any(|i| modes[..i].contains(&modes[i]));
            if repeated || !modes.iter().all(|m| m.is_endpoint_mode()) {
                return Err(ProfileError::InvalidModes);
            }
        }
        match &self.gateway {
            Some(gw) if !is_valid_host(&gw.host) || gw.port == 0 => {
                return Err(ProfileError::InvalidGateway);
            }
            None if self.gateway_reuse_host_credentials => {
                return Err(ProfileError::ReuseWithoutGateway);
            }
            _ => {}
        }
        Ok(())
    }
}

/// Hostname/FQDN (RFC 1123) ou IP literal; rejeita esquemas e caminhos colados por engano.
pub fn is_valid_host(host: &str) -> bool {
    let host = host.trim();
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let bracketed = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    if let Some(inner) = bracketed {
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_may_offer_more_than_one_mode() {
        let mut p = ConnectionProfile::new("Escritório", "pc-financeiro.empresa.example");
        let single = serde_json::to_value(&p).unwrap();
        assert!(single["target"].get("extra_modes").is_none());
        p.target.mode = SessionMode::PrivateExisting;
        p.target.extra_modes = vec![SessionMode::SharedAssistance];
        p.validate().unwrap();
        assert!(p.target.offers(SessionMode::SharedAssistance));
        assert!(!p.target.offers(SessionMode::RemoteLogin));
        p.target.extra_modes = vec![SessionMode::PrivateExisting];
        assert_eq!(p.validate(), Err(ProfileError::InvalidModes));
        p.target.extra_modes = vec![SessionMode::Auto];
        assert_eq!(p.validate(), Err(ProfileError::InvalidModes));
        p.target.mode = SessionMode::Auto;
        p.target.extra_modes = vec![SessionMode::SharedAssistance];
        assert_eq!(p.validate(), Err(ProfileError::InvalidModes));
    }

    #[test]
    fn new_profile_is_valid_and_secret_free() {
        let p = ConnectionProfile::new("Escritório", "pc-financeiro.empresa.example");
        p.validate().unwrap();
        let json = serde_json::to_string(&p).unwrap();
        assert!(!json.to_lowercase().contains("password"));
        let back: ConnectionProfile = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn a_profile_from_before_the_camera_keeps_it_off() {
        let p = ConnectionProfile::new("x", "host");
        let mut value = serde_json::to_value(&p).unwrap();
        value.as_object_mut().unwrap().remove("camera");
        let back: ConnectionProfile = serde_json::from_value(value).unwrap();
        assert_eq!(back.camera, CameraPrefs::default());
        assert!(!back.camera.enabled);
    }

    #[test]
    fn host_validation() {
        assert!(is_valid_host("192.168.0.10"));
        assert!(is_valid_host("[fd00::1]"));
        assert!(is_valid_host("gateway.empresa.example"));
        assert!(!is_valid_host("rdp://host"));
        assert!(!is_valid_host("host/caminho"));
        assert!(!is_valid_host("-host"));
    }

    #[test]
    fn reuse_requires_gateway() {
        let mut p = ConnectionProfile::new("x", "host");
        p.gateway_reuse_host_credentials = true;
        assert_eq!(p.validate(), Err(ProfileError::ReuseWithoutGateway));
    }

    #[test]
    fn data_saver_reduces_color_and_scale() {
        let k = NetworkProfile::DataSaver.knobs();
        assert_eq!(k.color_depth, 16);
        assert_eq!(k.max_resolution_scale_percent, 75);
    }
}
