use std::fmt;
use std::time::Duration;

use everydesk_core::profile::{ClientKnobs, GatewayTransport, NetworkProfile};
use everydesk_core::{Identity, SessionMode};
use zeroize::Zeroizing;

use crate::event::ChannelId;
use crate::input::MonitorLayout;

/// Credencial materializada do cofre só para o handshake.
#[derive(Clone)]
pub struct Credentials {
    pub identity: Identity,
    pub password: Zeroizing<String>,
}

impl Credentials {
    pub fn new(identity: Identity, password: Zeroizing<String>) -> Self {
        Self { identity, password }
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Nem o nome da conta vai para logs: é dado pessoal e não ajuda a diagnosticar o motor.
        f.debug_struct("Credentials")
            .field("identity_kind", &self.identity.kind())
            .field("password", &"<redigida>")
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct GatewayRequest {
    pub host: String,
    pub port: u16,
    pub transport: GatewayTransport,
    /// Identidade do gateway, distinta da identidade do host (SEC-12).
    pub credentials: Credentials,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChannelSet {
    pub rdpgfx: bool,
    pub disp: bool,
    pub rdpsnd: bool,
    pub audin: bool,
    pub cliprdr: bool,
    pub camera: bool,
}

impl ChannelSet {
    pub const fn contains(&self, channel: ChannelId) -> bool {
        match channel {
            ChannelId::Rdpgfx => self.rdpgfx,
            ChannelId::Disp => self.disp,
            ChannelId::Rdpsnd => self.rdpsnd,
            ChannelId::Audin => self.audin,
            ChannelId::Cliprdr => self.cliprdr,
            ChannelId::Camera => self.camera,
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = ChannelId> + '_ {
        ChannelId::ALL.into_iter().filter(|c| self.contains(*c))
    }
}

/// Direções de clipboard já resolvidas (perfil ∧ política) pelo núcleo do cliente (T-108).
/// O padrão é nenhuma: sem decisão explícita, nada atravessa.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClipboardDirections {
    pub client_to_host: bool,
    pub host_to_client: bool,
}

/// Pasta local exposta ao host por redireção de unidade (T-501). O núcleo do cliente entrega
/// uma pasta de troca dedicada à sessão, nunca a pasta pessoal; direção, limites e auditoria
/// são aplicados nela, antes e depois do host tocar nos arquivos.
#[derive(Clone, PartialEq, Eq)]
pub struct DriveShare {
    pub label: String,
    pub path: std::path::PathBuf,
}

impl fmt::Debug for DriveShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // O caminho costuma conter o nome do usuário local; o rótulo basta para diagnóstico.
        f.debug_struct("DriveShare")
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

/// Câmera escolhida no perfil. O identificador pode levar o número de série do aparelho, e não vai
/// para os logs.
#[derive(Clone, PartialEq, Eq)]
pub struct CameraChoice(pub String);

impl fmt::Debug for CameraChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CameraChoice(..)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopSpec {
    pub width: u16,
    pub height: u16,
    pub scale_percent: u16,
}

#[derive(Debug, Clone)]
pub struct ConnectRequest {
    /// Com gateway, o nome segue sem resolução local: quem resolve é o gateway.
    pub host: String,
    pub port: u16,
    pub credentials: Credentials,
    pub gateway: Option<GatewayRequest>,
    pub knobs: ClientKnobs,
    pub channels: ChannelSet,
    pub clipboard: ClipboardDirections,
    pub desktop: DesktopSpec,
    /// Layout inicial com vários monitores (T-110); `None` usa só `desktop`.
    pub monitors: Option<MonitorLayout>,
    /// Reenvia `desktop` pelo `disp` assim que o canal abrir. Reconexões levam o tamanho da janela,
    /// e o KRdp só aceita um tamanho antes de criar a tela virtual da sessão.
    pub announce_layout: bool,
    /// Aceita TLS sem NLA quando o servidor não oferece NLA (login pela senha da conta, KRdp com PAM). A
    /// credencial só sai depois de o núcleo aprovar o certificado.
    pub allow_tls_login: bool,
    pub drive: Option<DriveShare>,
    /// Com `channels.camera`: a câmera do perfil; `None` usa a primeira que servir.
    pub camera: Option<CameraChoice>,
    /// Enviado ao servidor; não deve identificar a pessoa.
    pub client_name: String,
    /// Modo pedido ao servidor próprio no `clientDigProductId` (T-255), dentro do TLS; os outros servidores
    /// ignoram o campo. `None`: o servidor dá o padrão do endpoint.
    pub mode: Option<SessionMode>,
    /// Limite de cada etapa de rede; a espera por decisão do usuário não conta.
    pub connect_timeout: Duration,
}

impl ConnectRequest {
    pub fn new(host: impl Into<String>, port: u16, credentials: Credentials) -> Self {
        Self {
            host: host.into(),
            port,
            credentials,
            gateway: None,
            knobs: NetworkProfile::Auto.knobs(),
            channels: ChannelSet {
                rdpgfx: true,
                disp: true,
                ..ChannelSet::default()
            },
            clipboard: ClipboardDirections::default(),
            desktop: DesktopSpec {
                width: 1280,
                height: 800,
                scale_percent: 100,
            },
            monitors: None,
            announce_layout: false,
            allow_tls_login: false,
            drive: None,
            camera: None,
            client_name: "EVERYDESK".to_owned(),
            mode: None,
            connect_timeout: Duration::from_secs(20),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_secret_or_account() {
        let identity = Identity::parse("CORP\\maria.silva").unwrap();
        let creds = Credentials::new(identity, Zeroizing::new("S3nh@-Ultra".to_owned()));
        let req = ConnectRequest::new("host.example", 3389, creds);
        let text = format!("{req:?}");
        assert!(!text.contains("S3nh@-Ultra"));
        assert!(!text.contains("maria.silva"));
    }

    #[test]
    fn drive_debug_hides_local_path() {
        let share = DriveShare {
            label: "EveryDesk".to_owned(),
            path: "/home/maria.silva/.local/share/everydesk/troca".into(),
        };
        let text = format!("{share:?}");
        assert!(text.contains("EveryDesk"));
        assert!(!text.contains("maria.silva"));
    }

    #[test]
    fn camera_debug_hides_the_device() {
        let choice = CameraChoice("/dev/v4l/by-id/usb-Webcam_SN12345-video-index0".to_owned());
        assert!(!format!("{choice:?}").contains("SN12345"));
    }

    #[test]
    fn channel_set_iterates_only_requested() {
        let set = ChannelSet {
            disp: true,
            audin: true,
            ..ChannelSet::default()
        };
        assert_eq!(
            set.iter().collect::<Vec<_>>(),
            vec![ChannelId::Disp, ChannelId::Audin]
        );
    }
}
