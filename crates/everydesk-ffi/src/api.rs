//! Funções e tipos expostos ao Dart. Erros carregam o código `ED-*` quando existe, para a UI
//! mostrar a remediação do catálogo.

use std::fmt;
use std::sync::{Arc, OnceLock};

#[cfg(target_os = "android")]
use everydesk_client_core::SealedFileVault;
use everydesk_client_core::everydesk_rdp::{self, InputEvent};
use everydesk_client_core::{CredentialVault, KeyringVault, RepoError};
use everydesk_core::{ReasonCode, SessionMode};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::state::FfiCore;

static CORE: OnceLock<Arc<FfiCore>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FfiError {
    pub code: Option<String>,
    pub message: String,
    /// Categoria estável para a UI reagir sem interpretar texto (ex.: `login_required` abre o
    /// login do Control Plane); ausente quando o código `ED-*` já basta.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

impl FfiError {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self {
            code: None,
            message: message.into(),
            kind: None,
        }
    }

    pub(crate) fn internal(message: impl Into<String>) -> Self {
        Self::invalid(message)
    }

    pub(crate) fn coded(code: ReasonCode) -> Self {
        Self {
            code: Some(code.code().to_owned()),
            message: code.message().to_owned(),
            kind: None,
        }
    }

    pub(crate) fn kind(kind: &str, message: impl Into<String>) -> Self {
        Self {
            code: None,
            message: message.into(),
            kind: Some(kind.to_owned()),
        }
    }
}

impl fmt::Display for FfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.code {
            Some(code) => write!(f, "{code}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for FfiError {}

impl From<RepoError> for FfiError {
    fn from(error: RepoError) -> Self {
        Self::invalid(error.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileSummary {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub mode: String,
    /// Todos os modos do perfil, o padrão primeiro; com mais de um, o app pergunta qual ao conectar (T-255).
    pub modes: Vec<String>,
    pub username: Option<String>,
    pub has_gateway: bool,
    pub certificate_pinned: bool,
    pub system_login: bool,
    /// A sessão pede o microfone: o app precisa da permissão do sistema antes de conectar.
    pub microphone: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FfiMouseButton {
    Left,
    Middle,
    Right,
    X1,
    X2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FfiRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Superfície BGRA completa; `dirty` é a área alterada desde o snapshot anterior, para a UI
/// atualizar só esse trecho da textura.
#[derive(Clone, PartialEq, Eq)]
pub struct FfiFrame {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub seq: u64,
    pub dirty: Option<FfiRect>,
    pub bgra: Vec<u8>,
}

impl fmt::Debug for FfiFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiFrame")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("seq", &self.seq)
            .field("dirty", &self.dirty)
            .finish_non_exhaustive()
    }
}

/// Imagem do cursor do host. A chave identifica o conteúdo: o host alterna poucas formas (seta,
/// texto, redimensionar), e a UI reaproveita o cursor do sistema que já criou para ela.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct FfiCursorImage {
    pub key: String,
    pub width: u16,
    pub height: u16,
    pub hotspot_x: u16,
    pub hotspot_y: u16,
    /// BGRA sem alfa pré-multiplicado, linhas de cima para baixo, em base64.
    pub bgra: String,
}

impl fmt::Debug for FfiCursorImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiCursorImage")
            .field("key", &self.key)
            .field("width", &self.width)
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FfiMonitor {
    pub left: i32,
    pub top: i32,
    pub width: u32,
    pub height: u32,
    pub primary: bool,
}

/// Eventos para a UI; nomes de etapa/estado em snake_case estável (`nla`, `negotiated`...).
/// No JSON da ABI C o discriminante vai em `type`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FfiEvent {
    Stage {
        connection_id: u64,
        attempt: u32,
        stage: String,
        status: String,
        code: Option<String>,
        message: Option<String>,
    },
    RouteDecided {
        connection_id: u64,
        route: String,
    },
    Connected {
        connection_id: u64,
        attempt: u32,
    },
    ConnectFailed {
        connection_id: u64,
        stage: String,
        code: String,
        message: String,
        presented_sha256: Option<String>,
        pinned_sha256: Option<String>,
    },
    CertificatePinned {
        connection_id: u64,
        target: String,
        sha256: String,
    },
    CertificateRejected {
        connection_id: u64,
        code: String,
        target: String,
        presented_sha256: String,
        pinned_sha256: Option<String>,
    },
    ChannelState {
        connection_id: u64,
        channel: String,
        state: String,
    },
    FrameReady {
        connection_id: u64,
        seq: u64,
    },
    Metrics {
        connection_id: u64,
        fps: f32,
        rtt_ms: Option<f32>,
        bitrate_kbps: f32,
        decode_ms: f32,
        codec: Option<String>,
        limiting_factor: String,
        limiting_reason: String,
    },
    MicrophoneMuted {
        connection_id: u64,
        muted: bool,
    },
    SoundPlaying {
        connection_id: u64,
        playing: bool,
    },
    Disconnected {
        connection_id: u64,
        reason: String,
        will_reconnect: bool,
    },
    Reconnecting {
        connection_id: u64,
        attempt: u32,
        delay_ms: u64,
    },
    ResolutionChanging {
        connection_id: u64,
        width: u32,
        height: u32,
    },
    ReconnectGaveUp {
        connection_id: u64,
        attempts: u32,
        elapsed_ms: u64,
        retryable: bool,
        /// Motivo da última tentativa; ausente quando o prazo acabou antes dela.
        code: Option<String>,
        message: Option<String>,
    },
    Warning {
        connection_id: u64,
        code: String,
        message: String,
    },
    /// Texto que o host pôs na área de transferência; vai só para a área de transferência do
    /// sistema, nunca para log.
    ClipboardText {
        connection_id: u64,
        text: String,
    },
    /// Cursor do host para a área da sessão: `default`, `hidden` ou `image` (com `image`).
    Cursor {
        connection_id: u64,
        kind: String,
        image: Option<FfiCursorImage>,
    },
    /// Monitores do host dentro do quadro, em pixels dele; vazio quando o host não informa.
    RemoteMonitors {
        connection_id: u64,
        monitors: Vec<FfiMonitor>,
    },
    /// Registro de auditoria em JSON (sem segredos), para o histórico pessoal.
    Audit {
        connection_id: u64,
        json: String,
    },
    Closed {
        connection_id: u64,
    },
    /// Clique no ícone da bandeja (T-236).
    TrayActivated,
    /// Item do menu da bandeja, pelo `id` que o Dart deu.
    TrayMenu {
        id: String,
    },
    /// A bandeja da sessão sumiu (plasmashell reiniciando) ou voltou.
    TrayAvailability {
        available: bool,
    },
    /// Terminal SSH (tela 6): confirmar a chave do host conferindo a impressão fora de banda.
    SshHostKeyRequested {
        prompt_id: u64,
        profile_id: String,
        profile_name: String,
        host: String,
        port: u16,
        algorithm: String,
        fingerprint: String,
    },
    SshPasswordRequested {
        prompt_id: u64,
        profile_id: String,
        profile_name: String,
        /// `missing`, `rejected` ou `vault_unavailable`.
        reason: String,
        can_remember: bool,
    },
    SshConnected {
        terminal_id: u64,
    },
    /// Saída do terminal em base64; nunca vai para log.
    SshOutput {
        terminal_id: u64,
        data: String,
    },
    SshExited {
        terminal_id: u64,
        status: Option<u32>,
        signal: Option<String>,
    },
    SshClosed {
        terminal_id: u64,
        code: Option<String>,
        message: Option<String>,
    },
    SshHostKeyPinned {
        terminal_id: u64,
        fingerprint: String,
    },
    SshHostKeyRejected {
        terminal_id: u64,
        code: String,
        algorithm: String,
        fingerprint: String,
    },
    SshWarning {
        terminal_id: u64,
        code: String,
        message: String,
    },
    /// Fim do login por device code iniciado com `cp_start_login`.
    CpLoginFinished {
        ok: bool,
        kind: Option<String>,
        message: Option<String>,
    },
    /// Responder com `answer_credential_prompt` ou `cancel_credential_prompt`.
    CredentialRequested {
        prompt_id: u64,
        profile_id: String,
        profile_name: String,
        /// `host` ("Conta do computador remoto") ou `gateway` ("Conta do gateway").
        namespace: String,
        suggested_username: Option<String>,
        reason: String,
        can_remember: bool,
    },
    /// Responder com `answer_certificate_pin`; mostrar a impressão para conferência fora de banda.
    CertificatePinRequested {
        prompt_id: u64,
        profile_id: String,
        target: String,
        server_name: String,
        sha256: String,
        subject: String,
        issuer: String,
        not_before_unix: Option<i64>,
        not_after_unix: Option<i64>,
    },
}

impl FfiEvent {
    /// Terminal SSH a que o evento se refere.
    pub(crate) fn ssh_terminal(&self) -> Option<u64> {
        match self {
            Self::SshConnected { terminal_id }
            | Self::SshOutput { terminal_id, .. }
            | Self::SshExited { terminal_id, .. }
            | Self::SshClosed { terminal_id, .. }
            | Self::SshHostKeyPinned { terminal_id, .. }
            | Self::SshHostKeyRejected { terminal_id, .. }
            | Self::SshWarning { terminal_id, .. } => Some(*terminal_id),
            _ => None,
        }
    }
}

pub(crate) fn core() -> Result<&'static Arc<FfiCore>, FfiError> {
    CORE.get()
        .ok_or_else(|| FfiError::invalid("biblioteca não inicializada; chame init primeiro"))
}

/// Chamado de novo com a biblioteca já carregada quando outra instância do app assume o processo: hot
/// restart do Flutter, ou o Android recriando a tela.
pub fn init(config_dir: Option<String>) -> Result<(), FfiError> {
    if let Some(core) = CORE.get() {
        core.end_sessions();
        return Ok(());
    }
    let config_dir: Option<std::path::PathBuf> = config_dir.map(Into::into);
    // No Android não há `$HOME`: o diretório vem do `Context` (`NativeBridge.init`).
    #[cfg(target_os = "android")]
    let config_dir = config_dir.or_else(crate::android::files_dir);
    let vault = system_vault(config_dir.as_deref());
    let core = FfiCore::open(config_dir, everydesk_rdp::default_engine(), vault)?;
    // Outra thread pode ter inicializado no meio tempo; a primeira instância vale.
    let _ = CORE.set(core);
    Ok(())
}

/// No Android o chaveiro do SO não está ao alcance do núcleo: os itens ficam em arquivo, selados pelo
/// Keystore. Sem a ponte (biblioteca aberta fora do app), o cofre fica indisponível e a senha só vale
/// na sessão.
#[cfg(target_os = "android")]
fn system_vault(config_dir: Option<&std::path::Path>) -> Arc<dyn CredentialVault> {
    match config_dir {
        Some(dir) if crate::android::ready() => Arc::new(SealedFileVault::new(
            dir.join("vault"),
            crate::android::KeystoreSealer,
        )),
        _ => Arc::new(KeyringVault),
    }
}

#[cfg(not(target_os = "android"))]
fn system_vault(_config_dir: Option<&std::path::Path>) -> Arc<dyn CredentialVault> {
    Arc::new(KeyringVault)
}

pub fn list_profiles() -> Result<Vec<ProfileSummary>, FfiError> {
    core()?.list_profiles()
}

/// Perfil completo no JSON versionado do core (`schema_version`), sem segredos.
pub fn get_profile_json(profile_id: String) -> Result<String, FfiError> {
    core()?.get_profile_json(&profile_id)
}

/// Valida e grava; devolve o id.
pub fn save_profile_json(json: String) -> Result<String, FfiError> {
    core()?.save_profile_json(&json)
}

pub fn create_profile(
    name: String,
    host: String,
    port: u16,
    username: Option<String>,
) -> Result<String, FfiError> {
    core()?.create_profile(&name, &host, port, username.as_deref())
}

pub fn delete_profile(profile_id: String) -> Result<(), FfiError> {
    core()?.delete_profile(&profile_id)
}

pub fn export_profile(profile_id: String) -> Result<String, FfiError> {
    core()?.export_profile(&profile_id)
}

/// Fixação manual de uma impressão conferida fora de banda; recusada na política corporativa.
pub fn pin_certificate(profile_id: String, sha256: String, gateway: bool) -> Result<(), FfiError> {
    core()?.pin_certificate(&profile_id, &sha256, gateway)
}

/// Inicia a conexão e devolve o id dela; o resultado chega pela fila de eventos. `controls` é o
/// `SessionControls` do acesso (CP); a política do cliente entra e vale a mais restritiva. `desktop` é a
/// tela do celular, que dimensiona a sessão desde a primeira tentativa quando o perfil tem resolução
/// dinâmica. `mode`: o escolhido entre os do perfil (T-255).
pub fn connect(
    profile_id: String,
    mic_permission_granted: bool,
    controls_json: Option<String>,
    desktop: Option<DesktopArg>,
    mode: Option<String>,
) -> Result<u64, FfiError> {
    let controls = match controls_json {
        Some(json) => serde_json::from_str(&json).map_err(|e| FfiError::invalid(e.to_string()))?,
        None => everydesk_client_core::SessionControls::default(),
    };
    let desktop = desktop.map(DesktopArg::validate).transpose()?;
    let mode = parse_mode(mode)?;
    core()?.connect(&profile_id, mic_permission_granted, controls, desktop, mode)
}

pub(crate) fn parse_mode(mode: Option<String>) -> Result<Option<SessionMode>, FfiError> {
    mode.map(|m| {
        m.parse()
            .map_err(|e: everydesk_core::mode::UnknownValue| FfiError::invalid(e.to_string()))
    })
    .transpose()
}

/// Tela de quem conecta, em pixels físicos, com a escala do Windows (100 a 500%).
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct DesktopArg {
    pub width: u32,
    pub height: u32,
    pub scale_percent: u16,
}

impl DesktopArg {
    /// Limites do MS-RDPEDISP 2.2.2.2.1; a largura par fica com o núcleo, que já a arredonda.
    fn validate(self) -> Result<everydesk_rdp::DesktopSpec, FfiError> {
        let size = |value: u32| {
            u16::try_from(value)
                .ok()
                .filter(|v| (200..=8192).contains(v))
        };
        match (size(self.width), size(self.height)) {
            (Some(width), Some(height)) if (100..=500).contains(&self.scale_percent) => {
                Ok(everydesk_rdp::DesktopSpec {
                    width,
                    height,
                    scale_percent: self.scale_percent,
                })
            }
            _ => Err(FfiError::invalid(format!(
                "tela inválida: {}x{} a {}%",
                self.width, self.height, self.scale_percent
            ))),
        }
    }
}

/// Somente visualização por escolha da pessoa; o imposto pela política não desliga (ED-CLI-007).
pub fn set_view_only(connection_id: u64, on: bool) -> Result<(), FfiError> {
    core()?.set_view_only(connection_id, on)
}

/// Controles efetivos da conexão (`SessionControls` em JSON).
pub fn session_controls_json(connection_id: u64) -> Result<String, FfiError> {
    core()?.session_controls_json(connection_id)
}

/// O que a sessão permite com área de transferência e arquivos (`SessionFeatures` em JSON).
pub fn session_features_json(connection_id: u64) -> Result<String, FfiError> {
    core()?.session_features_json(connection_id)
}

/// Texto local para o host (T-108). Recusa com `kind` `clipboard_blocked` (política),
/// `clipboard_too_large` (acima de 4 MB) ou `clipboard_unavailable` (canal fora do ar).
pub fn send_clipboard_text(connection_id: u64, text: String) -> Result<(), FfiError> {
    core()?.send_clipboard_text(connection_id, text)
}

/// Arquivo local para o host pela pasta de troca (T-501). Devolve o `TransferRecord` em JSON, com
/// `violation` quando a política recusou; arquivo que não abre volta com `kind` `file_io`.
pub fn send_file(connection_id: u64, path: String) -> Result<String, FfiError> {
    core()?.send_file(connection_id, &path)
}

/// Política de transferência padrão do core, para os ajustes mostrarem antes da primeira escolha.
pub fn file_transfer_defaults_json() -> Result<String, FfiError> {
    serde_json::to_string(&everydesk_core::transfer::FileTransferPolicy::default())
        .map_err(|e| FfiError::internal(e.to_string()))
}

pub fn disconnect(connection_id: u64) -> Result<(), FfiError> {
    core()?.disconnect(connection_id)
}

/// Reconexão manual depois que a automática desistiu.
pub fn reconnect(connection_id: u64) -> Result<(), FfiError> {
    core()?.reconnect(connection_id)
}

/// Scancode PS/2 set 1; estendidos na forma `0xE0xx`.
pub fn send_key(connection_id: u64, scancode: u16, pressed: bool) -> Result<(), FfiError> {
    core()?.send_key(connection_id, scancode, pressed)
}

/// Para IME e teclados virtuais.
pub fn send_unicode(connection_id: u64, codepoint: u32, pressed: bool) -> Result<(), FfiError> {
    core()?.send_unicode(connection_id, codepoint, pressed)
}

pub fn send_mouse_move(connection_id: u64, x: u16, y: u16) -> Result<(), FfiError> {
    core()?.send_input(connection_id, InputEvent::MouseMove { x, y })
}

pub fn send_mouse_button(
    connection_id: u64,
    button: FfiMouseButton,
    pressed: bool,
) -> Result<(), FfiError> {
    core()?.send_mouse_button(connection_id, button, pressed)
}

pub fn send_wheel(connection_id: u64, vertical: bool, delta: i16) -> Result<(), FfiError> {
    core()?.send_input(connection_id, InputEvent::Wheel { vertical, delta })
}

pub fn send_ctrl_alt_del(connection_id: u64) -> Result<(), FfiError> {
    core()?.send_ctrl_alt_del(connection_id)
}

/// Ao perder o foco, para não deixar teclas presas no host.
pub fn release_all_input(connection_id: u64) -> Result<(), FfiError> {
    core()?.send_input(connection_id, InputEvent::ReleaseAll)
}

pub fn resize(
    connection_id: u64,
    width: u32,
    height: u32,
    scale_percent: u16,
) -> Result<(), FfiError> {
    core()?.resize(connection_id, width, height, scale_percent)
}

pub fn set_mic_muted(connection_id: u64, muted: bool) -> Result<(), FfiError> {
    core()?.set_mic_muted(connection_id, muted)
}

/// Liga o microfone, refazendo a sessão que não o pediu, e grava a escolha no perfil.
pub fn enable_microphone(connection_id: u64, permission_granted: bool) -> Result<(), FfiError> {
    core()?.enable_microphone(connection_id, permission_granted)
}

/// Volume do som do host neste aparelho, em porcentagem.
pub fn set_sound_volume(connection_id: u64, percent: u8) -> Result<(), FfiError> {
    core()?.set_sound_volume(connection_id, percent)
}

/// Com o app fora da tela, o host para de mandar a imagem; a conexão segue.
pub fn set_visible(connection_id: u64, visible: bool) -> Result<(), FfiError> {
    core()?.set_visible(connection_id, visible)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FrameInfo {
    pub width: u32,
    pub height: u32,
    pub seq: u64,
}

/// Tamanho da superfície remota, para mapear coordenadas do ponteiro; `None` antes do 1º quadro.
pub fn frame_info(connection_id: u64) -> Result<Option<FrameInfo>, FfiError> {
    core()?.frame_info(connection_id)
}

/// Caminho lento (cópia da superfície inteira) para plataformas sem textura nativa.
pub fn frame_snapshot(connection_id: u64) -> Result<Option<FfiFrame>, FfiError> {
    core()?.frame_snapshot(connection_id)
}

/// Bloqueia até `timeout_ms` esperando eventos; chamar fora da thread de UI.
pub fn poll_events(max: u32, timeout_ms: u32) -> Result<Vec<FfiEvent>, FfiError> {
    Ok(core()?.poll_events(max, timeout_ms))
}

/// A senha vira `Zeroizing` na entrada; cópias feitas pela ponte Dart↔Rust fogem desse controle.
pub fn answer_credential_prompt(
    prompt_id: u64,
    username: String,
    password: String,
    remember: bool,
) -> Result<(), FfiError> {
    let password = Zeroizing::new(password);
    core()?.answer_credential_prompt(prompt_id, &username, password, remember)
}

pub fn cancel_credential_prompt(prompt_id: u64) -> Result<(), FfiError> {
    core()?.cancel_credential_prompt(prompt_id)
}

pub fn answer_certificate_pin(prompt_id: u64, pin: bool) -> Result<(), FfiError> {
    core()?.answer_certificate_pin(prompt_id, pin)
}

/// Identidade validada como o core vai gravá-la; usada para validar o formulário na borda.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IdentityInfo {
    pub entered: String,
    pub kind: String,
    pub rdp_username: String,
    pub rdp_domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CatalogEntry {
    pub code: String,
    pub message: String,
    pub remediation: Option<String>,
}

/// Nome do motor compilado (`ironrdp`, `freerdp`...), para diagnóstico na UI.
pub fn engine_name() -> Result<String, FfiError> {
    Ok(core()?.engine_name().to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cameras {
    /// O motor desta build leva câmera ao host (T-243).
    pub supported: bool,
    pub cameras: Vec<everydesk_rdp::camera::CameraInfo>,
}

/// Câmeras para o perfil escolher; nome e caminho ficam só na UI, fora dos logs.
pub fn list_cameras() -> Result<Cameras, FfiError> {
    let supported = core()?.supports_camera();
    let cameras = if supported {
        everydesk_rdp::camera::list()
    } else {
        Vec::new()
    };
    Ok(Cameras { supported, cameras })
}

/// Perfil novo com os defaults do core, para o formulário partir de um JSON válido.
pub fn new_profile_json(name: String, host: String) -> Result<String, FfiError> {
    crate::state::new_profile_json(&name, &host)
}

pub fn validate_profile_json(json: String) -> Result<(), FfiError> {
    crate::state::validate_profile_json(&json)
}

pub fn import_profile_json(json: String) -> Result<String, FfiError> {
    core()?.import_profile_json(&json)
}

pub fn parse_identity(text: String) -> Result<IdentityInfo, FfiError> {
    crate::state::parse_identity(&text)
}

/// Apaga a credencial guardada no cofre (`host`, `gateway` ou `ssh`).
pub fn forget_credentials(profile_id: String, namespace: String) -> Result<(), FfiError> {
    core()?.forget_credentials(&profile_id, &namespace)
}

pub fn get_settings_json() -> Result<String, FfiError> {
    core()?.get_settings_json()
}

/// Valida, grava e passa a valer para as próximas conexões.
pub fn save_settings_json(json: String) -> Result<(), FfiError> {
    core()?.save_settings_json(&json)
}

/// Publica ou atualiza o ícone do app na bandeja; `false` quando a sessão não tem bandeja.
pub fn tray_set(model_json: String) -> Result<bool, FfiError> {
    #[cfg(target_os = "linux")]
    {
        crate::tray::set(core()?, &model_json)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = model_json;
        Ok(false)
    }
}

pub fn tray_remove() -> Result<(), FfiError> {
    #[cfg(target_os = "linux")]
    crate::tray::remove(core()?);
    Ok(())
}

/// Preferências só da UI (tema, idioma, captura de atalhos), objeto JSON opaco para o core.
pub fn get_ui_prefs() -> Result<String, FfiError> {
    core()?.get_ui_prefs()
}

pub fn set_ui_prefs(json: String) -> Result<(), FfiError> {
    core()?.set_ui_prefs(&json)
}

/// Tecla física pelo uso USB HID do Flutter; teclas sem scancode no set 1 são ignoradas.
pub fn send_key_usb(
    connection_id: u64,
    usb_hid_usage: u32,
    pressed: bool,
) -> Result<bool, FfiError> {
    match crate::keymap::scancode_from_usb_hid(usb_hid_usage) {
        Some(scancode) => core()?
            .send_key(connection_id, scancode, pressed)
            .map(|()| true),
        None => Ok(false),
    }
}

/// Catálogo `ED-*` do core, fonte única das mensagens de erro da UI.
pub fn reason_catalog() -> Vec<CatalogEntry> {
    ReasonCode::ALL
        .iter()
        .map(|code| CatalogEntry {
            code: code.code().to_owned(),
            message: code.message().to_owned(),
            remediation: code.remediation().map(str::to_owned),
        })
        .collect()
}

/// Histórico pessoal em JSON (`AuditRecord[]`), mais recentes primeiro.
pub fn history_json(limit: u32) -> Result<String, FfiError> {
    core()?.history_json(limit)
}

pub fn clear_history() -> Result<(), FfiError> {
    core()?.clear_history()
}

// --- Control Plane ---

pub use crate::cp::{CpConnectInfo, CpLoginInfo, CpSessionInfo, CpShareInfo, CpStatusInfo};

pub fn cp_status() -> Result<CpStatusInfo, FfiError> {
    Ok(core()?.cp_status())
}

/// Registro com o token de uso único digitado pelo usuário; o token nunca vai a log.
pub fn cp_enroll(
    url: String,
    token: Zeroizing<String>,
    device_name: Option<String>,
) -> Result<CpStatusInfo, FfiError> {
    core()?.cp_enroll(&url, &token, device_name.as_deref())
}

/// Mostra `user_code` e a URL; o fim chega como evento `cp_login_finished`.
pub fn cp_start_login() -> Result<CpLoginInfo, FfiError> {
    core()?.cp_start_login()
}

pub fn cp_cancel_login() -> Result<(), FfiError> {
    core()?.cp_cancel_login();
    Ok(())
}

pub fn cp_logout() -> Result<(), FfiError> {
    core()?.cp_logout()
}

/// Hosts e endpoints liberados para a pessoa logada, em JSON (`MyHost[]`).
pub fn cp_hosts_json() -> Result<String, FfiError> {
    core()?.cp_hosts_json()
}

/// Autoriza no CP e grava o perfil com o certificado pré-fixado; conecte depois com `connect`, com o mesmo
/// `mode` (um dos `allowed_modes` do endpoint; ausente, o padrão dele).
pub fn cp_connect(
    host_id: String,
    endpoint_id: String,
    name: String,
    mode: Option<String>,
) -> Result<CpConnectInfo, FfiError> {
    let mode = parse_mode(mode)?;
    core()?.cp_connect(&host_id, &endpoint_id, &name, mode)
}

pub fn cp_session(session_id: String) -> Result<CpSessionInfo, FfiError> {
    core()?.cp_session(&session_id)
}

/// Só pede: a confirmação final é do titular, na sessão remota, com senha.
pub fn cp_share(session_id: String, scope: String, minutes: u32) -> Result<CpShareInfo, FfiError> {
    core()?.cp_share(&session_id, &scope, minutes)
}

pub fn cp_stop_share(session_id: String) -> Result<(), FfiError> {
    core()?.cp_stop_share(&session_id)
}

// --- Terminal SSH/SFTP (tela 6) ---

pub fn ssh_list_profiles_json() -> Result<String, FfiError> {
    core()?.ssh_list_profiles_json()
}

pub fn ssh_new_profile_json(
    name: String,
    host: String,
    username: String,
    auth: String,
) -> Result<String, FfiError> {
    core()?.ssh_new_profile_json(&name, &host, &username, &auth)
}

pub fn ssh_save_profile_json(json: String) -> Result<String, FfiError> {
    core()?.ssh_save_profile_json(&json)
}

pub fn ssh_delete_profile(profile_id: String) -> Result<(), FfiError> {
    core()?.ssh_delete_profile(&profile_id)
}

pub fn ssh_store_password(profile_id: String, password: Zeroizing<String>) -> Result<(), FfiError> {
    core()?.ssh_store_password(&profile_id, &password)
}

/// Devolve a linha pública para o `authorized_keys`; a privada fica só no cofre.
pub fn ssh_import_key(
    profile_id: String,
    pem: Zeroizing<String>,
    passphrase: Option<Zeroizing<String>>,
) -> Result<String, FfiError> {
    core()?.ssh_import_key(&profile_id, &pem, passphrase.as_deref().map(String::as_str))
}

pub fn ssh_generate_key(profile_id: String) -> Result<String, FfiError> {
    core()?.ssh_generate_key(&profile_id)
}

pub fn ssh_forget_secret(profile_id: String) -> Result<(), FfiError> {
    core()?.ssh_forget_secret(&profile_id)
}

pub fn ssh_connect(profile_id: String, cols: u32, rows: u32) -> Result<u64, FfiError> {
    core()?.ssh_connect(&profile_id, cols, rows)
}

pub fn ssh_write(terminal_id: u64, data_base64: String) -> Result<(), FfiError> {
    core()?.ssh_write(terminal_id, &data_base64)
}

pub fn ssh_resize(terminal_id: u64, cols: u32, rows: u32) -> Result<(), FfiError> {
    core()?.ssh_resize(terminal_id, cols, rows)
}

pub fn ssh_close(terminal_id: u64) -> Result<(), FfiError> {
    core()?.ssh_close(terminal_id)
}

pub fn ssh_answer_host_key(prompt_id: u64, accept: bool) -> Result<(), FfiError> {
    core()?.ssh_answer_host_key(prompt_id, accept)
}

/// `password` ausente cancela o pedido.
pub fn ssh_answer_password(
    prompt_id: u64,
    password: Option<Zeroizing<String>>,
    remember: bool,
) -> Result<(), FfiError> {
    core()?.ssh_answer_password(prompt_id, password, remember)
}

pub fn sftp_list_json(terminal_id: u64, path: String) -> Result<String, FfiError> {
    core()?.sftp_list_json(terminal_id, &path)
}

pub fn sftp_download(
    terminal_id: u64,
    remote: String,
    local: String,
) -> Result<serde_json::Value, FfiError> {
    core()?.sftp_download(terminal_id, &remote, &local)
}

pub fn sftp_upload(
    terminal_id: u64,
    local: String,
    remote: String,
) -> Result<serde_json::Value, FfiError> {
    core()?.sftp_upload(terminal_id, &local, &remote)
}
