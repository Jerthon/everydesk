use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("valor desconhecido: {0}")]
pub struct UnknownValue(pub String);

/// Modos de sessão.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SessionMode {
    Auto,
    PrivateExisting,
    SharedAssistance,
    RemoteLogin,
    VirtualHeadless,
    Shadow,
}

impl SessionMode {
    pub const ALL: [SessionMode; 6] = [
        Self::Auto,
        Self::PrivateExisting,
        Self::SharedAssistance,
        Self::RemoteLogin,
        Self::VirtualHeadless,
        Self::Shadow,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "AUTO",
            Self::PrivateExisting => "PRIVATE_EXISTING",
            Self::SharedAssistance => "SHARED_ASSISTANCE",
            Self::RemoteLogin => "REMOTE_LOGIN",
            Self::VirtualHeadless => "VIRTUAL_HEADLESS",
            Self::Shadow => "SHADOW",
        }
    }

    /// `Auto` é política de seleção do cliente e nunca vira endpoint (ADR-022).
    pub const fn is_endpoint_mode(self) -> bool {
        !matches!(self, Self::Auto)
    }

    /// Modos que criam ou retomam uma sessão diferente da sessão física existente.
    pub const fn is_separate_session(self) -> bool {
        matches!(self, Self::RemoteLogin | Self::VirtualHeadless)
    }

    /// Pedido do modo da conexão no `clientDigProductId` do Client Core Data (T-255). Ele vai no MCS Connect
    /// Initial, dentro da TLS, e chega ao servidor próprio antes de a sessão ser montada; os outros
    /// servidores não usam o campo. O `everydesk-rdpd` lê o mesmo formato (`config::Mode::requested`).
    pub fn connection_request(self) -> String {
        format!("{CONNECTION_REQUEST_PREFIX}{}", self.as_str())
    }
}

const CONNECTION_REQUEST_PREFIX: &str = "EVERYDESK:";

impl fmt::Display for SessionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SessionMode {
    type Err = UnknownValue;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|m| m.as_str().eq_ignore_ascii_case(s.trim()))
            .ok_or_else(|| UnknownValue(s.to_owned()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendId {
    Grd,
    Krdp,
    Xrdp,
    WindowsNative,
    Shadow,
    /// Servidor RDP próprio (`everydesk-rdpd`, ADR-027).
    Everydesk,
}

impl BackendId {
    pub const ALL: [BackendId; 6] = [
        Self::Grd,
        Self::Krdp,
        Self::Xrdp,
        Self::WindowsNative,
        Self::Shadow,
        Self::Everydesk,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Grd => "grd",
            Self::Krdp => "krdp",
            Self::Xrdp => "xrdp",
            Self::WindowsNative => "windows_native",
            Self::Shadow => "shadow",
            Self::Everydesk => "everydesk",
        }
    }

    /// Modos que o backend pode oferecer em princípio; a sonda do adaptador diz quais valem no host.
    pub const fn modes_offered(self) -> &'static [SessionMode] {
        match self {
            Self::Krdp => &[
                SessionMode::PrivateExisting,
                SessionMode::SharedAssistance,
                SessionMode::VirtualHeadless,
            ],
            Self::Grd => &[
                SessionMode::PrivateExisting,
                SessionMode::SharedAssistance,
                SessionMode::RemoteLogin,
                SessionMode::VirtualHeadless,
            ],
            Self::Xrdp => &[SessionMode::RemoteLogin, SessionMode::VirtualHeadless],
            // O RDP nativo reanexa a sessão do mesmo usuário com a console bloqueada.
            Self::WindowsNative => &[SessionMode::PrivateExisting],
            Self::Shadow => &[SessionMode::Shadow],
            Self::Everydesk => &[SessionMode::PrivateExisting, SessionMode::SharedAssistance],
        }
    }

    /// Backends cuja instância de servidor pertence a uma única sessão de usuário.
    pub const fn is_per_user(self) -> bool {
        matches!(self, Self::Krdp | Self::Everydesk)
    }

    /// Servidor que relata a autenticação e espera o agente: a cortina só sai com a autorização, o agente
    /// desbloqueia a sessão depois de verificá-la, e a conexão nova do titular assume a sessão, como no
    /// Windows (servidor próprio, SPEC §6.18). O KRdp troca o seat e desbloqueia sozinho ao autenticar, e o
    /// agente infere a autenticação pela troca de seat.
    pub const fn agent_driven_handoff(self) -> bool {
        matches!(self, Self::Everydesk)
    }

    /// O servidor escolhe o modo pela conexão, entre os do endpoint: um endpoint, uma porta e mais de um
    /// modo (T-255). Os demais ligam o modo à porta na configuração deles.
    pub const fn mode_per_connection(self) -> bool {
        matches!(self, Self::Everydesk)
    }

    /// Endpoints servidos dentro do contexto de um usuário (agente de sessão): o KRdp sempre; o GRD nos
    /// perfis de usuário (compartilhamento e headless), enquanto o login remoto do GDM é de sistema.
    pub const fn is_per_user_mode(self, mode: SessionMode) -> bool {
        match self {
            Self::Krdp | Self::Everydesk => true,
            Self::Grd => matches!(
                mode,
                SessionMode::SharedAssistance | SessionMode::VirtualHeadless
            ),
            _ => false,
        }
    }
}

impl fmt::Display for BackendId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BackendId {
    type Err = UnknownValue;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|b| b.as_str().eq_ignore_ascii_case(s.trim()))
            .ok_or_else(|| UnknownValue(s.to_owned()))
    }
}

/// Como o backend retira a sessão da console física.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CurtainMechanism {
    SeatSwitch,
    CompositorOutputs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareScope {
    #[serde(alias = "view")]
    ViewOnly,
    Control,
}

impl FromStr for ShareScope {
    type Err = UnknownValue;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "view_only" | "view" => Ok(Self::ViewOnly),
            "control" => Ok(Self::Control),
            _ => Err(UnknownValue(s.to_owned())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode", content = "scope")]
pub enum ShareMode {
    Private,
    Shared(ShareScope),
}

/// Recursos por backend além dos modos de sessão.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Feature {
    AudioOut,
    AudioIn,
    ClipboardText,
    DynamicResolution,
    Multimonitor,
    SharedAssistanceInPlace,
    /// Compartilhamento que reinicia o servidor: o transporte cai e o titular reconecta (KRdp 6.8+).
    SharedAssistanceReconnect,
}

impl Feature {
    pub const ALL: [Feature; 7] = [
        Self::AudioOut,
        Self::AudioIn,
        Self::ClipboardText,
        Self::DynamicResolution,
        Self::Multimonitor,
        Self::SharedAssistanceInPlace,
        Self::SharedAssistanceReconnect,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AudioOut => "AUDIO_OUT",
            Self::AudioIn => "AUDIO_IN",
            Self::ClipboardText => "CLIPBOARD_TEXT",
            Self::DynamicResolution => "DYNAMIC_RESOLUTION",
            Self::Multimonitor => "MULTIMONITOR",
            Self::SharedAssistanceInPlace => "SHARED_ASSISTANCE_IN_PLACE",
            Self::SharedAssistanceReconnect => "SHARED_ASSISTANCE_RECONNECT",
        }
    }
}

impl FromStr for Feature {
    type Err = UnknownValue;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|f| f.as_str().eq_ignore_ascii_case(s.trim()))
            .ok_or_else(|| UnknownValue(s.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_round_trip_as_prd_names() {
        for mode in SessionMode::ALL {
            let json = serde_json::to_string(&mode).unwrap();
            assert_eq!(json, format!("\"{}\"", mode.as_str()));
            assert_eq!(mode.as_str().parse::<SessionMode>().unwrap(), mode);
        }
    }

    /// O `clientDigProductId` leva 31 caracteres UTF-16; o FreeRDP e o IronRDP cortam o resto sem avisar.
    /// O `everydesk-rdpd` confere o mesmo texto no teste dele.
    #[test]
    fn connection_request_fits_the_product_id() {
        assert_eq!(
            SessionMode::SharedAssistance.connection_request(),
            "EVERYDESK:SHARED_ASSISTANCE"
        );
        for mode in SessionMode::ALL {
            assert!(mode.connection_request().encode_utf16().count() <= 31);
        }
    }

    #[test]
    fn auto_is_never_an_endpoint_mode() {
        assert!(!SessionMode::Auto.is_endpoint_mode());
        assert!(SessionMode::PrivateExisting.is_endpoint_mode());
    }

    #[test]
    fn xrdp_never_offers_private_existing() {
        assert!(
            !BackendId::Xrdp
                .modes_offered()
                .contains(&SessionMode::PrivateExisting)
        );
    }

    #[test]
    fn grd_user_profiles_are_per_user_but_remote_login_is_system() {
        assert!(BackendId::Krdp.is_per_user_mode(SessionMode::PrivateExisting));
        assert!(BackendId::Grd.is_per_user_mode(SessionMode::VirtualHeadless));
        assert!(!BackendId::Grd.is_per_user_mode(SessionMode::RemoteLogin));
        assert!(!BackendId::Xrdp.is_per_user_mode(SessionMode::RemoteLogin));
    }

    #[test]
    fn share_scope_accepts_short_alias() {
        assert_eq!("view".parse::<ShareScope>().unwrap(), ShareScope::ViewOnly);
        let parsed: ShareScope = serde_json::from_str("\"view\"").unwrap();
        assert_eq!(parsed, ShareScope::ViewOnly);
    }
}
