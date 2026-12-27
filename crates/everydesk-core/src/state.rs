use std::fmt;

use serde::{Deserialize, Serialize};

/// Estados da máquina de handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HandoffState {
    LocalActive,
    LocalLocked,
    PrepareHandoff,
    PrivateRemoteActive,
    PrivateDisconnected,
    SharedAssistance,
    LocalReclaim,
    FailClosed,
}

impl HandoffState {
    pub const ALL: [HandoffState; 8] = [
        Self::LocalActive,
        Self::LocalLocked,
        Self::PrepareHandoff,
        Self::PrivateRemoteActive,
        Self::PrivateDisconnected,
        Self::SharedAssistance,
        Self::LocalReclaim,
        Self::FailClosed,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalActive => "LOCAL_ACTIVE",
            Self::LocalLocked => "LOCAL_LOCKED",
            Self::PrepareHandoff => "PREPARE_HANDOFF",
            Self::PrivateRemoteActive => "PRIVATE_REMOTE_ACTIVE",
            Self::PrivateDisconnected => "PRIVATE_DISCONNECTED",
            Self::SharedAssistance => "SHARED_ASSISTANCE",
            Self::LocalReclaim => "LOCAL_RECLAIM",
            Self::FailClosed => "FAIL_CLOSED",
        }
    }

    pub const fn is_local(self) -> bool {
        matches!(self, Self::LocalActive | Self::LocalLocked)
    }

    /// Estados em que existe (ou acabou de existir) envolvimento remoto e a privacidade precisa ser mantida.
    pub const fn is_remote(self) -> bool {
        matches!(
            self,
            Self::PrepareHandoff
                | Self::PrivateRemoteActive
                | Self::PrivateDisconnected
                | Self::SharedAssistance
        )
    }
}

impl fmt::Display for HandoffState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Estado de privacidade exposto em UI e API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PrivacyState {
    LocalOnly,
    Preparing,
    PrivateActive,
    SharedExplicit,
    LockedDisconnected,
    LocalReclaim,
    Unsupported,
    ErrorFailClosed,
}

impl PrivacyState {
    /// `ErrorFailClosed` prevalece sobre tudo; `Unsupported` só substitui os estados locais
    /// para não esconder uma sessão remota em andamento caso a capacidade mude no meio dela.
    pub const fn derive(handoff: HandoffState, private_existing_supported: bool) -> Self {
        match handoff {
            HandoffState::FailClosed => Self::ErrorFailClosed,
            HandoffState::LocalActive | HandoffState::LocalLocked
                if !private_existing_supported =>
            {
                Self::Unsupported
            }
            HandoffState::LocalActive | HandoffState::LocalLocked => Self::LocalOnly,
            HandoffState::PrepareHandoff => Self::Preparing,
            HandoffState::PrivateRemoteActive => Self::PrivateActive,
            HandoffState::PrivateDisconnected => Self::LockedDisconnected,
            HandoffState::SharedAssistance => Self::SharedExplicit,
            HandoffState::LocalReclaim => Self::LocalReclaim,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalOnly => "LOCAL_ONLY",
            Self::Preparing => "PREPARING",
            Self::PrivateActive => "PRIVATE_ACTIVE",
            Self::SharedExplicit => "SHARED_EXPLICIT",
            Self::LockedDisconnected => "LOCKED_DISCONNECTED",
            Self::LocalReclaim => "LOCAL_RECLAIM",
            Self::Unsupported => "UNSUPPORTED",
            Self::ErrorFailClosed => "ERROR_FAIL_CLOSED",
        }
    }

    /// Texto curto para indicadores de UI (painel, cliente).
    pub const fn label_pt(self) -> &'static str {
        match self {
            Self::LocalOnly => "Uso local",
            Self::Preparing => "Preparando sessão privada",
            Self::PrivateActive => "Privado: tela física protegida",
            Self::SharedExplicit => "COMPARTILHADO com a tela física",
            Self::LockedDisconnected => "Privado: desconectado e bloqueado",
            Self::LocalReclaim => "Retomada presencial em andamento",
            Self::Unsupported => "Sessão privada não suportada neste host",
            Self::ErrorFailClosed => "Bloqueado por segurança",
        }
    }
}

impl fmt::Display for PrivacyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_closed_wins_over_capability() {
        assert_eq!(
            PrivacyState::derive(HandoffState::FailClosed, false),
            PrivacyState::ErrorFailClosed
        );
    }

    #[test]
    fn unsupported_only_replaces_local_states() {
        assert_eq!(
            PrivacyState::derive(HandoffState::LocalLocked, false),
            PrivacyState::Unsupported
        );
        assert_eq!(
            PrivacyState::derive(HandoffState::PrivateRemoteActive, false),
            PrivacyState::PrivateActive
        );
    }

    #[test]
    fn mapping_matches_spec_table() {
        let expected = [
            (HandoffState::LocalActive, PrivacyState::LocalOnly),
            (HandoffState::LocalLocked, PrivacyState::LocalOnly),
            (HandoffState::PrepareHandoff, PrivacyState::Preparing),
            (
                HandoffState::PrivateRemoteActive,
                PrivacyState::PrivateActive,
            ),
            (
                HandoffState::PrivateDisconnected,
                PrivacyState::LockedDisconnected,
            ),
            (HandoffState::SharedAssistance, PrivacyState::SharedExplicit),
            (HandoffState::LocalReclaim, PrivacyState::LocalReclaim),
            (HandoffState::FailClosed, PrivacyState::ErrorFailClosed),
        ];
        for (handoff, privacy) in expected {
            assert_eq!(PrivacyState::derive(handoff, true), privacy, "{handoff}");
        }
    }
}
