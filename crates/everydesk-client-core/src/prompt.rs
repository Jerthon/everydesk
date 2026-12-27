use std::fmt;

use async_trait::async_trait;
use everydesk_core::Identity;
use everydesk_rdp::CertTarget;
use serde::Serialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::vault::Namespace;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptReason {
    Missing,
    VaultUnavailable,
}

#[derive(Debug, Clone)]
pub struct CredentialRequest {
    pub profile_id: Uuid,
    pub profile_name: String,
    /// A UI mostra "Conta do gateway" e "Conta do computador remoto" separadas.
    pub namespace: Namespace,
    pub suggested_identity: Option<Identity>,
    pub reason: PromptReason,
    /// Falso com o cofre indisponível: a credencial vale só para esta sessão.
    pub can_remember: bool,
}

pub struct PromptedCredential {
    pub identity: Identity,
    pub password: Zeroizing<String>,
    pub remember: bool,
}

impl fmt::Debug for PromptedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PromptedCredential")
            .field("identity_kind", &self.identity.kind())
            .field("password", &"<redigida>")
            .field("remember", &self.remember)
            .finish()
    }
}

/// Pedido de fixação explícita (TOFU); a impressão já vem formatada para comparação fora de banda.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PinRequest {
    pub profile_id: Uuid,
    pub target: CertTarget,
    pub server_name: String,
    pub sha256: String,
    pub subject: String,
    pub issuer: String,
    pub not_before_unix: Option<i64>,
    pub not_after_unix: Option<i64>,
}

/// Interação com a pessoa, sob demanda. Implementações devem ter tempo limite próprio.
#[async_trait]
pub trait UserPrompt: Send + Sync {
    /// `None` quando a pessoa cancela.
    async fn credentials(&self, request: CredentialRequest) -> Option<PromptedCredential>;

    /// Verdadeiro só se a pessoa confirmou ESTA impressão.
    async fn confirm_pin(&self, request: PinRequest) -> bool;
}

/// Para execução sem interação (CI, laboratório): nunca inventa credencial nem fixa certificado.
#[derive(Debug, Default, Clone, Copy)]
pub struct NonInteractive;

#[async_trait]
impl UserPrompt for NonInteractive {
    async fn credentials(&self, _request: CredentialRequest) -> Option<PromptedCredential> {
        None
    }

    async fn confirm_pin(&self, _request: PinRequest) -> bool {
        false
    }
}
