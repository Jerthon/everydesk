use std::sync::Arc;

use everydesk_core::Identity;
use everydesk_core::profile::ConnectionProfile;
use everydesk_rdp::Credentials;
use zeroize::Zeroizing;

use crate::prompt::{CredentialRequest, PromptReason, UserPrompt};
use crate::vault::{CredentialVault, Namespace, VaultError, VaultKey};
use everydesk_core::ReasonCode;

#[derive(Debug)]
pub(crate) struct Resolution {
    pub host: Credentials,
    pub gateway: Option<Credentials>,
    pub notes: Vec<Note>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Note {
    VaultUnavailable(String),
    Saved(Namespace),
    /// A pessoa pediu para lembrar e informou outra conta: o perfil deve ser atualizado.
    AccountChanged(Namespace, Identity),
}

/// A credencial do host vem só do item `host` do cofre ou do prompt de host; a do gateway nunca
/// a substitui. O inverso, o gateway reaproveitar a do host, exige
/// `gateway_reuse_host_credentials` explícito no perfil (SEC-12).
pub(crate) async fn resolve(
    profile: &ConnectionProfile,
    via_gateway: bool,
    vault: &Arc<dyn CredentialVault>,
    prompt: &dyn UserPrompt,
) -> Result<Resolution, (Namespace, ReasonCode)> {
    let mut notes = Vec::new();
    let host = obtain(
        profile,
        Namespace::Host,
        profile.host_account.clone(),
        vault,
        prompt,
        &mut notes,
    )
    .await?;
    let gateway = match (via_gateway, &profile.gateway) {
        (false, _) | (true, None) => None,
        (true, Some(_)) if profile.gateway_reuse_host_credentials => Some(host.clone()),
        (true, Some(gateway)) => Some(
            obtain(
                profile,
                Namespace::Gateway,
                gateway.account.clone(),
                vault,
                prompt,
                &mut notes,
            )
            .await?,
        ),
    };
    Ok(Resolution {
        host,
        gateway,
        notes,
    })
}

async fn obtain(
    profile: &ConnectionProfile,
    namespace: Namespace,
    account: Option<Identity>,
    vault: &Arc<dyn CredentialVault>,
    prompt: &dyn UserPrompt,
    notes: &mut Vec<Note>,
) -> Result<Credentials, (Namespace, ReasonCode)> {
    let key = VaultKey {
        namespace,
        profile_id: profile.id,
    };
    let (reason, can_remember) = match load(vault, key).await {
        Ok(Some(secret)) => match &account {
            Some(identity) => return Ok(Credentials::new(identity.clone(), secret)),
            None => (PromptReason::Missing, true),
        },
        Ok(None) => (PromptReason::Missing, true),
        Err(e) => {
            notes.push(Note::VaultUnavailable(e.to_string()));
            (PromptReason::VaultUnavailable, false)
        }
    };
    let answer = prompt
        .credentials(CredentialRequest {
            profile_id: profile.id,
            profile_name: profile.name.clone(),
            namespace,
            suggested_identity: account.clone(),
            reason,
            can_remember,
        })
        .await
        .ok_or((namespace, ReasonCode::Cancelled))?;
    if answer.remember && can_remember {
        match store(vault, key, answer.password.clone()).await {
            Ok(()) => notes.push(Note::Saved(namespace)),
            Err(e) => notes.push(Note::VaultUnavailable(e.to_string())),
        }
        if account.as_ref() != Some(&answer.identity) {
            notes.push(Note::AccountChanged(namespace, answer.identity.clone()));
        }
    }
    Ok(Credentials::new(answer.identity, answer.password))
}

async fn load(
    vault: &Arc<dyn CredentialVault>,
    key: VaultKey,
) -> Result<Option<Zeroizing<String>>, VaultError> {
    let vault = Arc::clone(vault);
    tokio::task::spawn_blocking(move || vault.load(key))
        .await
        .unwrap_or_else(|e| Err(VaultError::Backend(e.to_string())))
}

async fn store(
    vault: &Arc<dyn CredentialVault>,
    key: VaultKey,
    secret: Zeroizing<String>,
) -> Result<(), VaultError> {
    let vault = Arc::clone(vault);
    tokio::task::spawn_blocking(move || vault.store(key, &secret))
        .await
        .unwrap_or_else(|e| Err(VaultError::Backend(e.to_string())))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use everydesk_core::profile::{GatewayConfig, GatewayTransport};

    use super::*;
    use crate::prompt::{PinRequest, PromptedCredential};
    use crate::vault::MemoryVault;

    const HOST_SECRET: &str = "segredo-do-host";
    const GATEWAY_SECRET: &str = "segredo-do-gateway";
    const PROMPTED_SECRET: &str = "digitado-na-tela";

    #[derive(Default)]
    struct ScriptedPrompt {
        asked: Mutex<Vec<(Namespace, PromptReason, bool)>>,
        remember: bool,
    }

    #[async_trait]
    impl UserPrompt for ScriptedPrompt {
        async fn credentials(&self, request: CredentialRequest) -> Option<PromptedCredential> {
            self.asked.lock().unwrap().push((
                request.namespace,
                request.reason,
                request.can_remember,
            ));
            Some(PromptedCredential {
                identity: request
                    .suggested_identity
                    .unwrap_or_else(|| Identity::parse("digitado").unwrap()),
                password: Zeroizing::new(PROMPTED_SECRET.to_owned()),
                remember: self.remember,
            })
        }

        async fn confirm_pin(&self, _request: PinRequest) -> bool {
            false
        }
    }

    fn profile_with_gateway(reuse: bool) -> ConnectionProfile {
        let mut p = ConnectionProfile::new("lab", "pc.empresa.example");
        p.host_account = Some(Identity::parse("CORP\\remoto").unwrap());
        p.gateway = Some(GatewayConfig {
            host: "gw.empresa.example".to_owned(),
            port: 443,
            transport: GatewayTransport::Auto,
            account: Some(Identity::parse("gw-usuario@empresa.example").unwrap()),
        });
        p.gateway_reuse_host_credentials = reuse;
        p
    }

    fn vault_with(items: &[(VaultKey, &str)]) -> Arc<MemoryVault> {
        let vault = Arc::new(MemoryVault::new());
        for (key, secret) in items {
            vault.store(*key, secret).unwrap();
        }
        vault
    }

    #[tokio::test]
    async fn host_never_receives_the_gateway_secret() {
        let p = profile_with_gateway(false);
        // Só o item de gateway existe: o host tem de pedir a própria credencial.
        let vault = vault_with(&[(VaultKey::gateway(p.id), GATEWAY_SECRET)]);
        let dyn_vault: Arc<dyn CredentialVault> = vault.clone();
        let prompt = ScriptedPrompt::default();
        let r = resolve(&p, true, &dyn_vault, &prompt).await.unwrap();

        assert_eq!(r.host.password.as_str(), PROMPTED_SECRET);
        assert_eq!(r.host.identity.as_entered(), "CORP\\remoto");
        let gateway = r.gateway.unwrap();
        assert_eq!(gateway.password.as_str(), GATEWAY_SECRET);
        assert_eq!(gateway.identity.as_entered(), "gw-usuario@empresa.example");
        assert_eq!(
            prompt.asked.lock().unwrap().clone(),
            vec![(Namespace::Host, PromptReason::Missing, true)]
        );
        assert_eq!(
            vault.reads(),
            vec![VaultKey::host(p.id), VaultKey::gateway(p.id)]
        );
    }

    #[tokio::test]
    async fn both_items_stay_in_their_own_fields() {
        let p = profile_with_gateway(false);
        let vault = vault_with(&[
            (VaultKey::host(p.id), HOST_SECRET),
            (VaultKey::gateway(p.id), GATEWAY_SECRET),
        ]);
        let dyn_vault: Arc<dyn CredentialVault> = vault.clone();
        let r = resolve(&p, true, &dyn_vault, &ScriptedPrompt::default())
            .await
            .unwrap();
        assert_eq!(r.host.password.as_str(), HOST_SECRET);
        assert_eq!(r.gateway.unwrap().password.as_str(), GATEWAY_SECRET);
    }

    #[tokio::test]
    async fn reuse_flag_copies_host_into_gateway_and_skips_gateway_item() {
        let p = profile_with_gateway(true);
        let vault = vault_with(&[
            (VaultKey::host(p.id), HOST_SECRET),
            (VaultKey::gateway(p.id), GATEWAY_SECRET),
        ]);
        let dyn_vault: Arc<dyn CredentialVault> = vault.clone();
        let r = resolve(&p, true, &dyn_vault, &ScriptedPrompt::default())
            .await
            .unwrap();
        let gateway = r.gateway.unwrap();
        assert_eq!(gateway.password.as_str(), HOST_SECRET);
        assert_eq!(gateway.identity, r.host.identity);
        assert_eq!(vault.reads(), vec![VaultKey::host(p.id)]);
    }

    #[tokio::test]
    async fn direct_route_never_touches_gateway_item() {
        let p = profile_with_gateway(false);
        let vault = vault_with(&[(VaultKey::host(p.id), HOST_SECRET)]);
        let dyn_vault: Arc<dyn CredentialVault> = vault.clone();
        let r = resolve(&p, false, &dyn_vault, &ScriptedPrompt::default())
            .await
            .unwrap();
        assert!(r.gateway.is_none());
        assert_eq!(vault.reads(), vec![VaultKey::host(p.id)]);
    }

    #[tokio::test]
    async fn remembered_prompt_goes_to_its_own_namespace() {
        let p = profile_with_gateway(false);
        let vault = Arc::new(MemoryVault::new());
        let dyn_vault: Arc<dyn CredentialVault> = vault.clone();
        let prompt = ScriptedPrompt {
            remember: true,
            ..ScriptedPrompt::default()
        };
        let r = resolve(&p, true, &dyn_vault, &prompt).await.unwrap();
        assert_eq!(
            r.notes,
            vec![
                Note::Saved(Namespace::Host),
                Note::Saved(Namespace::Gateway)
            ]
        );
        assert!(vault.contains(VaultKey::host(p.id)));
        assert!(vault.contains(VaultKey::gateway(p.id)));
    }

    #[tokio::test]
    async fn unavailable_vault_prompts_without_remembering() {
        let p = profile_with_gateway(false);
        let dyn_vault: Arc<dyn CredentialVault> = Arc::new(MemoryVault::unavailable());
        let prompt = ScriptedPrompt {
            remember: true,
            ..ScriptedPrompt::default()
        };
        let r = resolve(&p, false, &dyn_vault, &prompt).await.unwrap();
        assert_eq!(r.host.password.as_str(), PROMPTED_SECRET);
        assert!(matches!(r.notes.as_slice(), [Note::VaultUnavailable(_)]));
        assert_eq!(
            prompt.asked.lock().unwrap()[0],
            (Namespace::Host, PromptReason::VaultUnavailable, false)
        );
    }

    #[tokio::test]
    async fn cancelled_prompt_is_reported() {
        let p = ConnectionProfile::new("sem-conta", "host.example");
        let dyn_vault: Arc<dyn CredentialVault> = Arc::new(MemoryVault::new());
        let err = resolve(&p, false, &dyn_vault, &crate::prompt::NonInteractive)
            .await
            .unwrap_err();
        assert_eq!(err, (Namespace::Host, ReasonCode::Cancelled));
    }
}
