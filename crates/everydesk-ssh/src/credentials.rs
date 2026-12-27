use everydesk_client_core::{CredentialVault, VaultError, VaultKey};
use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, PrivateKey, decode_secret_key};

use crate::error::SshError;
use crate::profile::{SshAuthMethod, SshProfile};

pub(crate) fn vault_error(error: VaultError) -> SshError {
    SshError::Vault(error.to_string())
}

/// Bloqueante (o chaveiro pode abrir diálogo de desbloqueio): chame fora do executor assíncrono.
pub fn store_password(
    vault: &dyn CredentialVault,
    profile: &SshProfile,
    password: &str,
) -> Result<(), SshError> {
    if profile.auth != SshAuthMethod::Password {
        return Err(SshError::Profile(crate::profile::StoreError::Invalid(
            "o perfil autentica por chave".to_owned(),
        )));
    }
    vault
        .store(VaultKey::ssh(profile.id), password)
        .map_err(vault_error)
}

/// Importa a chave privada (OpenSSH, PKCS#8 ou PPK). Chave cifrada é decifrada aqui, com a senha
/// informada uma única vez: o item do cofre já é cifrado pelo sistema e, sem isso, toda conexão
/// teria de pedir a senha da chave. Devolve a linha pública para o `authorized_keys`.
pub fn import_private_key(
    vault: &dyn CredentialVault,
    profile: &SshProfile,
    pem: &str,
    passphrase: Option<&str>,
) -> Result<String, SshError> {
    if profile.auth != SshAuthMethod::PrivateKey {
        return Err(SshError::Profile(crate::profile::StoreError::Invalid(
            "o perfil autentica por senha".to_owned(),
        )));
    }
    let key = decode_secret_key(pem, passphrase).map_err(|_| SshError::InvalidKey)?;
    store_key(vault, profile, &key)
}

/// Gera um par Ed25519 só para este perfil; a privada nunca sai do cofre.
pub fn generate_ed25519(
    vault: &dyn CredentialVault,
    profile: &SshProfile,
) -> Result<String, SshError> {
    if profile.auth != SshAuthMethod::PrivateKey {
        return Err(SshError::Profile(crate::profile::StoreError::Invalid(
            "o perfil autentica por senha".to_owned(),
        )));
    }
    let key = PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519)
        .map_err(|_| SshError::InvalidKey)?;
    store_key(vault, profile, &key)
}

/// Remove o segredo do perfil; chamar junto com `SshProfileStore::delete`.
pub fn forget_secret(vault: &dyn CredentialVault, profile_id: uuid::Uuid) -> Result<(), SshError> {
    vault.delete(VaultKey::ssh(profile_id)).map_err(vault_error)
}

fn store_key(
    vault: &dyn CredentialVault,
    profile: &SshProfile,
    key: &PrivateKey,
) -> Result<String, SshError> {
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|_| SshError::InvalidKey)?;
    vault
        .store(VaultKey::ssh(profile.id), pem.as_str())
        .map_err(vault_error)?;
    let mut public = key.public_key().clone();
    // O comentário vai para o authorized_keys do servidor: identifica o perfil, não a pessoa.
    public.set_comment(format!("everydesk-{}", profile.id.simple()));
    public.to_openssh().map_err(|_| SshError::InvalidKey)
}

#[cfg(test)]
mod tests {
    use everydesk_client_core::MemoryVault;

    use super::*;

    #[test]
    fn generated_key_is_stored_only_in_the_ssh_namespace() {
        let vault = MemoryVault::new();
        let profile = SshProfile::new("x", "h", "u", SshAuthMethod::PrivateKey);
        let public = generate_ed25519(&vault, &profile).unwrap();
        assert!(public.starts_with("ssh-ed25519 "));
        assert!(public.ends_with(&profile.id.simple().to_string()));
        assert!(vault.contains(VaultKey::ssh(profile.id)));
        assert!(!vault.contains(VaultKey::host(profile.id)));
        let stored = vault.load(VaultKey::ssh(profile.id)).unwrap().unwrap();
        assert!(decode_secret_key(&stored, None).is_ok());
        forget_secret(&vault, profile.id).unwrap();
        assert!(!vault.contains(VaultKey::ssh(profile.id)));
    }

    #[test]
    fn encrypted_key_is_decrypted_once_on_import() {
        let vault = MemoryVault::new();
        let profile = SshProfile::new("x", "h", "u", SshAuthMethod::PrivateKey);
        let original =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        let encrypted = original
            .encrypt(&mut russh::keys::key::safe_rng(), "frase-da-chave")
            .unwrap()
            .to_openssh(LineEnding::LF)
            .unwrap();
        assert!(matches!(
            import_private_key(&vault, &profile, &encrypted, Some("errada")),
            Err(SshError::InvalidKey)
        ));
        import_private_key(&vault, &profile, &encrypted, Some("frase-da-chave")).unwrap();
        let stored = vault.load(VaultKey::ssh(profile.id)).unwrap().unwrap();
        let restored = decode_secret_key(&stored, None).unwrap();
        assert_eq!(
            restored.public_key().key_data(),
            original.public_key().key_data()
        );
    }

    #[test]
    fn method_mismatch_is_rejected() {
        let vault = MemoryVault::new();
        let password_profile = SshProfile::new("x", "h", "u", SshAuthMethod::Password);
        assert!(generate_ed25519(&vault, &password_profile).is_err());
        let key_profile = SshProfile::new("x", "h", "u", SshAuthMethod::PrivateKey);
        assert!(store_password(&vault, &key_profile, "s").is_err());
    }
}
