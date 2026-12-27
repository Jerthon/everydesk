use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Namespaces do cofre: itens distintos, nunca compartilhados implicitamente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Namespace {
    Host,
    Gateway,
    /// Terminal SSH: credencial própria, nunca reaproveitada pelo RDP.
    Ssh,
    /// Chave Ed25519 do dispositivo no Control Plane; o id é o do dispositivo.
    CpDevice,
    /// Token de renovação do login OIDC no Control Plane; o id é o do dispositivo.
    CpToken,
    /// Chave da identidade mTLS da API LAN (T-507); uma por usuário, id nulo.
    LanIdentity,
}

impl Namespace {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Gateway => "gateway",
            Self::Ssh => "ssh",
            Self::CpDevice => "cp-device",
            Self::CpToken => "cp-token",
            Self::LanIdentity => "lan-identity",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VaultKey {
    pub namespace: Namespace,
    pub profile_id: Uuid,
}

impl VaultKey {
    pub const fn host(profile_id: Uuid) -> Self {
        Self {
            namespace: Namespace::Host,
            profile_id,
        }
    }

    pub const fn gateway(profile_id: Uuid) -> Self {
        Self {
            namespace: Namespace::Gateway,
            profile_id,
        }
    }

    pub const fn cp_device(device_id: Uuid) -> Self {
        Self {
            namespace: Namespace::CpDevice,
            profile_id: device_id,
        }
    }

    pub const fn lan_identity() -> Self {
        Self {
            namespace: Namespace::LanIdentity,
            profile_id: Uuid::nil(),
        }
    }

    pub const fn cp_token(device_id: Uuid) -> Self {
        Self {
            namespace: Namespace::CpToken,
            profile_id: device_id,
        }
    }

    /// Senha ou chave privada (OpenSSH) de um perfil SSH; o id é o do perfil SSH.
    pub const fn ssh(profile_id: Uuid) -> Self {
        Self {
            namespace: Namespace::Ssh,
            profile_id,
        }
    }

    /// Nome do serviço no cofre: `everydesk/<namespace>/<profile_id>`.
    pub fn service(&self) -> String {
        format!("everydesk/{}/{}", self.namespace.as_str(), self.profile_id)
    }
}

impl fmt::Display for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.service())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    #[error("cofre do sistema indisponível: {0}")]
    Unavailable(String),
    #[error("cofre bloqueado ou acesso negado: {0}")]
    AccessDenied(String),
    #[error("item do cofre corrompido")]
    Corrupted,
    #[error("falha no cofre: {0}")]
    Backend(String),
}

/// Operações bloqueantes (o chaveiro do SO pode abrir diálogo de desbloqueio): chame fora do
/// executor assíncrono, por exemplo com `spawn_blocking`.
pub trait CredentialVault: Send + Sync + fmt::Debug {
    fn load(&self, key: VaultKey) -> Result<Option<Zeroizing<String>>, VaultError>;
    fn store(&self, key: VaultKey, secret: &str) -> Result<(), VaultError>;
    fn delete(&self, key: VaultKey) -> Result<(), VaultError>;
}

/// Cofre do sistema: Secret Service (libsecret/KWallet) no Linux, Credential Manager no Windows
/// e Keychain no macOS/iOS. Sem fallback em arquivo.
#[derive(Debug, Default, Clone, Copy)]
pub struct KeyringVault;

#[cfg(any(
    target_os = "linux",
    target_os = "windows",
    target_os = "macos",
    target_os = "ios"
))]
mod os {
    use keyring::{Entry, Error};
    use zeroize::{Zeroize as _, Zeroizing};

    use super::{CredentialVault, KeyringVault, VaultError, VaultKey};

    /// A conta é fixa: o nome do usuário fica no perfil, não na chave do cofre.
    const ACCOUNT: &str = "everydesk";

    fn entry(key: VaultKey) -> Result<Entry, VaultError> {
        Entry::new(&key.service(), ACCOUNT).map_err(map_error)
    }

    fn map_error(error: Error) -> VaultError {
        match error {
            Error::NoStorageAccess(e) => VaultError::AccessDenied(e.to_string()),
            Error::PlatformFailure(e) => VaultError::Unavailable(e.to_string()),
            Error::BadEncoding(mut bytes) => {
                // Os bytes são o próprio segredo: apagar antes de descartar.
                bytes.zeroize();
                VaultError::Corrupted
            }
            Error::Ambiguous(_) => {
                VaultError::Backend("mais de um item para a mesma chave".to_owned())
            }
            other => VaultError::Backend(other.to_string()),
        }
    }

    impl CredentialVault for KeyringVault {
        fn load(&self, key: VaultKey) -> Result<Option<Zeroizing<String>>, VaultError> {
            match entry(key)?.get_password() {
                Ok(secret) => Ok(Some(Zeroizing::new(secret))),
                Err(Error::NoEntry) => Ok(None),
                Err(e) => Err(map_error(e)),
            }
        }

        fn store(&self, key: VaultKey, secret: &str) -> Result<(), VaultError> {
            entry(key)?.set_password(secret).map_err(map_error)
        }

        fn delete(&self, key: VaultKey) -> Result<(), VaultError> {
            match entry(key)?.delete_credential() {
                Ok(()) | Err(Error::NoEntry) => Ok(()),
                Err(e) => Err(map_error(e)),
            }
        }
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "windows",
    target_os = "macos",
    target_os = "ios"
)))]
impl CredentialVault for KeyringVault {
    // Android usa o Keystore via plugin Kotlin; aqui só sinalizamos a ausência.
    fn load(&self, _key: VaultKey) -> Result<Option<Zeroizing<String>>, VaultError> {
        Err(VaultError::Unavailable(
            "sem cofre nativo nesta plataforma".to_owned(),
        ))
    }

    fn store(&self, _key: VaultKey, _secret: &str) -> Result<(), VaultError> {
        Err(VaultError::Unavailable(
            "sem cofre nativo nesta plataforma".to_owned(),
        ))
    }

    fn delete(&self, _key: VaultKey) -> Result<(), VaultError> {
        Ok(())
    }
}

/// Chave que não sai do hardware (Android Keystore) e cifra cada item do [`SealedFileVault`]. O
/// `aad` é o nome do item: um arquivo trocado de lugar não abre.
pub trait Sealer: Send + Sync + fmt::Debug {
    fn seal(&self, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, VaultError>;
    fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError>;
}

/// Cofre onde o chaveiro do SO não está ao alcance do núcleo (Android): um arquivo 0600 por item,
/// com o que o [`Sealer`] devolveu. O segredo aberto nunca vai a disco.
#[derive(Debug)]
pub struct SealedFileVault<S> {
    dir: PathBuf,
    sealer: S,
}

impl<S: Sealer> SealedFileVault<S> {
    pub fn new(dir: impl Into<PathBuf>, sealer: S) -> Self {
        Self {
            dir: dir.into(),
            sealer,
        }
    }

    fn path(&self, key: VaultKey) -> PathBuf {
        self.dir
            .join(format!("{}-{}", key.namespace.as_str(), key.profile_id))
    }
}

impl<S: Sealer> CredentialVault for SealedFileVault<S> {
    fn load(&self, key: VaultKey) -> Result<Option<Zeroizing<String>>, VaultError> {
        let sealed = match std::fs::read(self.path(key)) {
            Ok(sealed) => sealed,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(VaultError::Backend(e.to_string())),
        };
        let plain = self.sealer.open(key.service().as_bytes(), &sealed)?;
        let text = std::str::from_utf8(&plain).map_err(|_| VaultError::Corrupted)?;
        Ok(Some(Zeroizing::new(text.to_owned())))
    }

    fn store(&self, key: VaultKey, secret: &str) -> Result<(), VaultError> {
        use std::io::Write as _;
        let sealed = self
            .sealer
            .seal(key.service().as_bytes(), secret.as_bytes())?;
        let backend = |e: std::io::Error| VaultError::Backend(e.to_string());
        let mut dir = std::fs::DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
        dir.create(&self.dir).map_err(backend)?;
        // O temporário nasce 0600 no mesmo diretório; a troca é atômica.
        let mut tmp = tempfile::NamedTempFile::new_in(&self.dir).map_err(backend)?;
        tmp.write_all(&sealed).map_err(backend)?;
        tmp.as_file().sync_all().map_err(backend)?;
        tmp.persist(self.path(key)).map_err(|e| backend(e.error))?;
        Ok(())
    }

    fn delete(&self, key: VaultKey) -> Result<(), VaultError> {
        match std::fs::remove_file(self.path(key)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(VaultError::Backend(e.to_string())),
        }
    }
}

/// Cofre em memória: testes e execução sem cofre do SO (a credencial morre com o processo).
#[derive(Default)]
pub struct MemoryVault {
    items: Mutex<HashMap<VaultKey, Zeroizing<String>>>,
    reads: Mutex<Vec<VaultKey>>,
    unavailable: bool,
}

impl MemoryVault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Simula o chaveiro do SO fora do ar.
    pub fn unavailable() -> Self {
        Self {
            unavailable: true,
            ..Self::default()
        }
    }

    /// Chaves lidas, em ordem; permite provar que um namespace nunca foi consultado.
    pub fn reads(&self) -> Vec<VaultKey> {
        lock(&self.reads).clone()
    }

    pub fn contains(&self, key: VaultKey) -> bool {
        lock(&self.items).contains_key(&key)
    }

    fn check(&self) -> Result<(), VaultError> {
        if self.unavailable {
            Err(VaultError::Unavailable(
                "cofre de teste desligado".to_owned(),
            ))
        } else {
            Ok(())
        }
    }
}

impl fmt::Debug for MemoryVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryVault")
            .field("items", &lock(&self.items).len())
            .field("unavailable", &self.unavailable)
            .finish()
    }
}

impl CredentialVault for MemoryVault {
    fn load(&self, key: VaultKey) -> Result<Option<Zeroizing<String>>, VaultError> {
        lock(&self.reads).push(key);
        self.check()?;
        Ok(lock(&self.items).get(&key).cloned())
    }

    fn store(&self, key: VaultKey, secret: &str) -> Result<(), VaultError> {
        self.check()?;
        lock(&self.items).insert(key, Zeroizing::new(secret.to_owned()));
        Ok(())
    }

    fn delete(&self, key: VaultKey) -> Result<(), VaultError> {
        self.check()?;
        lock(&self.items).remove(&key);
        Ok(())
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_follow_spec_and_never_collide() {
        let id = Uuid::nil();
        assert_eq!(
            VaultKey::host(id).service(),
            "everydesk/host/00000000-0000-0000-0000-000000000000"
        );
        assert_eq!(
            VaultKey::gateway(id).service(),
            "everydesk/gateway/00000000-0000-0000-0000-000000000000"
        );
        assert_ne!(VaultKey::host(id), VaultKey::gateway(id));
    }

    #[test]
    fn memory_vault_keeps_namespaces_apart() {
        let vault = MemoryVault::new();
        let id = Uuid::new_v4();
        vault
            .store(VaultKey::gateway(id), "segredo-gateway")
            .unwrap();
        assert_eq!(vault.load(VaultKey::host(id)).unwrap(), None);
        assert_eq!(
            vault
                .load(VaultKey::gateway(id))
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("segredo-gateway")
        );
        assert!(!format!("{vault:?}").contains("segredo"));
    }

    /// Selador de teste: inverte e embaralha os bytes e confere o `aad`, como o AES-GCM faria.
    #[derive(Debug)]
    struct TestSealer;

    impl Sealer for TestSealer {
        fn seal(&self, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, VaultError> {
            let mut out = u32::try_from(aad.len()).unwrap().to_le_bytes().to_vec();
            out.extend_from_slice(aad);
            out.extend(plain.iter().rev().map(|b| b ^ 0x5a));
            Ok(out)
        }

        fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
            let len = u32::from_le_bytes(sealed[..4].try_into().unwrap()) as usize;
            if sealed[4..4 + len] != *aad {
                return Err(VaultError::Corrupted);
            }
            Ok(Zeroizing::new(
                sealed[4 + len..].iter().rev().map(|b| b ^ 0x5a).collect(),
            ))
        }
    }

    #[test]
    fn sealed_file_vault_keeps_only_the_sealed_secret_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let vault = SealedFileVault::new(dir.path().join("vault"), TestSealer);
        let id = Uuid::new_v4();
        assert_eq!(vault.load(VaultKey::host(id)).unwrap(), None);
        vault.store(VaultKey::host(id), "senha-do-host").unwrap();
        vault
            .store(VaultKey::gateway(id), "senha-do-gateway")
            .unwrap();
        assert_eq!(
            vault
                .load(VaultKey::host(id))
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("senha-do-host")
        );
        let path = dir.path().join("vault").join(format!("host-{id}"));
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(13).any(|w| w == b"senha-do-host"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode =
                |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(&dir.path().join("vault")), 0o700);
        }
        vault.store(VaultKey::host(id), "senha-nova").unwrap();
        assert_eq!(
            vault
                .load(VaultKey::host(id))
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("senha-nova")
        );
        vault.delete(VaultKey::host(id)).unwrap();
        vault.delete(VaultKey::host(id)).unwrap();
        assert_eq!(vault.load(VaultKey::host(id)).unwrap(), None);
        // Só o que foi pedido some; e nada sobra do temporário da gravação.
        assert!(vault.load(VaultKey::gateway(id)).unwrap().is_some());
        assert_eq!(
            std::fs::read_dir(dir.path().join("vault")).unwrap().count(),
            1
        );
    }

    #[test]
    fn sealed_item_moved_to_another_key_does_not_open() {
        let dir = tempfile::tempdir().unwrap();
        let vault = SealedFileVault::new(dir.path(), TestSealer);
        let id = Uuid::new_v4();
        vault
            .store(VaultKey::gateway(id), "senha-do-gateway")
            .unwrap();
        std::fs::rename(
            dir.path().join(format!("gateway-{id}")),
            dir.path().join(format!("host-{id}")),
        )
        .unwrap();
        assert_eq!(vault.load(VaultKey::host(id)), Err(VaultError::Corrupted));
    }

    #[test]
    fn unavailable_vault_reports_error() {
        let vault = MemoryVault::unavailable();
        assert!(matches!(
            vault.load(VaultKey::host(Uuid::new_v4())),
            Err(VaultError::Unavailable(_))
        ));
    }

    /// Toca o chaveiro real da sessão (cria e apaga um item): rode só de propósito com
    /// `cargo test -p everydesk-client-core -- --ignored keyring`.
    #[test]
    #[ignore = "altera o chaveiro do usuário"]
    fn keyring_round_trip() {
        let key = VaultKey::host(Uuid::new_v4());
        KeyringVault.store(key, "valor-temporario").unwrap();
        assert_eq!(
            KeyringVault
                .load(key)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("valor-temporario")
        );
        KeyringVault.delete(key).unwrap();
        assert_eq!(KeyringVault.load(key).unwrap(), None);
    }
}
