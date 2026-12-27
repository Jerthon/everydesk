use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use jsonwebtoken::{DecodingKey, EncodingKey};
use sha2::{Digest, Sha256};

/// Chave Ed25519 do CP: assina políticas entregues aos agentes e tokens de conexão.
pub struct CpKeys {
    signing: SigningKey,
    encoding: EncodingKey,
    decoding: DecodingKey,
    key_id: String,
}

impl fmt::Debug for CpKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CpKeys")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl CpKeys {
    pub fn from_signing_key(signing: SigningKey) -> anyhow::Result<Self> {
        let der = signing
            .to_pkcs8_der()
            .context("falha ao serializar a chave do CP")?;
        let public = signing.verifying_key().to_bytes();
        let decoding = DecodingKey::from_ed_components(&URL_SAFE_NO_PAD.encode(public))
            .context("chave pública do CP inválida")?;
        Ok(Self {
            encoding: EncodingKey::from_ed_der(der.as_bytes()),
            decoding,
            key_id: fingerprint(&public),
            signing,
        })
    }

    pub fn generate() -> anyhow::Result<Self> {
        Self::from_signing_key(SigningKey::from_bytes(&random_bytes::<32>()))
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        ensure_private_file(path)?;
        let pem = std::fs::read_to_string(path)
            .with_context(|| format!("não foi possível ler a chave do CP em {}", path.display()))?;
        let signing = SigningKey::from_pkcs8_pem(&pem).map_err(|_| {
            anyhow::anyhow!(
                "{} não contém uma chave Ed25519 PKCS#8 válida",
                path.display()
            )
        })?;
        Self::from_signing_key(signing)
    }

    /// Grava uma chave nova em PKCS#8 PEM com modo 0600; nunca sobrescreve uma chave existente.
    pub fn write_new(path: &Path) -> anyhow::Result<Self> {
        let keys = Self::generate()?;
        let pem = keys
            .signing
            .to_pkcs8_pem(LineEnding::LF)
            .context("falha ao serializar a chave do CP")?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("não foi possível criar {}", path.display()))?;
        file.write_all(pem.as_bytes())?;
        file.sync_all()?;
        Ok(keys)
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing.sign(message)
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn public_key_b64(&self) -> String {
        STANDARD.encode(self.public_key())
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn encoding_key(&self) -> &EncodingKey {
        &self.encoding
    }

    pub fn decoding_key(&self) -> &DecodingKey {
        &self.decoding
    }
}

pub fn fingerprint(public_key: &[u8]) -> String {
    hex::encode(Sha256::digest(public_key))
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn verify_ed25519(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    VerifyingKey::from_bytes(public_key)
        .and_then(|key| key.verify_strict(message, &Signature::from_bytes(signature)))
        .is_ok()
}

/// Falha do RNG do sistema torna impossível operar com segurança; não há recuperação útil.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("gerador aleatório do sistema indisponível");
    buf
}

pub fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

/// Recusa arquivos de segredo legíveis por grupo ou outros usuários.
pub fn ensure_private_file(path: &Path) -> anyhow::Result<()> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("não foi possível acessar {}", path.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        bail!(
            "{} tem permissões {mode:o}; restrinja para 0600 antes de iniciar o CP",
            path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_writes_private_file_and_loads_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cp.pem");
        let created = CpKeys::write_new(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let loaded = CpKeys::load(&path).unwrap();
        assert_eq!(created.public_key(), loaded.public_key());
        assert!(
            CpKeys::write_new(&path).is_err(),
            "não pode sobrescrever chave existente"
        );
    }

    #[test]
    fn load_rejects_world_readable_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cp.pem");
        CpKeys::write_new(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(CpKeys::load(&path).is_err());
    }

    #[test]
    fn signatures_verify_only_for_signed_message() {
        let keys = CpKeys::generate().unwrap();
        let sig = keys.sign(b"mensagem").to_bytes();
        assert!(verify_ed25519(&keys.public_key(), b"mensagem", &sig));
        assert!(!verify_ed25519(
            &keys.public_key(),
            b"mensagem alterada",
            &sig
        ));
    }
}
