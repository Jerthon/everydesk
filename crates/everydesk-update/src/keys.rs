use std::fmt;
use std::fs;
use std::path::Path;

use crate::UpdateError;

/// Chaves minisign de release (manifestos de atualização). Separadas das chaves da matriz: quem assina
/// binários (release) não é quem homologa combinações de ambiente, e cada papel revoga a sua chave.
#[derive(Default)]
pub struct ReleaseKeys {
    keys: Vec<minisign_verify::PublicKey>,
}

impl fmt::Debug for ReleaseKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReleaseKeys")
            .field("count", &self.keys.len())
            .finish()
    }
}

impl ReleaseKeys {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_base64(&mut self, key: &str) -> Result<(), UpdateError> {
        let key = minisign_verify::PublicKey::from_base64(key.trim())
            .map_err(|e| UpdateError::InvalidKey(e.to_string()))?;
        self.keys.push(key);
        Ok(())
    }

    /// Formato de arquivo `.pub` do minisign (comentário + chave).
    pub fn add_public_key_file(&mut self, content: &str) -> Result<(), UpdateError> {
        let key = minisign_verify::PublicKey::decode(content)
            .map_err(|e| UpdateError::InvalidKey(e.to_string()))?;
        self.keys.push(key);
        Ok(())
    }

    /// Carrega `*.pub` do diretório. Arquivo inválido é ignorado com aviso para não derrubar as demais
    /// chaves (rotação: a nova entra antes de a antiga sair).
    pub fn load_dir(&mut self, dir: &Path) -> usize {
        let mut loaded = 0;
        let Ok(entries) = fs::read_dir(dir) else {
            return 0;
        };
        for path in entries.filter_map(Result::ok).map(|e| e.path()) {
            if path.extension().is_none_or(|e| e != "pub") {
                continue;
            }
            match fs::read_to_string(&path)
                .map_err(UpdateError::from)
                .and_then(|c| self.add_public_key_file(&c))
            {
                Ok(()) => loaded += 1,
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "chave de release ignorada")
                }
            }
        }
        loaded
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Verifica e devolve o comentário confiável, que a assinatura global do minisign também cobre.
    pub fn verify(&self, data: &[u8], signature: &str) -> Result<String, UpdateError> {
        if self.keys.is_empty() {
            return Err(UpdateError::NoTrustedKey);
        }
        let signature = minisign_verify::Signature::decode(signature)
            .map_err(|_| UpdateError::InvalidSignature)?;
        if self
            .keys
            .iter()
            .any(|key| key.verify(data, &signature, false).is_ok())
        {
            Ok(signature.trusted_comment().to_owned())
        } else {
            Err(UpdateError::InvalidSignature)
        }
    }
}

/// Comentário confiável de uma assinatura minisign. Só tem valor depois que a assinatura foi verificada.
pub fn trusted_comment(signature: &str) -> Option<String> {
    minisign_verify::Signature::decode(signature)
        .ok()
        .map(|s| s.trusted_comment().to_owned())
}

/// Série monotônica no comentário confiável: `serial=N` (ou `serial:N`, no estilo do `timestamp:` que o
/// minisign já grava). Duas séries no mesmo comentário são ambíguas e invalidam a leitura.
pub fn serial_from_comment(comment: &str) -> Option<u64> {
    let mut found = None;
    for token in comment.split_whitespace() {
        let Some(value) = token
            .strip_prefix("serial=")
            .or_else(|| token.strip_prefix("serial:"))
        else {
            continue;
        };
        if found.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        found = Some(value.parse::<u64>().ok()?);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_parsing() {
        assert_eq!(serial_from_comment("serial=7"), Some(7));
        assert_eq!(
            serial_from_comment("timestamp:1700000000\tfile:matrix.toml\tserial:42"),
            Some(42)
        );
        assert_eq!(serial_from_comment("timestamp:1700000000"), None);
        assert_eq!(serial_from_comment("serial=1 serial=2"), None);
        assert_eq!(serial_from_comment("serial=-1"), None);
        assert_eq!(serial_from_comment("serial=+5"), None);
        assert_eq!(serial_from_comment("serial="), None);
        assert_eq!(serial_from_comment("serial=99999999999999999999999"), None);
        assert_eq!(serial_from_comment("myserial=3"), None);
    }

    #[test]
    fn verification_requires_key_and_valid_signature() {
        let pair = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let data = b"conteudo";
        let sig = minisign::sign(Some(&pair.pk), &pair.sk, &data[..], Some("serial=3"), None)
            .unwrap()
            .into_string();
        let mut keys = ReleaseKeys::new();
        assert!(matches!(
            keys.verify(data, &sig),
            Err(UpdateError::NoTrustedKey)
        ));
        keys.add_public_key_file(&pair.pk.to_box().unwrap().into_string())
            .unwrap();
        assert_eq!(keys.verify(data, &sig).unwrap(), "serial=3");
        assert!(matches!(
            keys.verify(b"adulterado", &sig),
            Err(UpdateError::InvalidSignature)
        ));
        assert!(matches!(
            keys.verify(data, "lixo"),
            Err(UpdateError::InvalidSignature)
        ));
    }
}
