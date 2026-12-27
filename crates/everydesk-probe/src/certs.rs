//! Certificados TLS dos endpoints (T-131): geração autoassinada, gravação com permissões e impressão SHA-256.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};

#[derive(Clone)]
pub struct GeneratedCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub sha256: String,
}

impl std::fmt::Debug for GeneratedCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedCert")
            .field("sha256", &self.sha256)
            .field("key_pem", &"<redigido>")
            .finish()
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn generate_self_signed(names: Vec<String>) -> Result<GeneratedCert, rcgen::Error> {
    let certified = rcgen::generate_simple_self_signed(names)?;
    Ok(GeneratedCert {
        sha256: sha256_hex(certified.cert.der()),
        cert_pem: certified.cert.pem(),
        key_pem: certified.signing_key.serialize_pem(),
    })
}

/// Impressão do primeiro certificado de um PEM, igual à que o cliente calcula sobre o DER recebido.
pub fn fingerprint_pem(pem: &str) -> Option<String> {
    let mut inside = false;
    let mut body = String::new();
    for line in pem.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            inside = true;
        } else if line == "-----END CERTIFICATE-----" {
            break;
        } else if inside {
            body.push_str(line);
        }
    }
    let der = STANDARD.decode(body).ok()?;
    (!der.is_empty()).then(|| sha256_hex(&der))
}

fn write_with_mode(path: &Path, content: &str, mode: u32) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    // A sobra de uma gravação interrompida pode ter outro modo, e o do `open` só vale na criação; um inode
    // novo também corta quem já estivesse com a sobra aberta.
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    fs::rename(tmp, path)
}

/// Chave 0600 e certificado 0644; escrita atômica para que o backend nunca leia um par incompleto.
pub fn write_pair(
    dir: &Path,
    basename: &str,
    cert: &GeneratedCert,
) -> io::Result<(PathBuf, PathBuf)> {
    fs::create_dir_all(dir)?;
    let cert_path = dir.join(format!("{basename}.crt"));
    let key_path = dir.join(format!("{basename}.key"));
    write_with_mode(&key_path, &cert.key_pem, 0o600)?;
    write_with_mode(&cert_path, &cert.cert_pem, 0o644)?;
    Ok((cert_path, key_path))
}

/// Reusa o par existente se estiver legível e válido; senão gera um novo.
pub fn ensure_pair(
    dir: &Path,
    basename: &str,
    names: Vec<String>,
) -> io::Result<(PathBuf, PathBuf, String)> {
    let cert_path = dir.join(format!("{basename}.crt"));
    let key_path = dir.join(format!("{basename}.key"));
    if let (Ok(pem), true) = (fs::read_to_string(&cert_path), key_path.exists())
        && let Some(fp) = fingerprint_pem(&pem)
    {
        return Ok((cert_path, key_path, fp));
    }
    let generated = generate_self_signed(names).map_err(io::Error::other)?;
    let (c, k) = write_pair(dir, basename, &generated)?;
    Ok((c, k, generated.sha256))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn generated_fingerprint_matches_pem() {
        let cert = generate_self_signed(vec!["host.example".into()]).unwrap();
        assert_eq!(
            fingerprint_pem(&cert.cert_pem).as_deref(),
            Some(cert.sha256.as_str())
        );
        assert_eq!(cert.sha256.len(), 64);
        assert!(!format!("{cert:?}").contains("PRIVATE"));
    }

    #[test]
    fn pair_permissions_and_reuse() {
        let dir = tempfile::tempdir().unwrap();
        let (c, k, fp) = ensure_pair(dir.path(), "endpoint", vec!["h".into()]).unwrap();
        assert_eq!(
            fs::metadata(&k).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&c).unwrap().permissions().mode() & 0o777,
            0o644
        );
        let (_, _, again) = ensure_pair(dir.path(), "endpoint", vec!["h".into()]).unwrap();
        assert_eq!(fp, again);
    }

    /// Queda entre abrir o temporário do certificado (0644) e renomeá-lo deixa o arquivo para trás; o modo
    /// do `open` só vale na criação, e a chave gerada na volta herdaria o 0644 (e quem já o tivesse aberto).
    #[test]
    fn leftover_temp_file_does_not_loosen_the_key() {
        use std::io::Read;

        let dir = tempfile::tempdir().unwrap();
        let leftover = dir.path().join("endpoint.tmp");
        fs::write(&leftover, "").unwrap();
        fs::set_permissions(&leftover, fs::Permissions::from_mode(0o644)).unwrap();
        let mut early_reader = fs::File::open(&leftover).unwrap();
        let (_, k, _) = ensure_pair(dir.path(), "endpoint", vec!["h".into()]).unwrap();
        assert_eq!(
            fs::metadata(&k).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let mut seen = String::new();
        early_reader.read_to_string(&mut seen).unwrap();
        assert!(!seen.contains("PRIVATE"));
    }
}
