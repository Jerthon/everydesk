//! Atualização assinada e canal da matriz de homologação (T-411).
//!
//! Regra comum aos dois caminhos: nada é interpretado antes de a assinatura minisign ser verificada,
//! e nada é instalado sem bater tamanho e SHA-256 declarados no documento assinado.

#[cfg(feature = "net")]
pub mod fetch;
pub mod installer;
pub mod keys;
pub mod manifest;
#[cfg(unix)]
pub mod matrix_channel;
pub mod updater;

use everydesk_core::matrix::MatrixError;
use everydesk_core::reason::ReasonCode;

pub use keys::ReleaseKeys;
pub use manifest::{Artifact, ArtifactKind, Decision, Expectation, Manifest};

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("nenhuma chave de release confiável configurada")]
    NoTrustedKey,
    #[error("chave pública inválida: {0}")]
    InvalidKey(String),
    #[error("assinatura inválida ou de chave não confiável")]
    InvalidSignature,
    #[error("manifesto malformado: {0}")]
    Malformed(String),
    #[error("manifesto inválido: {0}")]
    Invalid(String),
    #[error("manifesto de outro produto ou canal: {0}")]
    WrongTarget(String),
    #[error("manifesto expirado em {0}")]
    Expired(String),
    #[error("documento mais antigo que o último aceito (possível replay)")]
    Stale,
    #[error("downgrade de {current} para {offered} recusado: não há diretiva de rollback assinada")]
    Downgrade { current: String, offered: String },
    #[error("nenhum artefato para a plataforma {0}")]
    NoArtifact(String),
    #[error("URL recusada: {0}")]
    Url(String),
    #[error("falha de rede: {0}")]
    Network(String),
    #[error("resposta HTTP {0}")]
    Http(u16),
    #[error("conteúdo maior que o limite de {0} bytes")]
    TooLarge(u64),
    #[error("tamanho ou SHA-256 do artefato não confere com o manifesto")]
    Integrity,
    #[error("instalação falhou: {0}")]
    Install(String),
    #[error("versão instalada ({found}) diferente da esperada ({expected}) após a atualização")]
    PostCheck { expected: String, found: String },
    #[error("nada para reverter")]
    NothingToRollback,
    #[error("neste sistema a atualização vem do gerenciador de pacotes (dnf/apt)")]
    ManagedByPackageManager,
    #[error("matriz recusada: {0}")]
    Matrix(#[from] MatrixError),
    #[error("assinatura da matriz sem série (comentário confiável `serial=N`)")]
    NoSerial,
    #[error("E/S: {0}")]
    Io(#[from] std::io::Error),
}

impl UpdateError {
    /// Código `ED-*` para mensagens ao usuário e auditoria; erros de E/S e rede não têm código próprio.
    pub fn reason(&self) -> Option<ReasonCode> {
        match self {
            Self::NoTrustedKey | Self::InvalidKey(_) | Self::InvalidSignature => {
                Some(ReasonCode::UpdSignatureInvalid)
            }
            Self::Downgrade { .. } => Some(ReasonCode::UpdDowngradeRefused),
            Self::Integrity | Self::TooLarge(_) => Some(ReasonCode::UpdIntegrity),
            Self::Expired(_) | Self::Stale => Some(ReasonCode::UpdStale),
            Self::Install(_) | Self::PostCheck { .. } => Some(ReasonCode::UpdInstallFailed),
            Self::Matrix(e) => Some(e.reason()),
            Self::NoSerial => Some(ReasonCode::MatrixInvalid),
            _ => None,
        }
    }
}

/// HTTPS obrigatório; HTTP só em loopback, para testes e espelhos locais de laboratório.
pub fn validate_url(raw: &str) -> Result<url::Url, UpdateError> {
    let parsed = url::Url::parse(raw.trim()).map_err(|e| UpdateError::Url(e.to_string()))?;
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback(&parsed) => {}
        other => {
            return Err(UpdateError::Url(format!(
                "esquema {other} não permitido (use HTTPS)"
            )));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        // Credencial na URL acabaria em log e em cabeçalho de redirecionamento.
        return Err(UpdateError::Url("credenciais embutidas na URL".to_owned()));
    }
    Ok(parsed)
}

fn is_loopback(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Grava com permissão restrita e troca por rename: leitor concorrente nunca vê arquivo pela metade.
#[cfg(unix)]
pub(crate) fn write_atomic(path: &std::path::Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = tmp_path(path);
    {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    sync_parent(path)
}

#[cfg(not(unix))]
pub(crate) fn write_atomic(path: &std::path::Path, data: &[u8], _mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = tmp_path(path);
    {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

fn tmp_path(path: &std::path::Path) -> std::path::PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    path.with_file_name(format!(".{name}.tmp"))
}

/// Sem fsync do diretório, o rename pode não sobreviver a uma queda de energia.
#[cfg(unix)]
pub(crate) fn sync_parent(path: &std::path::Path) -> std::io::Result<()> {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => std::fs::File::open(dir)?.sync_all(),
        _ => Ok(()),
    }
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(data))
}

pub(crate) fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_policy() {
        assert!(validate_url("https://updates.example/stable/manifest.json").is_ok());
        assert!(validate_url("http://127.0.0.1:8080/m.json").is_ok());
        assert!(validate_url("http://[::1]:8080/m.json").is_ok());
        assert!(validate_url("http://localhost/m.json").is_ok());
        assert!(validate_url("http://updates.example/m.json").is_err());
        assert!(validate_url("ftp://updates.example/m.json").is_err());
        assert!(validate_url("https://user:senha@updates.example/m.json").is_err());
        assert!(validate_url("file:///etc/passwd").is_err());
    }
}
