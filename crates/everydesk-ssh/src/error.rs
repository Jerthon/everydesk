use everydesk_core::ReasonCode;

use crate::hostkey::HostKeyInfo;
use crate::profile::StoreError;

/// Falhas do SSH com o código `ED-*` correspondente; nenhuma variante carrega segredo.
#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("perfil SSH: {0}")]
    Profile(#[from] StoreError),
    #[error("não foi possível resolver o nome do host: {0}")]
    Resolve(String),
    #[error("host inalcançável: {0}")]
    Network(String),
    #[error("tempo esgotado na conexão SSH")]
    Timeout,
    #[error("chave do host recusada ({})", .code.code())]
    HostKey {
        code: ReasonCode,
        /// A UI mostra a impressão para conferência fora de banda.
        presented: Option<Box<HostKeyInfo>>,
    },
    #[error("o servidor recusou a autenticação")]
    AuthRejected,
    #[error("chave privada inválida ou ausente no cofre")]
    InvalidKey,
    #[error("cofre indisponível: {0}")]
    Vault(String),
    #[error("bloqueado pela política ({})", .0.code())]
    Policy(ReasonCode),
    #[error("protocolo SSH: {0}")]
    Protocol(String),
    #[error("SFTP: {0}")]
    Sftp(String),
    #[error("arquivo local: {0}")]
    LocalIo(String),
    #[error("operação cancelada")]
    Cancelled,
}

impl SshError {
    pub fn code(&self) -> ReasonCode {
        match self {
            Self::Profile(_) => ReasonCode::ProfileInvalid,
            Self::Resolve(_) => ReasonCode::NameResolution,
            Self::Network(_) => ReasonCode::NetUnreachable,
            Self::Timeout => ReasonCode::NetTimeout,
            Self::HostKey { code, .. } | Self::Policy(code) => *code,
            Self::AuthRejected => ReasonCode::SshAuthFailed,
            Self::InvalidKey => ReasonCode::SshKeyInvalid,
            Self::Vault(_) => ReasonCode::VaultUnavailable,
            Self::Protocol(_) | Self::Sftp(_) => ReasonCode::Protocol,
            Self::LocalIo(_) => ReasonCode::SftpLocalIo,
            Self::Cancelled => ReasonCode::Cancelled,
        }
    }
}

impl From<russh::Error> for SshError {
    fn from(error: russh::Error) -> Self {
        match error {
            russh::Error::IO(e) => Self::Network(e.to_string()),
            russh::Error::ConnectionTimeout | russh::Error::KeepaliveTimeout => Self::Timeout,
            other => Self::Protocol(other.to_string()),
        }
    }
}

impl From<russh_sftp::client::error::Error> for SshError {
    fn from(error: russh_sftp::client::error::Error) -> Self {
        Self::Sftp(error.to_string())
    }
}
