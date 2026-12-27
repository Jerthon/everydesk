use everydesk_core::ReasonCode;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConnectError {
    #[error("falha ao resolver o nome do host: {0}")]
    Resolve(String),
    #[error("falha de rede: {0}")]
    Network(String),
    #[error("tempo esgotado")]
    Timeout,
    #[error("falha no TLS: {0}")]
    Tls(String),
    #[error("certificado recusado ({0})")]
    CertificateRejected(ReasonCode),
    #[error("{0}")]
    Auth(ReasonCode),
    #[error("{code}: {detail}")]
    Gateway { code: ReasonCode, detail: String },
    #[error("negociação recusada pelo servidor: {0}")]
    Negotiation(String),
    #[error("erro de protocolo: {0}")]
    Protocol(String),
    #[error("não suportado por este motor: {0}")]
    Unsupported(String),
    #[error("cancelado")]
    Cancelled,
}

impl ConnectError {
    pub const fn reason_code(&self) -> Option<ReasonCode> {
        match self {
            Self::CertificateRejected(code) | Self::Auth(code) => Some(*code),
            Self::Gateway { code, .. } => Some(*code),
            _ => None,
        }
    }

    /// Tentar de novo só faz sentido quando a causa pode ser passageira; credencial ou
    /// certificado recusados exigem ação da pessoa.
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::Resolve(_) | Self::Network(_) | Self::Timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_and_cert_errors_are_final() {
        assert!(!ConnectError::Auth(ReasonCode::AuthFailed).is_retryable());
        assert!(!ConnectError::CertificateRejected(ReasonCode::CertPinMismatch).is_retryable());
        assert!(ConnectError::Network("reset".into()).is_retryable());
        assert_eq!(
            ConnectError::Gateway {
                code: ReasonCode::GwPolicyDenied,
                detail: String::new()
            }
            .reason_code(),
            Some(ReasonCode::GwPolicyDenied)
        );
    }
}
