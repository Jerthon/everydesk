//! Tradução dos códigos de erro do FreeRDP para [`ConnectError`] e [`DisconnectReason`]. Funções
//! puras sobre os números, para que a classificação seja testada sem rede.

use everydesk_core::ReasonCode;
use freerdp_sys as sys;

use super::session::Abort;
use crate::{ConnectError, DisconnectReason};

/// Classes de `MAKE_FREERDP_ERROR` (error.h): base, error info do servidor e conexão.
const CLASS_ERRINFO: u32 = 1;
const CLASS_CONNECT: u32 = 2;

pub(super) struct Failure {
    pub last_error: u32,
    pub error_info: u32,
    pub name: String,
    pub via_gateway: bool,
    pub gateway_passed: bool,
    pub host_tls_done: bool,
    pub post_connected: bool,
    pub cert_rejected: Option<ReasonCode>,
    pub gateway_declined: bool,
    pub abort: Option<Abort>,
}

/// # Safety
/// `ctx` é um contexto vivo, lido na thread dona.
pub(super) unsafe fn read(ctx: *mut sys::rdpContext) -> (u32, u32, String) {
    // SAFETY: garantido pelo chamador; o nome do erro é string estática do FreeRDP.
    unsafe {
        let last_error = sys::freerdp_get_last_error(ctx);
        let error_info = sys::freerdp_error_info((*ctx).instance);
        let name = super::cstr_lossy(sys::freerdp_get_last_error_name(last_error));
        (last_error, error_info, name)
    }
}

const fn split(code: u32) -> (u32, u32) {
    (code >> 16, code & 0xFFFF)
}

pub(super) fn connect_error(f: &Failure) -> ConnectError {
    if let Some(code) = f.cert_rejected {
        return ConnectError::CertificateRejected(code);
    }
    match f.abort {
        Some(Abort::Timeout) => return ConnectError::Timeout,
        Some(Abort::Cancelled) => return ConnectError::Cancelled,
        None => {}
    }
    if f.gateway_declined {
        return ConnectError::Gateway {
            code: ReasonCode::GwPolicyDenied,
            detail: "o gateway exige aceite de termo, que só a pessoa pode dar".to_owned(),
        };
    }
    let in_gateway = f.via_gateway && !f.gateway_passed;
    let gateway = |code: ReasonCode| ConnectError::Gateway {
        code,
        detail: f.name.clone(),
    };
    let (class, kind) = split(f.last_error);
    if class == CLASS_CONNECT {
        match kind {
            sys::ERRCONNECT_DNS_ERROR | sys::ERRCONNECT_DNS_NAME_NOT_FOUND => {
                return ConnectError::Resolve(f.name.clone());
            }
            sys::ERRCONNECT_CONNECT_CANCELLED => return ConnectError::Cancelled,
            sys::ERRCONNECT_ACTIVATION_TIMEOUT => return ConnectError::Timeout,
            sys::ERRCONNECT_AUTHENTICATION_FAILED
            | sys::ERRCONNECT_LOGON_FAILURE
            | sys::ERRCONNECT_WRONG_PASSWORD
            | sys::ERRCONNECT_NO_OR_MISSING_CREDENTIALS => {
                return if in_gateway {
                    gateway(ReasonCode::GwAuthFailed)
                } else {
                    ConnectError::Auth(ReasonCode::AuthFailed)
                };
            }
            // O Windows sem o direito de logon remoto para a conta, e o servidor próprio com a senha da conta
            // ainda não confirmada.
            sys::ERRCONNECT_LOGON_TYPE_NOT_GRANTED if !in_gateway => {
                return ConnectError::Auth(ReasonCode::AuthRemoteLogonNotGranted);
            }
            sys::ERRCONNECT_ACCOUNT_DISABLED
            | sys::ERRCONNECT_ACCOUNT_RESTRICTION
            | sys::ERRCONNECT_ACCOUNT_LOCKED_OUT
            | sys::ERRCONNECT_ACCOUNT_EXPIRED
            | sys::ERRCONNECT_PASSWORD_EXPIRED
            | sys::ERRCONNECT_PASSWORD_CERTAINLY_EXPIRED
            | sys::ERRCONNECT_PASSWORD_MUST_CHANGE
            | sys::ERRCONNECT_LOGON_TYPE_NOT_GRANTED
            | sys::ERRCONNECT_INSUFFICIENT_PRIVILEGES
            | sys::ERRCONNECT_ACCESS_DENIED
            | sys::ERRCONNECT_CLIENT_REVOKED => {
                return if in_gateway {
                    gateway(ReasonCode::GwPolicyDenied)
                } else {
                    ConnectError::Auth(ReasonCode::AuthAccountRestricted)
                };
            }
            sys::ERRCONNECT_SECURITY_NEGO_CONNECT_FAILED
            | sys::ERRCONNECT_HYBRID_REQUIRED_BY_SERVER => {
                return ConnectError::Negotiation(
                    "o servidor não aceitou NLA; o cliente não rebaixa a segurança".to_owned(),
                );
            }
            sys::ERRCONNECT_NTLM_BLOCKED => {
                return ConnectError::Negotiation(
                    "o servidor bloqueia NTLM e exige Kerberos".to_owned(),
                );
            }
            sys::ERRCONNECT_TLS_CONNECT_FAILED => {
                return if in_gateway {
                    gateway(ReasonCode::GwCertificate)
                } else {
                    ConnectError::Tls(f.name.clone())
                };
            }
            sys::ERRCONNECT_KDC_UNREACHABLE | sys::ERRCONNECT_TARGET_BOOTING => {
                return ConnectError::Network(f.name.clone());
            }
            _ => {}
        }
    }
    let server_info = if class == CLASS_ERRINFO {
        Some(kind)
    } else {
        (f.error_info != 0 && f.error_info != sys::ERRINFO_NONE).then_some(f.error_info)
    };
    if let Some(info) = server_info {
        return match info {
            sys::ERRINFO_SERVER_DENIED_CONNECTION
            | sys::ERRINFO_SERVER_INSUFFICIENT_PRIVILEGES
            | sys::ERRINFO_SERVER_FRESH_CREDENTIALS_REQUIRED => {
                ConnectError::Auth(ReasonCode::AuthAccountRestricted)
            }
            _ => ConnectError::Protocol(f.name.clone()),
        };
    }
    let transport_failure = f.last_error == 0
        || (class == CLASS_CONNECT
            && matches!(
                kind,
                sys::ERRCONNECT_CONNECT_FAILED
                    | sys::ERRCONNECT_CONNECT_TRANSPORT_FAILED
                    | sys::ERRCONNECT_CONNECT_UNDEFINED
            ));
    if transport_failure {
        // Servidores costumam derrubar o socket ao recusar a senha no NLA; tratar isso como
        // queda de rede faria a reconexão insistir numa credencial errada.
        if f.host_tls_done && !f.post_connected {
            return ConnectError::Auth(ReasonCode::AuthFailed);
        }
        return if in_gateway && f.gateway_passed {
            gateway(ReasonCode::GwAuthFailed)
        } else {
            ConnectError::Network(if f.name.is_empty() {
                "conexão recusada ou interrompida".to_owned()
            } else {
                f.name.clone()
            })
        };
    }
    ConnectError::Protocol(f.name.clone())
}

/// `error_info` vem do Set Error Info PDU do servidor; zero ou `ERRINFO_NONE` é ausência.
pub(super) fn disconnect_reason(last_error: u32, error_info: u32, name: &str) -> DisconnectReason {
    let (class, kind) = split(last_error);
    let server_said = if error_info != 0 && error_info != sys::ERRINFO_NONE {
        Some((error_info, format!("error info 0x{error_info:08X}")))
    } else {
        (class == CLASS_ERRINFO && kind != 0).then(|| (kind, name.to_owned()))
    };
    if let Some((info, detail)) = server_said {
        return if info == sys::ERRINFO_SERVER_DENIED_CONNECTION {
            DisconnectReason::ServerDenied { detail }
        } else {
            DisconnectReason::ServerRequested { detail }
        };
    }
    let transport = last_error == 0
        || (class == CLASS_CONNECT
            && matches!(
                kind,
                sys::ERRCONNECT_CONNECT_TRANSPORT_FAILED | sys::ERRCONNECT_CONNECT_FAILED
            ));
    if transport {
        DisconnectReason::NetworkLost {
            detail: if name.is_empty() {
                "transporte encerrado".to_owned()
            } else {
                name.to_owned()
            },
        }
    } else {
        DisconnectReason::ProtocolError {
            detail: name.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(last_error: u32) -> Failure {
        Failure {
            last_error,
            error_info: 0,
            name: "ERRCONNECT_X".to_owned(),
            via_gateway: false,
            gateway_passed: false,
            host_tls_done: false,
            post_connected: false,
            cert_rejected: None,
            gateway_declined: false,
            abort: None,
        }
    }

    #[test]
    fn credential_errors_are_final_auth_failures() {
        let err = connect_error(&failure(sys::FREERDP_ERROR_CONNECT_WRONG_PASSWORD));
        assert_eq!(err, ConnectError::Auth(ReasonCode::AuthFailed));
        assert!(!err.is_retryable());
        let locked = connect_error(&failure(sys::FREERDP_ERROR_CONNECT_ACCOUNT_LOCKED_OUT));
        assert_eq!(
            locked,
            ConnectError::Auth(ReasonCode::AuthAccountRestricted)
        );
    }

    /// Conta sem direito de logon remoto (no servidor próprio, senha da conta ainda não confirmada): o
    /// motivo é outro que o da senha errada, e no gateway continua sendo a política dele.
    #[test]
    fn logon_type_not_granted_is_not_a_wrong_password() {
        let err = connect_error(&failure(sys::FREERDP_ERROR_CONNECT_LOGON_TYPE_NOT_GRANTED));
        assert_eq!(
            err,
            ConnectError::Auth(ReasonCode::AuthRemoteLogonNotGranted)
        );
        assert!(!err.is_retryable());
        let mut f = failure(sys::FREERDP_ERROR_CONNECT_LOGON_TYPE_NOT_GRANTED);
        f.via_gateway = true;
        assert!(matches!(
            connect_error(&f),
            ConnectError::Gateway {
                code: ReasonCode::GwPolicyDenied,
                ..
            }
        ));
    }

    #[test]
    fn negotiation_refusal_never_downgrades() {
        let err = connect_error(&failure(sys::FREERDP_ERROR_SECURITY_NEGO_CONNECT_FAILED));
        assert!(matches!(err, ConnectError::Negotiation(_)));
    }

    #[test]
    fn certificate_rejection_wins_over_tls_error() {
        let mut f = failure(sys::FREERDP_ERROR_TLS_CONNECT_FAILED);
        f.cert_rejected = Some(ReasonCode::CertPinMismatch);
        assert_eq!(
            connect_error(&f),
            ConnectError::CertificateRejected(ReasonCode::CertPinMismatch)
        );
    }

    #[test]
    fn gateway_phase_errors_name_the_gateway() {
        let mut f = failure(sys::FREERDP_ERROR_AUTHENTICATION_FAILED);
        f.via_gateway = true;
        assert!(matches!(
            connect_error(&f),
            ConnectError::Gateway {
                code: ReasonCode::GwAuthFailed,
                ..
            }
        ));
        f.gateway_passed = true;
        assert_eq!(
            connect_error(&f),
            ConnectError::Auth(ReasonCode::AuthFailed)
        );
        let mut declined = failure(0);
        declined.gateway_declined = true;
        assert!(matches!(
            connect_error(&declined),
            ConnectError::Gateway {
                code: ReasonCode::GwPolicyDenied,
                ..
            }
        ));
    }

    #[test]
    fn transport_loss_during_nla_is_auth_and_before_tls_is_network() {
        let mut f = failure(sys::FREERDP_ERROR_CONNECT_TRANSPORT_FAILED);
        assert!(matches!(connect_error(&f), ConnectError::Network(_)));
        f.host_tls_done = true;
        assert_eq!(
            connect_error(&f),
            ConnectError::Auth(ReasonCode::AuthFailed)
        );
        f.post_connected = true;
        assert!(matches!(connect_error(&f), ConnectError::Network(_)));
    }

    #[test]
    fn aborts_map_to_timeout_or_cancel() {
        let mut f = failure(sys::FREERDP_ERROR_CONNECT_CANCELLED);
        f.abort = Some(Abort::Timeout);
        assert_eq!(connect_error(&f), ConnectError::Timeout);
        f.abort = Some(Abort::Cancelled);
        assert_eq!(connect_error(&f), ConnectError::Cancelled);
        assert_eq!(
            connect_error(&failure(sys::FREERDP_ERROR_DNS_NAME_NOT_FOUND)),
            ConnectError::Resolve("ERRCONNECT_X".to_owned())
        );
    }

    #[test]
    fn disconnect_reasons() {
        assert!(matches!(
            disconnect_reason(0, sys::ERRINFO_LOGOFF_BY_USER, ""),
            DisconnectReason::ServerRequested { .. }
        ));
        assert!(
            disconnect_reason(sys::FREERDP_ERROR_CONNECT_TRANSPORT_FAILED, 0, "x").is_recoverable()
        );
        assert!(disconnect_reason(0, sys::ERRINFO_NONE, "").is_recoverable());
        assert!(matches!(
            disconnect_reason(sys::FREERDP_ERROR_RPC_INITIATED_DISCONNECT, 0, "rpc"),
            DisconnectReason::ServerRequested { .. }
        ));
        for (last_error, error_info) in [
            (0, sys::ERRINFO_SERVER_DENIED_CONNECTION),
            (sys::FREERDP_ERROR_SERVER_DENIED_CONNECTION, 0),
        ] {
            assert!(matches!(
                disconnect_reason(last_error, error_info, "denied"),
                DisconnectReason::ServerDenied { .. }
            ));
        }
    }
}
