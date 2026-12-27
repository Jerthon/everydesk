//! RD Gateway (MS-TSGU) pelo ironrdp-mstsgu: WebSocket e, se o gateway recusar, HTTP duplo; se ele derrubar o
//! transporte HTTP sem responder, ou não o publicar, RPC-over-HTTP. O certificado do gateway passa pela decisão
//! do núcleo antes de qualquer credencial: um handshake só para apresentá-lo e, depois, o túnel aceita apenas o
//! certificado aprovado.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use everydesk_core::ReasonCode;
use ironrdp_mstsgu::{GwClient, GwConnectTarget, GwConsentCallback, GwErrorKind, RpchStream};
use ironrdp_tls::{CertificateValidation, CertificateValidationCallback};
use tokio_util::either::Either;
use zeroize::Zeroize as _;

use super::{bare_host, open_tcp, tls, within};
use crate::cert::sha256_fingerprint;
use crate::{
    CertContext, CertTarget, CertVerdict, ConnectError, ConnectRequest, EngineCallbacks,
    GatewayRequest,
};

/// O túnel pelo transporte HTTP (WebSocket ou HTTP duplo) ou pelo RPC-over-HTTP.
pub(super) type Tunnel = Either<GwClient, RpchStream>;

pub(super) async fn open(
    req: &ConnectRequest,
    gateway: &GatewayRequest,
    cb: &dyn EngineCallbacks,
) -> Result<(Tunnel, SocketAddr), ConnectError> {
    let limit = req.connect_timeout;
    let gw_host = bare_host(&gateway.host);
    let tcp = within(limit, open_tcp(gw_host, gateway.port)).await?;
    // A conexão de apresentação fecha aqui: a decisão pode levar minutos e nada mais passa por ela.
    let (_, presented) = within(limit, tls::handshake(tcp, gw_host)).await?;
    let ctx = CertContext {
        target: CertTarget::Gateway,
        server_name: gateway.host.clone(),
        port: gateway.port,
    };
    if let CertVerdict::Reject(code) = cb.verify_certificate(&presented.peer, &ctx).await {
        return Err(ConnectError::CertificateRejected(code));
    }

    let target = GwConnectTarget {
        gw_endpoint: endpoint(gw_host, gateway.port),
        gw_user: gateway.credentials.identity.to_string(),
        gw_pass: gateway.credentials.password.as_str().to_owned(),
        smart_card: None,
        server: bare_host(&req.host).to_owned(),
    };
    // O ironrdp-mstsgu faz `assert!` sobre respostas do gateway: numa tarefa própria, o pânico vira erro em vez
    // de derrubar o supervisor da conexão.
    let task = tokio::spawn(tunnel(
        target,
        req.client_name.clone(),
        req.port,
        presented.peer.sha256,
    ));
    let _abort = AbortOnDrop(task.abort_handle());
    within(limit, async {
        task.await.unwrap_or_else(|_| {
            Err(ConnectError::Protocol(
                "o RD Gateway respondeu fora do protocolo".to_owned(),
            ))
        })
    })
    .await
}

async fn tunnel(
    mut target: GwConnectTarget,
    client_name: String,
    port: u16,
    approved_sha256: String,
) -> Result<(Tunnel, SocketAddr), ConnectError> {
    let other_certificate = Arc::new(AtomicBool::new(false));
    let approved = || {
        Some(only_approved(
            approved_sha256.clone(),
            Arc::clone(&other_certificate),
        ))
    };
    // Termo obrigatório exige alguém que o leia; o motor não aceita em nome da pessoa, como no FreeRDP.
    let decline: &mut GwConsentCallback<'_> = &mut |_| false;
    let http = GwClient::connect_with_port_and_optional_consent(
        &target,
        &client_name,
        port,
        CertificateValidation::Strict,
        approved(),
        Some(decline),
    )
    .await;
    let result = match http {
        Ok((client, addr)) => Ok((Either::Left(client), addr)),
        // Como o mstsc e o FreeRDP: há gateway (ou filtro na frente dele) que derruba o transporte HTTP sem
        // responder e atende pelo RPC-over-HTTP.
        Err(error) if http_transport_unavailable(error.kind()) => {
            let http_detail = error.report().to_string();
            tracing::warn!(erro = %http_detail, "RD Gateway sem o transporte HTTP; tentando RPC-over-HTTP");
            RpchStream::connect_with_port_certificate_validation_and_consent(
                &target,
                &client_name,
                port,
                CertificateValidation::Strict,
                approved(),
                false,
            )
            .await
            .map(|(stream, addr)| (Either::Right(stream), addr))
            .map_err(|error| {
                let detail = format!(
                    "transporte HTTP: {http_detail}; RPC-over-HTTP: {}",
                    error.report()
                );
                (error, detail)
            })
        }
        Err(error) => {
            let detail = error.report().to_string();
            Err((error, detail))
        }
    };
    // As cópias internas do túnel ficam até o fim da sessão, para a reautenticação que o gateway pode pedir.
    target.gw_pass.zeroize();
    result.map_err(|(error, detail)| {
        classify(
            error.kind(),
            detail,
            other_certificate.load(Ordering::Relaxed),
        )
    })
}

/// Conexão encerrada sem resposta, ou 404 em `/remoteDesktopGateway/`: o mesmo critério do FreeRDP para tentar o
/// RPC-over-HTTP. 401 e 403 são resposta do gateway e não mudam de transporte.
fn http_transport_unavailable(kind: &GwErrorKind) -> bool {
    matches!(
        kind,
        GwErrorKind::HttpTransportBroken | GwErrorKind::HttpStatus(404)
    )
}

/// O túnel abre várias conexões TLS (a do WebSocket, as duas do HTTP duplo, as do RPC-over-HTTP, as de
/// reautenticação); todas precisam apresentar o certificado que a pessoa ou a política aprovou na conexão de
/// apresentação.
fn only_approved(
    approved_sha256: String,
    other_certificate: Arc<AtomicBool>,
) -> CertificateValidationCallback {
    Arc::new(move |der: &[u8], _endpoint: &str, _reason: &str| {
        let same = sha256_fingerprint(der) == approved_sha256;
        if !same {
            other_certificate.store(true, Ordering::Relaxed);
        }
        same
    })
}

fn endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

const CONSENT_DECLINED: &str = "o gateway exige aceite de termo, que só a pessoa pode dar";

fn classify(kind: &GwErrorKind, detail: String, other_certificate: bool) -> ConnectError {
    if other_certificate {
        return ConnectError::CertificateRejected(ReasonCode::GwCertificate);
    }
    let gateway = |code| ConnectError::Gateway {
        code,
        detail: detail.clone(),
    };
    match kind {
        GwErrorKind::HttpStatus(401) => gateway(ReasonCode::GwAuthFailed),
        GwErrorKind::HttpStatus(403) => gateway(ReasonCode::GwPolicyDenied),
        GwErrorKind::HttpStatus(500..=599) => ConnectError::Network(detail),
        GwErrorKind::GatewayCode(code) => match gateway_code(*code) {
            GatewayCode::Auth => gateway(ReasonCode::GwAuthFailed),
            GatewayCode::Policy => gateway(ReasonCode::GwPolicyDenied),
            GatewayCode::Transient => ConnectError::Network(detail),
            GatewayCode::Other => ConnectError::Protocol(detail),
        },
        GwErrorKind::ConsentDeclined => ConnectError::Gateway {
            code: ReasonCode::GwPolicyDenied,
            detail: CONSENT_DECLINED.to_owned(),
        },
        GwErrorKind::UnsupportedExtendedAuthentication(_) => ConnectError::Unsupported(detail),
        GwErrorKind::Connect
        | GwErrorKind::PacketEof
        | GwErrorKind::HttpTransportBroken
        | GwErrorKind::Custom => ConnectError::Network(detail),
        _ => ConnectError::Protocol(detail),
    }
}

enum GatewayCode {
    Auth,
    Policy,
    Transient,
    Other,
}

/// HRESULTs do MS-TSGU 2.2.6, que o gateway manda também como `0x8007xxxx`.
fn gateway_code(code: u32) -> GatewayCode {
    const SEC_E_LOGON_DENIED: u32 = 0x8009_030C;
    let code = if code & 0xFFFF_0000 == 0x8007_0000 {
        code & 0xFFFF
    } else {
        code
    };
    match code {
        // E_PROXY_REAUTH_AUTHN_FAILED
        SEC_E_LOGON_DENIED | 0x59FA => GatewayCode::Auth,
        // ERROR_ACCESS_DENIED, RAP, NAP, quarentena, cookie recusado e as falhas de política na reautenticação.
        0x0005 | 0x59DA | 0x59DB | 0x59ED | 0x59F8 | 0x59FB | 0x59FC | 0x5A00 => {
            GatewayCode::Policy
        }
        // O gateway não alcançou o host, ou está no limite de conexões.
        0x59DD | 0x59E6 => GatewayCode::Transient,
        _ => GatewayCode::Other,
    }
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classified(kind: GwErrorKind) -> ConnectError {
        classify(&kind, "detalhe".to_owned(), false)
    }

    #[test]
    fn http_status_separates_credential_policy_and_outage() {
        assert!(matches!(
            classified(GwErrorKind::HttpStatus(401)),
            ConnectError::Gateway {
                code: ReasonCode::GwAuthFailed,
                ..
            }
        ));
        assert!(matches!(
            classified(GwErrorKind::HttpStatus(403)),
            ConnectError::Gateway {
                code: ReasonCode::GwPolicyDenied,
                ..
            }
        ));
        assert!(classified(GwErrorKind::HttpStatus(503)).is_retryable());
        assert!(matches!(
            classified(GwErrorKind::HttpStatus(404)),
            ConnectError::Protocol(_)
        ));
    }

    #[test]
    fn gateway_codes_with_and_without_the_win32_facility() {
        for code in [
            0x0000_59DA,
            0x8007_59DA,
            0x8007_59DB,
            0x0000_59F8,
            0x0000_0005,
        ] {
            assert!(
                matches!(
                    classified(GwErrorKind::GatewayCode(code)),
                    ConnectError::Gateway {
                        code: ReasonCode::GwPolicyDenied,
                        ..
                    }
                ),
                "{code:#x}"
            );
        }
        assert!(matches!(
            classified(GwErrorKind::GatewayCode(0x8009_030C)),
            ConnectError::Gateway {
                code: ReasonCode::GwAuthFailed,
                ..
            }
        ));
        assert!(classified(GwErrorKind::GatewayCode(0x8007_59DD)).is_retryable());
        assert!(matches!(
            classified(GwErrorKind::GatewayCode(0x0000_59E9)),
            ConnectError::Protocol(_)
        ));
    }

    #[test]
    fn mandatory_consent_is_declined_as_policy() {
        let ConnectError::Gateway { code, detail } = classified(GwErrorKind::ConsentDeclined)
        else {
            panic!("consentimento recusado deve ser erro de gateway");
        };
        assert_eq!(code, ReasonCode::GwPolicyDenied);
        assert_eq!(detail, CONSENT_DECLINED);
    }

    #[test]
    fn another_certificate_wins_over_the_transport_error() {
        assert_eq!(
            classify(&GwErrorKind::Custom, "tls connect".to_owned(), true),
            ConnectError::CertificateRejected(ReasonCode::GwCertificate)
        );
        assert!(classified(GwErrorKind::Custom).is_retryable());
    }

    #[test]
    fn tunnel_accepts_only_the_approved_certificate() {
        let other = Arc::new(AtomicBool::new(false));
        let check = only_approved(sha256_fingerprint(b"aprovado"), Arc::clone(&other));
        assert!(check(b"aprovado", "gw.example:443", "UnknownIssuer"));
        assert!(!other.load(Ordering::Relaxed));
        assert!(!check(b"outro", "gw.example:443", "UnknownIssuer"));
        assert!(other.load(Ordering::Relaxed));
    }

    #[test]
    fn only_a_silent_or_missing_http_transport_falls_back_to_rpc() {
        assert!(http_transport_unavailable(
            &GwErrorKind::HttpTransportBroken
        ));
        assert!(http_transport_unavailable(&GwErrorKind::HttpStatus(404)));
        for kind in [
            GwErrorKind::HttpStatus(401),
            GwErrorKind::HttpStatus(403),
            GwErrorKind::HttpStatus(503),
            GwErrorKind::ConsentDeclined,
            GwErrorKind::Custom,
            GwErrorKind::GatewayCode(0x8009_030C),
        ] {
            assert!(!http_transport_unavailable(&kind), "{kind}");
        }
        assert!(classified(GwErrorKind::HttpTransportBroken).is_retryable());
    }

    #[test]
    fn ipv6_endpoint_goes_in_brackets() {
        assert_eq!(endpoint("gw.example", 443), "gw.example:443");
        assert_eq!(endpoint("2001:db8::1", 8443), "[2001:db8::1]:8443");
    }
}
