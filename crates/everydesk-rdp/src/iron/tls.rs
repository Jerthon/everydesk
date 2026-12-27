use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::client::Resumption;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{
    CryptoProvider, verify_tls12_signature, verify_tls13_signature,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{self, ClientConfig, DigitallySignedStruct, SignatureScheme};
use x509_cert::der::Decode as _;

use crate::{ConnectError, PeerCertificate};

pub(super) struct Presented {
    pub peer: PeerCertificate,
    /// Chave pública do certificado; o CredSSP a amarra ao canal (pubKeyAuth, MS-CSSP).
    pub server_public_key: Vec<u8>,
}

/// Completa o TLS sem decidir a confiança: a decisão é do núcleo do cliente, logo depois, e
/// antes de qualquer credencial trafegar. Assinaturas do handshake continuam verificadas, senão
/// um intermediário poderia exibir o certificado legítimo (e fixado) sem ter a chave privada.
pub(super) async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    host: &str,
) -> Result<(TlsStream<S>, Presented), ConnectError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(CapturingVerifier {
        provider: Arc::clone(&provider),
        captured: Mutex::new(None),
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ConnectError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&verifier) as Arc<dyn ServerCertVerifier>)
        .with_no_client_auth();
    // O CredSSP não admite retomada de sessão TLS (MS-CSSP 3.1.5).
    config.resumption = Resumption::disabled();

    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|e| ConnectError::Tls(e.to_string()))?;
    let stream = TlsConnector::from(Arc::new(config))
        .connect(server_name, stream)
        .await
        .map_err(tls_io_error)?;
    let captured = verifier
        .captured
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .ok_or_else(|| ConnectError::Tls("o servidor não apresentou certificado".to_owned()))?;
    Ok((stream, parse(captured)?))
}

fn tls_io_error(error: io::Error) -> ConnectError {
    match error.kind() {
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::UnexpectedEof
        | io::ErrorKind::BrokenPipe => ConnectError::Network(error.to_string()),
        _ => ConnectError::Tls(error.to_string()),
    }
}

struct Captured {
    end_entity: Vec<u8>,
    chain_trusted: bool,
    hostname_matches: bool,
}

fn parse(captured: Captured) -> Result<Presented, ConnectError> {
    let cert = x509_cert::Certificate::from_der(&captured.end_entity)
        .map_err(|e| ConnectError::Tls(format!("certificado ilegível: {e}")))?;
    let server_public_key = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| ConnectError::Tls("chave pública do certificado malformada".to_owned()))?
        .to_vec();
    let peer = crate::trust::describe(
        captured.end_entity,
        captured.chain_trusted,
        captured.hostname_matches,
    )
    .map_err(ConnectError::Tls)?;
    Ok(Presented {
        peer,
        server_public_key,
    })
}

#[derive(Debug)]
struct CapturingVerifier {
    provider: Arc<CryptoProvider>,
    captured: Mutex<Option<Captured>>,
}

impl std::fmt::Debug for Captured {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Captured")
            .field("chain_trusted", &self.chain_trusted)
            .field("hostname_matches", &self.hostname_matches)
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for CapturingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let (chain_trusted, hostname_matches) =
            crate::trust::assess_name(end_entity, intermediates, server_name);
        *self.captured.lock().unwrap_or_else(PoisonError::into_inner) = Some(Captured {
            end_entity: end_entity.as_ref().to_vec(),
            chain_trusted,
            hostname_matches,
        });
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
