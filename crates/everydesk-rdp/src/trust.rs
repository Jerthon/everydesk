//! O que o certificado do servidor comprova (cadeia até as raízes do sistema e nome), comum aos
//! motores reais. Quem decide aceitar, fixar ou recusar é o núcleo do cliente; aqui
//! nada é aceito nem recusado.

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::sync::OnceLock;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use rustls::RootCertStore;
use rustls::client::verify_server_name;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use rustls::{
    client::verify_server_cert_signed_by_trust_anchor, crypto::WebPkiSupportedAlgorithms,
};
use x509_cert::der::Decode as _;

use crate::{PeerCertificate, sha256_fingerprint};

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) fn system_roots() -> Option<&'static RootCertStore> {
    static ROOTS: OnceLock<Option<RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut store = RootCertStore::empty();
            store.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            (!store.is_empty()).then_some(store)
        })
        .as_ref()
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn algorithms() -> &'static WebPkiSupportedAlgorithms {
    static ALGS: OnceLock<WebPkiSupportedAlgorithms> = OnceLock::new();
    ALGS.get_or_init(|| rustls::crypto::ring::default_provider().signature_verification_algorithms)
}

/// `(cadeia confiável, nome confere)` para o certificado final e os intermediários recebidos.
#[cfg_attr(not(feature = "freerdp"), allow(dead_code))]
pub(crate) fn assess(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    host: &str,
) -> (bool, bool) {
    let name = ServerName::try_from(host.to_owned()).ok();
    assess_inner(end_entity, intermediates, name.as_ref())
}

#[cfg_attr(not(feature = "ironrdp"), allow(dead_code))]
pub(crate) fn assess_name(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    name: &ServerName<'_>,
) -> (bool, bool) {
    assess_inner(end_entity, intermediates, Some(name))
}

fn assess_inner(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    name: Option<&ServerName<'_>>,
) -> (bool, bool) {
    let Ok(parsed) = ParsedCertificate::try_from(end_entity) else {
        return (false, false);
    };
    let trusted = chain_trusted(&parsed, end_entity, intermediates, name);
    let name_ok = name.is_some_and(|n| verify_server_name(&parsed, n).is_ok());
    (trusted, name_ok)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn chain_trusted(
    parsed: &ParsedCertificate<'_>,
    _end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    _name: Option<&ServerName<'_>>,
) -> bool {
    system_roots().is_some_and(|roots| {
        verify_server_cert_signed_by_trust_anchor(
            parsed,
            roots,
            intermediates,
            UnixTime::now(),
            algorithms().all,
        )
        .is_ok()
    })
}

/// No Android e no iOS o SO confere a cadeia e o nome juntos; nome errado com a cadeia aceita ainda
/// conta como cadeia confiável, e o nome segue avaliado à parte. Sem nome legível não há consulta.
#[cfg(any(target_os = "android", target_os = "ios"))]
fn chain_trusted(
    _parsed: &ParsedCertificate<'_>,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    name: Option<&ServerName<'_>>,
) -> bool {
    use rustls::client::danger::ServerCertVerifier as _;
    use rustls::{CertificateError, Error};

    let Some(name) = name else {
        return false;
    };
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let Ok(verifier) = rustls_platform_verifier::Verifier::new(provider) else {
        return false;
    };
    match verifier.verify_server_cert(end_entity, intermediates, name, &[], UnixTime::now()) {
        Ok(_) => true,
        Err(Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        )) => true,
        Err(_) => false,
    }
}

/// Campos exibidos ao usuário e usados na decisão; o DER segue junto para fixação.
pub(crate) fn describe(
    der: Vec<u8>,
    chain_trusted: bool,
    hostname_matches: bool,
) -> Result<PeerCertificate, String> {
    let cert =
        x509_cert::Certificate::from_der(&der).map_err(|e| format!("certificado ilegível: {e}"))?;
    let tbs = &cert.tbs_certificate;
    let unix = |t: &x509_cert::time::Time| i64::try_from(t.to_unix_duration().as_secs()).ok();
    Ok(PeerCertificate {
        sha256: sha256_fingerprint(&der),
        subject: tbs.subject.to_string(),
        issuer: tbs.issuer.to_string(),
        not_before_unix: unix(&tbs.validity.not_before),
        not_after_unix: unix(&tbs.validity.not_after),
        chain_trusted,
        hostname_matches,
        der,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn self_signed(name: &str) -> Vec<u8> {
        let key = rcgen::KeyPair::generate().unwrap();
        rcgen::CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .der()
            .to_vec()
    }

    #[test]
    fn self_signed_is_untrusted_but_name_checked() {
        let der = self_signed("rdp.example");
        let cert = CertificateDer::from(der.clone());
        assert_eq!(assess(&cert, &[], "rdp.example"), (false, true));
        assert_eq!(assess(&cert, &[], "outro.example"), (false, false));
        let peer = describe(der.clone(), false, true).unwrap();
        assert_eq!(peer.sha256, sha256_fingerprint(&der));
        assert!(peer.not_after_unix > peer.not_before_unix);
    }

    #[test]
    fn garbage_is_never_trusted() {
        let cert = CertificateDer::from(vec![1, 2, 3]);
        assert_eq!(assess(&cert, &[], "rdp.example"), (false, false));
        assert!(describe(vec![1, 2, 3], false, false).is_err());
    }
}
