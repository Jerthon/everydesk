//! Identidade TLS do endpoint: certificado e chave gravados pelo agente de sessão. A chave fica no
//! processo da sessão; a TLS da frente de rede assina o handshake por ele (T-196).

use std::fmt;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use ironrdp_server::tokio_rustls::TlsAcceptor;
use ironrdp_server::tokio_rustls::rustls::pki_types::pem::PemObject as _;
use ironrdp_server::tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use ironrdp_server::tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert};
use ironrdp_server::tokio_rustls::rustls::sign::{CertifiedKey, Signer, SigningKey};
use ironrdp_server::tokio_rustls::rustls::{
    Error as TlsError, ServerConfig, SignatureAlgorithm, SignatureScheme,
};
use sha2::{Digest as _, Sha256};
use x509_cert::der::Decode as _;

/// Os esquemas que a chave pode assinar, na preferência do rustls para cada tipo de chave.
const SCHEMES: [SignatureScheme; 9] = [
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ED25519,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

pub struct Identity {
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    signing_key: Arc<dyn SigningKey>,
    /// Chave pública do certificado: o CredSSP a amarra à TLS (`pubKeyAuth`), e só assim um
    /// intermediário com outro certificado não completa o NLA.
    pub public_key: Vec<u8>,
    /// SHA-256 do certificado, a mesma impressão que o cliente fixa.
    pub fingerprint: String,
}

impl Identity {
    pub fn load(cert_path: &Path, key_path: &Path) -> anyhow::Result<Self> {
        let mode = fs::metadata(key_path)
            .with_context(|| format!("chave TLS em {}", key_path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            bail!(
                "{} pode ser lida por outros usuários; exige permissão 0600",
                key_path.display()
            );
        }
        let certs = CertificateDer::pem_file_iter(cert_path)
            .with_context(|| format!("certificado em {}", cert_path.display()))?
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("certificado em {}", cert_path.display()))?;
        let first = certs
            .first()
            .context("arquivo de certificado sem certificado")?;
        let parsed =
            x509_cert::Certificate::from_der(first.as_ref()).context("certificado inválido")?;
        let public_key = parsed
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .as_bytes()
            .context("chave pública do certificado fora do formato esperado")?
            .to_owned();
        let fingerprint = hex::encode(Sha256::digest(first.as_ref()));
        let key = PrivateKeyDer::from_pem_file(key_path)
            .with_context(|| format!("chave TLS em {}", key_path.display()))?;
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
            .context("chave TLS de tipo sem suporte")?;
        Ok(Self {
            certs,
            key,
            signing_key,
            public_key,
            fingerprint,
        })
    }

    /// A cadeia do certificado, que a frente apresenta ao cliente.
    pub fn certs(&self) -> Vec<Vec<u8>> {
        self.certs.iter().map(|cert| cert.to_vec()).collect()
    }

    pub fn algorithm(&self) -> u8 {
        self.signing_key.algorithm().into()
    }

    pub fn schemes(&self) -> Vec<u16> {
        SCHEMES
            .into_iter()
            .filter(|scheme| self.signing_key.choose_scheme(&[*scheme]).is_some())
            .map(u16::from)
            .collect()
    }

    /// A assinatura do handshake da frente; `None` com esquema que a chave não tem.
    pub fn sign(&self, scheme: u16, message: &[u8]) -> Option<Vec<u8>> {
        self.signing_key
            .choose_scheme(&[SignatureScheme::from(scheme)])?
            .sign(message)
            .ok()
    }

    /// Sem `KeyLogFile`, ao contrário do auxiliar do IronRDP: a variável `SSLKEYLOGFILE` no ambiente
    /// não pode gravar os segredos da sessão em disco.
    pub fn acceptor(&self) -> anyhow::Result<TlsAcceptor> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(self.certs.clone(), self.key.clone_key())
            .context("certificado e chave não combinam")?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    }
}

/// Quem assina o handshake da frente: o processo da sessão, do outro lado do socket.
pub trait RemoteSigner: fmt::Debug + Send + Sync {
    fn sign(&self, scheme: u16, message: &[u8]) -> Option<Vec<u8>>;
}

/// A TLS da frente de rede: o certificado sem a chave, e cada assinatura pedida a `signer`.
pub fn remote_acceptor(
    certs: Vec<Vec<u8>>,
    algorithm: u8,
    schemes: &[u16],
    signer: Arc<dyn RemoteSigner>,
) -> anyhow::Result<TlsAcceptor> {
    let key = RemoteKey {
        algorithm: SignatureAlgorithm::from(algorithm),
        schemes: schemes.iter().copied().map(SignatureScheme::from).collect(),
        signer,
    };
    let certs = certs.into_iter().map(CertificateDer::from).collect();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(OneCert(Arc::new(CertifiedKey::new(
            certs,
            Arc::new(key),
        )))));
    Ok(TlsAcceptor::from(Arc::new(config)))
}

#[derive(Debug)]
struct OneCert(Arc<CertifiedKey>);

impl ResolvesServerCert for OneCert {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

#[derive(Debug)]
struct RemoteKey {
    algorithm: SignatureAlgorithm,
    schemes: Vec<SignatureScheme>,
    signer: Arc<dyn RemoteSigner>,
}

impl SigningKey for RemoteKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = *self
            .schemes
            .iter()
            .find(|scheme| offered.contains(scheme))?;
        Some(Box::new(RemoteSign {
            scheme,
            signer: Arc::clone(&self.signer),
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
}

#[derive(Debug)]
struct RemoteSign {
    scheme: SignatureScheme,
    signer: Arc<dyn RemoteSigner>,
}

impl Signer for RemoteSign {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, TlsError> {
        self.signer
            .sign(self.scheme.into(), message)
            .ok_or_else(|| {
                TlsError::General("assinatura recusada pelo processo da sessão".to_owned())
            })
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn write_pair(
        dir: &Path,
        key_mode: u32,
    ) -> (std::path::PathBuf, std::path::PathBuf, Vec<u8>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["host".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let cert_path = dir.join("rdpd.crt");
        let key_path = dir.join("rdpd.key");
        fs::write(&cert_path, cert.pem()).unwrap();
        fs::write(&key_path, key.serialize_pem()).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(key_mode)).unwrap();
        (cert_path, key_path, cert.der().to_vec())
    }

    #[test]
    fn loads_pair_with_public_key_and_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key, der) = write_pair(dir.path(), 0o600);
        let identity = Identity::load(&cert, &key).unwrap();
        assert_eq!(identity.fingerprint, hex::encode(Sha256::digest(&der)));
        // Ponto P-256 não comprimido: 0x04 seguido de X e Y.
        assert_eq!(identity.public_key.len(), 65);
        assert_eq!(identity.public_key[0], 0x04);
        identity.acceptor().unwrap();
    }

    /// A TLS da frente fecha o handshake sem a chave: a assinatura vem de quem tem a identidade, uma só,
    /// e o cliente a confere com o certificado, como confere a de qualquer servidor.
    #[tokio::test]
    async fn remote_key_signs_the_only_signature_of_the_handshake() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use ironrdp_server::tokio_rustls::TlsConnector;
        use ironrdp_server::tokio_rustls::rustls::pki_types::ServerName;
        use ironrdp_server::tokio_rustls::rustls::{ClientConfig, RootCertStore};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        struct Session(Identity, AtomicUsize);

        // A identidade, com a chave, não tem `Debug`.
        impl fmt::Debug for Session {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("Session")
            }
        }

        impl RemoteSigner for Session {
            fn sign(&self, scheme: u16, message: &[u8]) -> Option<Vec<u8>> {
                self.1.fetch_add(1, Ordering::Relaxed);
                self.0.sign(scheme, message)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let (cert, key, der) = write_pair(dir.path(), 0o600);
        let identity = Identity::load(&cert, &key).unwrap();
        let (certs, algorithm, schemes) =
            (identity.certs(), identity.algorithm(), identity.schemes());
        let session = Arc::new(Session(identity, AtomicUsize::new(0)));
        let acceptor =
            remote_acceptor(certs, algorithm, &schemes, Arc::clone(&session) as _).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(der)).unwrap();
        let client =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut stream = acceptor.accept(server_io).await.unwrap();
            stream.write_all(b"ok").await.unwrap();
            stream.flush().await.unwrap();
            stream
        });
        let mut stream = TlsConnector::from(Arc::new(client))
            .connect(ServerName::try_from("host").unwrap(), client_io)
            .await
            .unwrap();
        let mut answer = [0; 2];
        stream.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"ok");
        drop(server.await.unwrap());
        assert_eq!(session.1.load(Ordering::Relaxed), 1);
    }

    /// Sem a assinatura, o handshake não fecha.
    #[tokio::test]
    async fn refused_signature_fails_the_handshake() {
        #[derive(Debug)]
        struct Refusing;

        impl RemoteSigner for Refusing {
            fn sign(&self, _: u16, _: &[u8]) -> Option<Vec<u8>> {
                None
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let (cert, key, _) = write_pair(dir.path(), 0o600);
        let identity = Identity::load(&cert, &key).unwrap();
        let acceptor = remote_acceptor(
            identity.certs(),
            identity.algorithm(),
            &identity.schemes(),
            Arc::new(Refusing),
        )
        .unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client = tokio::spawn(async move {
            use ironrdp_server::tokio_rustls::TlsConnector;
            use ironrdp_server::tokio_rustls::rustls::pki_types::ServerName;
            use ironrdp_server::tokio_rustls::rustls::{ClientConfig, RootCertStore};

            let mut roots = RootCertStore::empty();
            roots
                .add(CertificateDer::from(identity.certs().remove(0)))
                .unwrap();
            let config = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            TlsConnector::from(Arc::new(config))
                .connect(ServerName::try_from("host").unwrap(), client_io)
                .await
                .is_err()
        });
        assert!(acceptor.accept(server_io).await.is_err());
        assert!(client.await.unwrap());
    }

    #[test]
    fn refuses_key_readable_by_others() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key, _) = write_pair(dir.path(), 0o644);
        assert!(Identity::load(&cert, &key).is_err());
    }
}
