//! mTLS de verdade em loopback: cliente pareado entra, não pareado não completa o handshake.

use std::sync::Mutex;

use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::ServerName;

use super::*;

#[derive(Default)]
struct FakeAgent {
    shares: Mutex<Vec<(String, String, u32)>>,
}

#[async_trait]
impl AgentApi for FakeAgent {
    async fn lan_status(&self) -> Result<String, String> {
        Ok(r#"[{"endpoint":"privado","privacy_state":"PRIVATE_ACTIVE","handoff":"PRIVATE_REMOTE_ACTIVE","since_ms":1}]"#.into())
    }

    async fn lan_share_request(
        &self,
        endpoint: &str,
        scope: &str,
        minutes: u32,
    ) -> Result<(), String> {
        if endpoint == "sem-sessao" {
            return Err("org.freedesktop.DBus.Error.Failed: ED-PRIV-012".into());
        }
        self.shares
            .lock()
            .unwrap()
            .push((endpoint.into(), scope.into(), minutes));
        Ok(())
    }
}

/// Cliente de teste confia só no certificado do servidor com a impressão esperada.
#[derive(Debug)]
struct PinnedServer {
    pin: String,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if fingerprint(end_entity.as_ref()) == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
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
        rustls::crypto::verify_tls13_signature(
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

struct Identity {
    cert_pem: String,
    key_pem: String,
    fingerprint: String,
}

fn identity(name: &str) -> Identity {
    let generated = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    Identity {
        fingerprint: fingerprint(generated.cert.der()),
        cert_pem: generated.cert.pem(),
        key_pem: generated.signing_key.serialize_pem(),
    }
}

fn client(id: &Identity, server_pin: &str) -> reqwest::Client {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(id.cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let key = PrivateKeyDer::from_pem_slice(id.key_pem.as_bytes()).unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServer {
            pin: server_pin.into(),
            provider,
        }))
        .with_client_auth_cert(certs, key)
        .unwrap();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .build()
        .unwrap()
}

async fn start(paired: &[&str]) -> (String, String, Arc<FakeAgent>) {
    let server = identity("everydesk-host");
    let cfg = LanConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        paired: paired.iter().map(|p| (*p).to_owned()).collect(),
        cert_path: PathBuf::new(),
        key_path: PathBuf::new(),
    };
    let tls = server_config(server.cert_pem.as_bytes(), server.key_pem.as_bytes(), &cfg).unwrap();
    let agent = Arc::new(FakeAgent::default());
    let handle = axum_server::Handle::new();
    let app = router(agent.clone());
    let task_handle = handle.clone();
    tokio::spawn(async move {
        axum_server::bind_rustls(
            cfg.listen,
            axum_server::tls_rustls::RustlsConfig::from_config(tls),
        )
        .handle(task_handle)
        .serve(app.into_make_service())
        .await
        .unwrap();
    });
    let addr = handle.listening().await.unwrap();
    (format!("https://{addr}"), server.fingerprint, agent)
}

#[tokio::test]
async fn paired_client_reads_status_and_requests_share() {
    let me = identity("cliente");
    let (base, server_pin, agent) = start(&[&me.fingerprint]).await;
    let http = client(&me, &server_pin);
    let status: serde_json::Value = http
        .get(format!("{base}/v1/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status[0]["privacy_state"], "PRIVATE_ACTIVE");
    assert!(status[0].get("uid").is_none() && status[0].get("remote").is_none());

    let resp = http
        .post(format!("{base}/v1/share"))
        .json(&serde_json::json!({ "endpoint": "privado", "scope": "view_only", "minutes": 15 }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::ACCEPTED);
    assert_eq!(agent.shares.lock().unwrap().len(), 1);

    let bad = http
        .post(format!("{base}/v1/share"))
        .json(&serde_json::json!({ "endpoint": "privado", "scope": "view_only", "minutes": 600 }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let none = http
        .post(format!("{base}/v1/share"))
        .json(&serde_json::json!({ "endpoint": "sem-sessao", "scope": "control", "minutes": 5 }))
        .send()
        .await
        .unwrap();
    assert_eq!(none.status(), reqwest::StatusCode::CONFLICT);
}

#[tokio::test]
async fn unpaired_client_cannot_finish_the_handshake() {
    let paired = identity("pareado");
    let intruder = identity("intruso");
    let (base, server_pin, _) = start(&[&paired.fingerprint]).await;
    let result = client(&intruder, &server_pin)
        .get(format!("{base}/v1/status"))
        .send()
        .await;
    assert!(
        result.is_err(),
        "cliente não pareado não pode receber resposta"
    );
}

#[tokio::test]
async fn client_refuses_a_server_with_another_certificate() {
    let me = identity("cliente");
    let (base, _server_pin, _) = start(&[&me.fingerprint]).await;
    let wrong_pin = "00".repeat(32);
    assert!(
        client(&me, &wrong_pin)
            .get(format!("{base}/v1/status"))
            .send()
            .await
            .is_err()
    );
}

#[test]
fn fingerprints_are_normalized() {
    let upper = "AB:".repeat(31) + "AB";
    assert_eq!(normalize_fingerprint(&upper), Some("ab".repeat(32)));
    assert_eq!(normalize_fingerprint("abc"), None);
    assert_eq!(normalize_fingerprint(&"zz".repeat(32)), None);
}

/// O /etc/everydesk é do agente (root:everydesk 0750, tmpfiles) e o usuário everydesk-lan não está no grupo:
/// o serviço não atravessa o diretório. O lan.toml chega pelo LoadCredential, que o systemd lê como root.
#[test]
fn unit_reads_the_config_from_systemd_credentials() {
    let unit = include_str!("../../../packaging/systemd/everydesk-lan.service");
    assert!(
        unit.lines()
            .any(|l| l == "LoadCredential=lan.toml:/etc/everydesk/lan.toml")
    );
    let exec = unit
        .lines()
        .find_map(|l| l.strip_prefix("ExecStart="))
        .unwrap();
    assert!(exec.contains("--config %d/lan.toml"), "{exec}");
    assert!(!exec.contains("/etc/everydesk"), "{exec}");
}
