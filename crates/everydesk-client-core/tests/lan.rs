//! Interoperabilidade do cliente LAN com o serviço everydesk-lan real (mTLS em loopback).

use std::sync::Arc;

use async_trait::async_trait;
use everydesk_client_core::MemoryVault;
use everydesk_client_core::lan::{LanClient, LanError, LanIdentity};
use everydesk_lan::{AgentApi, LanConfig, router, server_config};

struct Agent;

#[async_trait]
impl AgentApi for Agent {
    async fn lan_status(&self) -> Result<String, String> {
        Ok(r#"[{"endpoint":"privado","privacy_state":"PRIVATE_ACTIVE","handoff":"PRIVATE_REMOTE_ACTIVE","since_ms":7}]"#.into())
    }
    async fn lan_share_request(&self, _: &str, _: &str, _: u32) -> Result<(), String> {
        Ok(())
    }
}

async fn host(paired: Vec<String>) -> (String, String) {
    let server = rcgen::generate_simple_self_signed(vec!["everydesk-lan".to_owned()])
        .expect("certificado do servidor");
    let pin = everydesk_lan::fingerprint(server.cert.der());
    let cfg = LanConfig {
        listen: "127.0.0.1:0".parse().expect("endereço"),
        paired,
        cert_path: Default::default(),
        key_path: Default::default(),
    };
    let tls = server_config(
        server.cert.pem().as_bytes(),
        server.signing_key.serialize_pem().as_bytes(),
        &cfg,
    )
    .expect("tls");
    let handle = axum_server::Handle::new();
    let task = handle.clone();
    tokio::spawn(async move {
        let _ = axum_server::bind_rustls(
            cfg.listen,
            axum_server::tls_rustls::RustlsConfig::from_config(tls),
        )
        .handle(task)
        .serve(router(Arc::new(Agent)).into_make_service())
        .await;
    });
    let addr = handle.listening().await.expect("escutando");
    (addr.to_string(), pin)
}

#[tokio::test]
async fn paired_identity_reads_status_and_survives_reload() {
    let dir = tempfile::tempdir().expect("tmp");
    let vault = MemoryVault::new();
    let identity = LanIdentity::load_or_create(dir.path(), &vault).expect("identidade");
    let again = LanIdentity::load_or_create(dir.path(), &vault).expect("identidade");
    assert_eq!(
        identity.fingerprint().expect("fp"),
        again.fingerprint().expect("fp"),
        "a identidade não pode mudar entre execuções, senão o pareamento quebra"
    );
    let (addr, pin) = host(vec![identity.fingerprint().expect("fp")]).await;
    let client = LanClient::new(&again, &addr, &pin).expect("cliente");
    let status = client.status().await.expect("status");
    assert_eq!(status[0].privacy_state, "PRIVATE_ACTIVE");
    client
        .request_share("privado", "view_only", 15)
        .await
        .expect("pedido");
}

#[tokio::test]
async fn unpaired_identity_and_wrong_pin_fail() {
    let dir = tempfile::tempdir().expect("tmp");
    let vault = MemoryVault::new();
    let identity = LanIdentity::load_or_create(dir.path(), &vault).expect("identidade");
    let (addr, pin) = host(vec!["ab".repeat(32)]).await;
    let client = LanClient::new(&identity, &addr, &pin).expect("cliente");
    assert!(matches!(client.status().await, Err(LanError::Http(_))));
    let wrong = LanClient::new(&identity, &addr, &"cd".repeat(32)).expect("cliente");
    assert!(wrong.status().await.is_err());
    assert!(matches!(
        LanClient::new(&identity, &addr, "curto"),
        Err(LanError::InvalidPin)
    ));
}
