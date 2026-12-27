//! Motor FreeRDP do cliente contra o servidor próprio com o ticket de um KDC de verdade (T-191): o KDC do
//! MIT do `lab/kdc/kdc.sh`, que roda este teste com o `KRB5_CONFIG` e o cache de credenciais do
//! laboratório. Sem o laboratório (`EVERYDESK_KDC_LAB`), o teste não faz nada. O hash NT do servidor é de
//! outra senha: só o Kerberos entra.
#![cfg(feature = "freerdp")]

mod support;

use std::path::PathBuf;
use std::sync::Arc;

use everydesk_rdp::freerdp::FreeRdpEngine;
use everydesk_rdp::{ConnectError, RdpEngine};
use support::*;

const PRINCIPAL: &str = "laboratorio@EVERYDESK.TEST";

fn lab() -> Option<PathBuf> {
    std::env::var_os("EVERYDESK_KDC_LAB").map(PathBuf::from)
}

fn recorder(server: &TestServer) -> Arc<Recorder> {
    Arc::new(Recorder {
        pinned: Some(server.fingerprint.clone()),
        ..Recorder::default()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn domain_account_enters_with_the_kdc_ticket() {
    let Some(lab) = lab() else {
        eprintln!("sem o laboratório do KDC (lab/kdc/kdc.sh); teste pulado");
        return;
    };
    let password = std::fs::read_to_string(lab.join("senha")).expect("senha do laboratório");
    let password = password.trim();
    let rdpd = spawn_rdpd_kerberos(password, &lab.join("termsrv.keytab"));
    rdpd.set_nla_password("outra senha, que o NTLM conferiria");
    let recorder = recorder(&rdpd.server);
    let result = FreeRdpEngine::new()
        .connect(
            request_as(PRINCIPAL, "localhost", rdpd.server.addr.port(), password),
            recorder.clone(),
        )
        .await;
    let log = rdpd.log();
    let session = match result {
        Ok(session) => session,
        Err(e) => panic!("conexão pelo Kerberos falhou: {e:?}\n{log}"),
    };
    wait_until("bloco desenhado pelo servidor", || {
        pixel_at(
            &lock(&recorder.frames),
            BLOCK_ORIGIN.0 + 3,
            BLOCK_ORIGIN.1 + 5,
        )
        .is_some()
    })
    .await;
    drop(session);
    let log = rdpd.log();
    assert!(
        log.contains("Kerberos ticket of the owner verified"),
        "o NLA não passou pelo Kerberos"
    );
    assert_no_secrets(&log, password);
}

/// Com a senha errada o cliente nem consegue o ticket; o NTLM, com o hash de outra senha, também recusa.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_password_gets_no_ticket_and_no_session() {
    let Some(lab) = lab() else {
        eprintln!("sem o laboratório do KDC (lab/kdc/kdc.sh); teste pulado");
        return;
    };
    let password = std::fs::read_to_string(lab.join("senha")).expect("senha do laboratório");
    let rdpd = spawn_rdpd_kerberos(password.trim(), &lab.join("termsrv.keytab"));
    let recorder = recorder(&rdpd.server);
    let err = FreeRdpEngine::new()
        .connect(
            request_as(
                PRINCIPAL,
                "localhost",
                rdpd.server.addr.port(),
                "senha-errada",
            ),
            recorder.clone(),
        )
        .await
        .expect_err("a senha errada não pode entrar");
    assert!(matches!(err, ConnectError::Auth(_)), "{err:?}");
    assert!(!rdpd.log().contains("Kerberos ticket of the owner verified"));
}
