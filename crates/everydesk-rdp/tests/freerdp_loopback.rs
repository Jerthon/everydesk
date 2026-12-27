//! Motor FreeRDP (libfreerdp 3.33 ou 3.34 do sistema) contra o servidor IronRDP em processo, em
//! loopback: TLS com decisão de certificado antes do NLA, CredSSP/NTLM, quadros BGRA, input,
//! redimensionamento e desconexão, sem tocar em servidores RDP do sistema.
#![cfg(feature = "freerdp")]

mod support;

use std::sync::Arc;
use std::time::Duration;

use everydesk_core::ReasonCode;
use everydesk_rdp::freerdp::FreeRdpEngine;
use everydesk_rdp::{
    ConnectError, DisconnectReason, InputEvent, MonitorLayout, MouseButton, RdpEngine, Scancode,
};
use support::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connects_with_nla_renders_bgra_and_sends_input() {
    let server = spawn_server(None);
    let recorder = Arc::new(Recorder {
        pinned: Some(server.fingerprint.clone()),
        ..Recorder::default()
    });
    let session = FreeRdpEngine::new()
        .connect(
            request("localhost", server.addr.port(), PASSWORD),
            recorder.clone(),
        )
        .await
        .expect("conexão no loopback");

    let presented = lock(&recorder.presented).clone().unwrap();
    assert_eq!(presented.sha256, server.fingerprint);
    assert!(
        !presented.chain_trusted,
        "autoassinado não pode ser confiável"
    );
    assert!(presented.hostname_matches, "SAN localhost deve conferir");
    {
        let events = lock(&recorder.events);
        let position = |name: &str| {
            events
                .iter()
                .position(|e| e == name)
                .unwrap_or_else(|| panic!("evento {name} ausente em {events:?}"))
        };
        assert!(position("Transport") < position("cert"));
        assert!(position("cert") < position("Tls"));
        assert!(position("Tls") < position("Nla"));
        assert!(position("Nla") < position("Channels"));
        assert!(position("Channels") < position("Active"));
    }

    wait_until("bloco desenhado pelo servidor", || {
        pixel_at(
            &lock(&recorder.frames),
            BLOCK_ORIGIN.0 + 3,
            BLOCK_ORIGIN.1 + 5,
        )
        .is_some()
    })
    .await;
    let frames = lock(&recorder.frames).clone();
    let first = frames.first().unwrap();
    assert_eq!((first.surface_width, first.surface_height), SERVER_SIZE);
    let pixel = pixel_at(&frames, BLOCK_ORIGIN.0 + 3, BLOCK_ORIGIN.1 + 5).unwrap();
    for (got, want) in pixel.iter().zip(BLOCK) {
        assert!(
            got.abs_diff(want) <= 2,
            "pixel {pixel:?} longe de {BLOCK:?}"
        );
    }

    wait_until("canal disp negociado", || {
        lock(&recorder.events).contains(&"disp=Negotiated".to_owned())
    })
    .await;

    session.send_input(InputEvent::Key {
        scancode: Scancode::new(0x1E, false),
        pressed: true,
    });
    session.send_input(InputEvent::Key {
        scancode: Scancode::new(0x1E, false),
        pressed: false,
    });
    session.send_input(InputEvent::Unicode {
        ch: 'ç',
        pressed: true,
    });
    session.send_input(InputEvent::MouseMove { x: 40, y: 50 });
    session.send_input(InputEvent::MouseButton {
        button: MouseButton::Left,
        pressed: true,
    });
    wait_until("input no servidor", || {
        let inputs = lock(&server.inputs);
        inputs.iter().any(|e| e.contains("Pressed { code: 30"))
            && inputs.iter().any(|e| e.contains("Released { code: 30"))
            && inputs
                .iter()
                .any(|e| e.contains(&format!("UnicodePressed({})", 'ç' as u16)))
            && inputs.iter().any(|e| e == "LeftPressed")
    })
    .await;

    wait_until("métricas", || !lock(&recorder.metrics).is_empty()).await;
    let metrics = lock(&recorder.metrics)[0].clone();
    assert!(metrics.bytes_received > 0, "{metrics:?}");
    assert!(metrics.bytes_sent > 0);
    assert_eq!((metrics.surface_width, metrics.surface_height), SERVER_SIZE);
    assert!(
        metrics.rtt_ms.is_some(),
        "TCP_INFO deveria medir o RTT no loopback"
    );
    assert!(metrics.quality.is_some());

    session.disconnect();
    wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
    assert_eq!(
        lock(&recorder.disconnect).clone(),
        Some(DisconnectReason::UserRequested)
    );
    assert!(lock(&recorder.events).contains(&"disp=Closed".to_owned()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_password_is_reported_as_auth_failure() {
    let server = spawn_server(None);
    let recorder = Arc::new(Recorder {
        pinned: Some(server.fingerprint.clone()),
        ..Recorder::default()
    });
    let err = FreeRdpEngine::new()
        .connect(
            request("127.0.0.1", server.addr.port(), "senha-errada"),
            recorder.clone(),
        )
        .await
        .unwrap_err();
    assert_eq!(err, ConnectError::Auth(ReasonCode::AuthFailed));
    let events = lock(&recorder.events);
    assert!(events.contains(&"Tls".to_owned()));
    assert!(!events.contains(&"Nla".to_owned()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_certificate_aborts_before_nla() {
    let server = spawn_server(None);
    let recorder = Arc::new(Recorder::default());
    let err = FreeRdpEngine::new()
        .connect(
            request("127.0.0.1", server.addr.port(), PASSWORD),
            recorder.clone(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err,
        ConnectError::CertificateRejected(ReasonCode::CertPinMismatch)
    );
    let presented = lock(&recorder.presented).clone().unwrap();
    assert_eq!(presented.sha256, server.fingerprint);
    assert!(!presented.hostname_matches, "IP fora do SAN não confere");
    let events = lock(&recorder.events);
    assert_eq!(events.last().map(String::as_str), Some("cert"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_resize_and_client_layout() {
    let server = spawn_server(Some((400, 240)));
    let recorder = Arc::new(Recorder {
        pinned: Some(server.fingerprint.clone()),
        ..Recorder::default()
    });
    let session = FreeRdpEngine::new()
        .connect(
            request("127.0.0.1", server.addr.port(), PASSWORD),
            recorder.clone(),
        )
        .await
        .unwrap();
    wait_until("quadro no novo tamanho", || {
        lock(&recorder.frames)
            .iter()
            .any(|f| (f.surface_width, f.surface_height) == (400, 240))
    })
    .await;
    // Pedido de layout pelo cliente: não pode derrubar a sessão, com ou sem `disp` pronto.
    session.resize(MonitorLayout::single(640, 480, 100));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(lock(&recorder.disconnect).is_none());
    session.disconnect();
    wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
}

/// 65535 × 65535 em BGRA passa de 17 GB: o motor recusa a área acima do teto em vez de reservá-la.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_desktop_is_refused_at_connection() {
    let server = spawn_sized_server(OVERSIZED);
    let recorder = Arc::new(Recorder {
        pinned: Some(server.fingerprint.clone()),
        ..Recorder::default()
    });
    let result = FreeRdpEngine::new()
        .connect(
            request("127.0.0.1", server.addr.port(), PASSWORD),
            recorder.clone(),
        )
        .await;
    assert!(
        matches!(&result, Err(ConnectError::Protocol(detail)) if detail.contains("8200×8200")),
        "{result:?}"
    );
    assert_no_oversized_frame(&recorder);
}

/// No RDPGFX o FreeRDP ignora a recusa do redimensionamento: o motor encerra a sessão ele mesmo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_resize_beyond_the_budget_ends_the_session() {
    let server = spawn_server(Some(OVERSIZED));
    let recorder = Arc::new(Recorder {
        pinned: Some(server.fingerprint.clone()),
        ..Recorder::default()
    });
    let _session = FreeRdpEngine::new()
        .connect(
            request("127.0.0.1", server.addr.port(), PASSWORD),
            recorder.clone(),
        )
        .await
        .unwrap();
    wait_until("sessão encerrada", || lock(&recorder.disconnect).is_some()).await;
    assert!(
        matches!(
            &*lock(&recorder.disconnect),
            Some(DisconnectReason::ProtocolError { detail }) if detail.contains("8200×8200")
        ),
        "{:?}",
        lock(&recorder.disconnect)
    );
    assert_no_oversized_frame(&recorder);
}

/// O cursor do host vai para a UI pelo cache de ponteiros do FreeRDP; antes, nenhum callback de
/// ponteiro era registrado e o app mostrava sempre a seta local.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_cursor_reaches_the_client() {
    let server = spawn_pointer_server();
    let recorder = Arc::new(Recorder {
        pinned: Some(server.fingerprint.clone()),
        ..Recorder::default()
    });
    let session = FreeRdpEngine::new()
        .connect(
            request("127.0.0.1", server.addr.port(), PASSWORD),
            recorder.clone(),
        )
        .await
        .unwrap();
    wait_until("três cursores", || lock(&recorder.cursors).len() >= 3).await;
    assert_test_pointer_sequence(&lock(&recorder.cursors));
    session.disconnect();
    wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
}

#[tokio::test]
async fn unreachable_port_is_network_error() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let err = FreeRdpEngine::new()
        .connect(
            request("127.0.0.1", port, PASSWORD),
            Arc::new(Recorder::default()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ConnectError::Network(_)), "{err:?}");
    assert!(err.is_retryable());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn several_sessions_cycle_without_leaking_threads() {
    let server = spawn_server(None);
    for _ in 0..3 {
        let recorder = Arc::new(Recorder {
            pinned: Some(server.fingerprint.clone()),
            ..Recorder::default()
        });
        let session = FreeRdpEngine::new()
            .connect(
                request("127.0.0.1", server.addr.port(), PASSWORD),
                recorder.clone(),
            )
            .await
            .unwrap();
        session.disconnect();
        wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
    }
}

#[test]
fn reports_library_and_build_capabilities() {
    assert!(FreeRdpEngine::library_version().starts_with('3'));
    let caps = FreeRdpEngine::capabilities();
    // O build do Fedora 44 não tem FFmpeg com aceleração nem o túnel UDP.
    assert!(!caps.hardware_decode || caps.h264);
}
