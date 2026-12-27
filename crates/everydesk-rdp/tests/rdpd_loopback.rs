//! Motor FreeRDP do cliente contra o servidor próprio (`everydesk-rdpd --test-mode`, ADR-027) em
//! loopback: NLA com a senha da conta conferida pelo hash NT (de arquivo, ou pelo agente, que fica com ele),
//! senha delegada conferida pelo PAM, quadros (pelo caminho clássico e em H.264 pelo canal gráfico),
//! som, microfone, área de transferência, entrada, recusas, tomada de sessão, limite de falhas por
//! origem, o que o agente vê, pede e libera, e a cortina do modo privado, com logind e display manager
//! falsos no barramento do teste. O log do servidor fica em `trace` e não pode conter a senha, o hash
//! nem as mensagens NTLM.
#![cfg(feature = "freerdp")]

mod support;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use everydesk_core::{ReasonCode, SessionMode};
use everydesk_rdp::freerdp::FreeRdpEngine;
use everydesk_rdp::{
    ConnectError, ConnectRequest, DisconnectReason, InputEvent, MonitorLayout, MouseButton,
    RdpEngine, Scancode,
};
use support::*;

fn recorder(server: &TestServer) -> Arc<Recorder> {
    Arc::new(Recorder {
        pinned: Some(server.fingerprint.clone()),
        ..Recorder::default()
    })
}

/// App do celular que sai da tela em cada momento de uma troca de tamanho da tela do host (aparelho girado ou
/// dobrado), com o atraso de uma rede de celular (T-269). O aviso já a caminho quando o servidor começa a troca
/// derrubava a conexão; o que cai no meio dela vale depois, senão a imagem não voltaria com o app.
#[cfg(feature = "ironrdp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hidden_app_keeps_the_connection_while_the_screen_is_resized() {
    let rdpd = spawn_rdpd(PASSWORD);
    let addr = slow_network(rdpd.server.addr, Duration::from_millis(50)).await;
    let recorder = recorder(&rdpd.server);
    let session = everydesk_rdp::iron::IronRdpEngine::new()
        .connect(
            request("127.0.0.1", addr.port(), PASSWORD),
            recorder.clone(),
        )
        .await
        .expect("conexão");
    wait_until("disp negociado", || {
        lock(&recorder.events)
            .iter()
            .any(|e| e == "disp=Negotiated")
    })
    .await;
    let server_paused = || {
        let log = rdpd.log();
        let (_, state) = log
            .rsplit_once("client suppress-output state changed suppress=")
            .unwrap_or_default();
        state.starts_with("true")
    };
    for (round, delay) in (0..=320).step_by(40).enumerate() {
        let (width, height) = if round % 2 == 0 {
            (400_u16, 800_u16)
        } else {
            (800, 400)
        };
        lock(&recorder.frames).clear();
        session.resize(MonitorLayout::single(width.into(), height.into(), 100));
        tokio::time::sleep(Duration::from_millis(delay)).await;
        for visible in [false, true] {
            session.set_visible(visible);
            wait_until("aviso entregue ao servidor", || {
                server_paused() != visible || lock(&recorder.disconnect).is_some()
            })
            .await;
            let lost = lock(&recorder.disconnect).clone();
            assert_eq!(lost, None, "aviso {visible} {delay} ms depois do pedido");
        }
        wait_until("quadro no tamanho novo", || {
            lock(&recorder.frames)
                .iter()
                .any(|f| (f.surface_width, f.surface_height) == (width, height))
        })
        .await;
    }
    session.disconnect();
}

/// Som e microfone no motor do celular (T-271): o tom da sessão chega limpo ao alto-falante, o do microfone
/// chega às duas gravações do servidor, e a tela muda de tamanho no meio dos dois sem a conexão cair.
#[cfg(feature = "ironrdp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phone_engine_carries_sound_and_microphone_while_the_screen_is_resized() {
    let rdpd = spawn_rdpd(PASSWORD);
    let addr = slow_network(rdpd.server.addr, Duration::from_millis(30)).await;
    let recorder = recorder(&rdpd.server);
    let mut req = request("127.0.0.1", addr.port(), PASSWORD);
    req.channels.rdpsnd = true;
    req.channels.audin = true;
    let session = everydesk_rdp::iron::IronRdpEngine::new()
        .connect(req, recorder.clone())
        .await
        .expect("conexão com som e microfone");
    wait_until("tom do microfone nas duas gravações", || {
        rdpd.log().matches("tom do microfone recebido").count() >= 2
    })
    .await;
    wait_until("resposta do cliente ao fechamento", || {
        rdpd.log().matches("Got DVC Close PDU").count() >= 2
    })
    .await;
    wait_until("tom da sessão no alto-falante", plays_the_session_tone).await;
    for round in 0..6 {
        let (width, height) = if round % 2 == 0 {
            (400_u16, 800_u16)
        } else {
            (800, 400)
        };
        session.resize(MonitorLayout::single(width.into(), height.into(), 100));
        wait_until("quadro no tamanho novo", || {
            lock(&recorder.disconnect).is_some()
                || lock(&recorder.frames)
                    .last()
                    .is_some_and(|f| (f.surface_width, f.surface_height) == (width, height))
        })
        .await;
        assert_eq!(*lock(&recorder.disconnect), None, "troca {round}");
    }
    lock(&everydesk_rdp::testing::PLAYED_SOUND).clear();
    wait_until("tom depois das trocas de tamanho", plays_the_session_tone).await;

    session.disconnect();
    wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
    wait_until("fim da conexão no servidor", || {
        rdpd.log().contains("conexão encerrada")
    })
    .await;
    let events = lock(&recorder.events).clone();
    let sound_events = |prefix: &str| {
        events
            .iter()
            .filter(|event| event.starts_with(prefix))
            .map(String::as_str)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        sound_events("rdpsnd="),
        ["rdpsnd=Negotiating", "rdpsnd=Negotiated", "rdpsnd=Closed"]
    );
    assert_eq!(
        sound_events("audin="),
        [
            "audin=Negotiating",
            "audin=Negotiated",
            "audin=Negotiating",
            "audin=Negotiated",
            "audin=Negotiating",
            "audin=Closed"
        ]
    );
    assert_eq!(sound_events("sound=").first(), Some(&"sound=true"));
    let log = rdpd.log();
    assert!(!log.contains("conexão encerrada com erro"), "{log}");
    assert_eq!(
        log.matches("microfone do cliente aberto").count(),
        2,
        "{log}"
    );
    assert!(!log.contains("microfone do cliente sem o tom"), "{log}");
    assert!(log.matches("WaveConfirm").count() >= 10, "{log}");
    assert_no_secrets(&log, PASSWORD);
}

/// O último meio segundo tocado é o tom de teste do servidor (440 Hz a -20 dBFS), sem falha.
#[cfg(feature = "ironrdp")]
fn plays_the_session_tone() -> bool {
    let played = lock(&everydesk_rdp::testing::PLAYED_SOUND);
    let Some(last) = played.last_chunk::<24_000>() else {
        return false;
    };
    let rises = last.windows(2).filter(|w| w[0] < 0 && w[1] >= 0).count();
    let peak = last.iter().max().copied().unwrap_or_default();
    (218..=222).contains(&rises) && (3100..=3400).contains(&peak)
}

/// O servidor próprio anuncia vários monitores no `disp`, como o Windows: o cliente manda o layout em vez
/// de reconectar, porque um monitor só é a marca do KRdp, que só escala o vídeo (T-190).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn layout_goes_through_disp_without_reconnecting() {
    let rdpd = spawn_rdpd(PASSWORD);
    let recorder = recorder(&rdpd.server);
    let session = FreeRdpEngine::new()
        .connect(
            request("127.0.0.1", rdpd.server.addr.port(), PASSWORD),
            recorder.clone(),
        )
        .await
        .expect("conexão");
    wait_until("disp negociado", || {
        lock(&recorder.events)
            .iter()
            .any(|e| e == "disp=Negotiated")
    })
    .await;
    session.resize(MonitorLayout::single(800, 600, 100));
    wait_until("layout entregue ao servidor", || {
        rdpd.log().contains("Requesting layout")
    })
    .await;
    assert!(rdpd.log().contains("width: 800, height: 600"));
    assert!(!session.resize_needs_reconnect());
    session.disconnect();
    wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
}

/// O redimensionamento recebe a mesma redução do perfil "Economia" que o tamanho inicial: antes, o
/// primeiro layout pedia a janela inteira.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn layout_keeps_the_network_profile_reduction() {
    let rdpd = spawn_rdpd(PASSWORD);
    let recorder = recorder(&rdpd.server);
    let mut req = request("127.0.0.1", rdpd.server.addr.port(), PASSWORD);
    req.knobs.max_resolution_scale_percent = 75;
    let session = FreeRdpEngine::new()
        .connect(req, recorder.clone())
        .await
        .expect("conexão");
    wait_until("disp negociado", || {
        lock(&recorder.events)
            .iter()
            .any(|e| e == "disp=Negotiated")
    })
    .await;
    session.resize(MonitorLayout::single(1600, 1000, 100));
    wait_until("layout reduzido entregue ao servidor", || {
        rdpd.log().contains("width: 1200, height: 750")
    })
    .await;
    assert!(!rdpd.log().contains("width: 1600"));
    session.disconnect();
    wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_password_enters_with_nla_and_gets_frames_and_input() {
    let rdpd = spawn_rdpd(PASSWORD);
    let recorder = recorder(&rdpd.server);
    let session = FreeRdpEngine::new()
        .connect(
            request("localhost", rdpd.server.addr.port(), PASSWORD),
            recorder.clone(),
        )
        .await
        .expect("conexão com NLA no loopback");
    {
        let events = lock(&recorder.events);
        let position = |name: &str| {
            events
                .iter()
                .position(|e| e == name)
                .unwrap_or_else(|| panic!("evento {name} ausente em {events:?}"))
        };
        assert!(position("cert") < position("Tls"));
        assert!(position("Tls") < position("Nla"));
        assert!(position("Nla") < position("Active"));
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

    session.send_input(InputEvent::Key {
        scancode: Scancode::new(0x1E, false),
        pressed: true,
    });
    session.send_input(InputEvent::Key {
        scancode: Scancode::new(0x1E, false),
        pressed: false,
    });
    session.send_input(InputEvent::MouseMove { x: 40, y: 50 });
    session.send_input(InputEvent::MouseButton {
        button: MouseButton::Left,
        pressed: true,
    });
    wait_until("entrada no servidor", || {
        let inputs = lock(&rdpd.server.inputs);
        inputs.iter().any(|e| e.contains("Pressed { code: 30"))
            && inputs.iter().any(|e| e.contains("Released { code: 30"))
            && inputs.iter().any(|e| e == "LeftPressed")
    })
    .await;

    session.disconnect();
    wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
    assert_eq!(
        lock(&recorder.disconnect).clone(),
        Some(DisconnectReason::UserRequested)
    );
    // O FreeRDP sai sem o DPUm, só fechando o fluxo: é saída normal, não erro.
    wait_until("fim da conexão no servidor", || {
        rdpd.log().contains("conexão encerrada")
    })
    .await;
    // O script do `pam_exec` só aceita o titular, o IP do cliente e a senha delegada certa.
    let log = rdpd.log();
    assert!(!log.contains("conexão encerrada com erro"), "{log}");
    assert!(log.contains("senha delegada conferida pelo PAM"));
    // Sem a biblioteca do H.264 o canal gráfico nem é oferecido.
    assert!(log.contains("sem H.264"));
    assert_no_secrets(&log, PASSWORD);
}

/// Som pelo RDPSND (T-188): no lugar da sessão, o servidor do modo de teste toca um tom, e o subsistema
/// `fake` do cliente de teste confirma cada onda sem tocar nada na máquina.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_sound_reaches_the_client_over_rdpsnd() {
    let rdpd = spawn_rdpd(PASSWORD);
    let recorder = recorder(&rdpd.server);
    let mut req = request("localhost", rdpd.server.addr.port(), PASSWORD);
    req.channels.rdpsnd = true;
    let session = FreeRdpEngine::new()
        .connect(req, recorder.clone())
        .await
        .expect("conexão com som");
    wait_until("ondas confirmadas pelo cliente", || {
        rdpd.log().matches("WaveConfirm").count() >= 10
    })
    .await;
    assert!(
        lock(&recorder.events)
            .iter()
            .any(|e| e == "rdpsnd=Negotiated"),
        "{:?}",
        lock(&recorder.events)
    );
    session.disconnect();
    wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
    let log = rdpd.log();
    // O `fake` aceita qualquer formato, e o servidor prefere o do PipeWire.
    assert!(
        log.contains("tom de teste no canal de som rate=48000"),
        "{log}"
    );
    // Mesmo em `trace`, o servidor não registra os eventos inteiros, que levam as ondas.
    assert!(!log.contains("Dispatching"));
    assert_no_secrets(&log, PASSWORD);
}

/// Microfone pelo AUDIO_INPUT (T-188): o build de teste do cliente manda um tom no lugar do microfone, e o
/// servidor do modo de teste grava desde o começo, confere o tom quando o canal abre depois da cortina, para
/// e grava de novo. O canal fecha com pacotes ainda em trânsito, reabre, e a conexão segue até o fim sem erro.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_microphone_reaches_the_server_and_the_channel_reopens() {
    let rdpd = spawn_rdpd(PASSWORD);
    let recorder = recorder(&rdpd.server);
    let mut req = request("localhost", rdpd.server.addr.port(), PASSWORD);
    req.channels.audin = true;
    let session = FreeRdpEngine::new()
        .connect(req, recorder.clone())
        .await
        .expect("conexão com microfone");
    wait_until("tom do microfone nas duas gravações", || {
        rdpd.log().matches("tom do microfone recebido").count() >= 2
    })
    .await;
    // O cliente responde ao fechamento com o dele, e só então o servidor esquece o canal.
    wait_until("resposta do cliente ao fechamento", || {
        rdpd.log().matches("Got DVC Close PDU").count() >= 2
    })
    .await;
    assert!(lock(&recorder.disconnect).is_none(), "a conexão caiu");
    session.disconnect();
    wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
    wait_until("fim da conexão no servidor", || {
        rdpd.log().contains("conexão encerrada")
    })
    .await;
    let log = rdpd.log();
    assert!(!log.contains("conexão encerrada com erro"), "{log}");
    assert_eq!(
        log.matches("microfone do cliente aberto").count(),
        2,
        "{log}"
    );
    assert!(!log.contains("microfone do cliente sem o tom"), "{log}");
    // Entre as gravações e no fim, a barra da sessão não diz que o microfone está em uso.
    let states: Vec<_> = (lock(&recorder.events).iter())
        .filter(|event| event.starts_with("audin="))
        .cloned()
        .collect();
    assert_eq!(
        states,
        [
            "audin=Negotiating",
            "audin=Negotiated",
            "audin=Negotiating",
            "audin=Negotiated",
            "audin=Negotiating",
            "audin=Closed"
        ]
    );
    // Mesmo em `trace`, os PDUs do microfone, que levam o som, não vão ao log.
    assert!(!log.contains("AUDIO_INPUT PDU received"));
    assert!(!log.contains("Dispatching"));
    assert_no_secrets(&log, PASSWORD);
}

/// Câmera pelo MS-RDPECAM (T-243): o build de teste do cliente anuncia o padrão sintético no lugar de uma
/// câmera (teste nunca abre a da máquina), e o servidor do modo de teste liga, confere o padrão, desliga e
/// liga de novo. Nome da câmera e amostras não vão ao log de nenhum dos lados.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_camera_reaches_the_server_and_restarts() {
    let rdpd = spawn_rdpd(PASSWORD);
    let recorder = recorder(&rdpd.server);
    let mut req = request("localhost", rdpd.server.addr.port(), PASSWORD);
    req.channels.camera = true;
    let session = FreeRdpEngine::new()
        .connect(req, recorder.clone())
        .await
        .expect("conexão com câmera");
    wait_until("padrão da câmera nas duas rodadas", || {
        let log = rdpd.log();
        log.matches("quadro da câmera recebido").count() >= 2
            || log.contains("câmera do cliente sem o quadro esperado")
            || log.contains("câmera do cliente sem uso")
    })
    .await;
    assert!(
        lock(&recorder.events).contains(&"rdpecam=Negotiated".to_owned()),
        "{:?}",
        lock(&recorder.events)
    );
    assert!(lock(&recorder.disconnect).is_none(), "a conexão caiu");
    session.disconnect();
    wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
    wait_until("fim da conexão no servidor", || {
        rdpd.log().contains("conexão encerrada")
    })
    .await;
    let log = rdpd.log();
    assert!(!log.contains("conexão encerrada com erro"), "{log}");
    assert_eq!(log.matches("quadro da câmera recebido").count(), 2, "{log}");
    assert!(log.contains("câmera do cliente anunciada"), "{log}");
    assert!(
        !log.contains("câmera do cliente sem o quadro esperado"),
        "{log}"
    );
    assert!(
        !log.contains("Câmera de teste"),
        "o nome da câmera não vai ao log"
    );
    assert!(!log.contains("Dispatching"));
    assert_no_secrets(&log, PASSWORD);
}

/// Textos da área de transferência do modo de teste do servidor (`clipboard.rs`), com as quebras do
/// Windows: o da sessão chega assim, e o do cliente vai assim e é conferido com as quebras da sessão.
/// Área de transferência pelo CLIPRDR (T-189): o texto da sessão de teste chega ao cliente, e o do
/// cliente é colado na sessão e conferido lá.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clipboard_text_goes_both_ways() {
    let rdpd = spawn_rdpd(PASSWORD);
    let recorder = recorder(&rdpd.server);
    let req = with_clipboard(request("localhost", rdpd.server.addr.port(), PASSWORD));
    let session = FreeRdpEngine::new()
        .connect(req, recorder.clone())
        .await
        .expect("conexão com área de transferência");
    wait_until("texto da sessão no cliente", || {
        lock(&recorder.clipboard)
            .iter()
            .any(|text| text == HOST_TEXT)
    })
    .await;
    session
        .clipboard()
        .send_text(CLIENT_TEXT.to_owned())
        .expect("canal da área de transferência negociado");
    wait_until("texto do cliente colado na sessão", || {
        rdpd.log().contains("texto do cliente conferido")
    })
    .await;
    session.disconnect();
    wait_until("fim da conexão no servidor", || {
        rdpd.log().contains("conexão encerrada")
    })
    .await;
    let log = rdpd.log();
    assert!(!log.contains("conexão encerrada com erro"), "{log}");
    assert!(!log.contains("texto do cliente diferente"), "{log}");
    assert!(
        !log.contains("colagem do texto do cliente recusada"),
        "{log}"
    );
    assert_no_clipboard_text(&log);
    assert_no_secrets(&log, PASSWORD);
}

/// A política vem do agente a cada conexão (T-189): numa direção só, a outra é recusada no servidor;
/// sem nenhuma, o servidor não roda o canal. Som e microfone negados ficam de fora.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clipboard_sound_and_microphone_follow_the_agent_policy() {
    let Some(bus) = PrivateBus::start() else {
        eprintln!("dbus-daemon indisponível; teste pulado");
        return;
    };
    let agent = FakeAgent::with_password(PASSWORD);
    let _agent = serve_agent(&bus, agent.clone()).await;
    let _seat = serve_seat(&bus, FakeSeat::default()).await;
    let rdpd = spawn_rdpd_with_agent(PASSWORD, &bus.address);
    let port = rdpd.server.addr.port();
    let grace = Duration::from_secs(1) * slow_factor();
    let connect = |req: ConnectRequest, recorder: Arc<Recorder>| async move {
        FreeRdpEngine::new()
            .connect(req, recorder)
            .await
            .expect("conexão com o agente")
    };

    // Só cliente → sessão: o texto do cliente é colado, e o da sessão não sai.
    *lock(&agent.denied) = vec!["clipboard_host_to_client"];
    let one = recorder(&rdpd.server);
    let session = connect(
        with_clipboard(request("127.0.0.1", port, PASSWORD)),
        one.clone(),
    )
    .await;
    wait_until("canal da área de transferência", || {
        lock(&one.events).iter().any(|e| e == "cliprdr=Negotiated")
    })
    .await;
    session
        .clipboard()
        .send_text(CLIENT_TEXT.to_owned())
        .unwrap();
    wait_until("texto do cliente colado na sessão", || {
        rdpd.log().contains("texto do cliente conferido")
    })
    .await;
    tokio::time::sleep(grace).await;
    assert!(
        lock(&one.clipboard).is_empty(),
        "texto da sessão chegou ao cliente"
    );
    session.disconnect();
    wait_until("desconexão", || lock(&one.disconnect).is_some()).await;

    // Só sessão → cliente, e a política nova vale já na conexão seguinte.
    *lock(&agent.denied) = vec!["clipboard_client_to_host"];
    let two = recorder(&rdpd.server);
    let session = connect(
        with_clipboard(request("127.0.0.1", port, PASSWORD)),
        two.clone(),
    )
    .await;
    wait_until("texto da sessão no cliente", || {
        lock(&two.clipboard).iter().any(|text| text == HOST_TEXT)
    })
    .await;
    session
        .clipboard()
        .send_text(CLIENT_TEXT.to_owned())
        .unwrap();
    wait_until("cópia do cliente ignorada", || {
        rdpd.log().contains("cópia do cliente ignorada")
    })
    .await;
    session.disconnect();
    wait_until("desconexão", || lock(&two.disconnect).is_some()).await;

    // Nada liberado: sem área de transferência, som e microfone, mesmo com o cliente pedindo.
    *lock(&agent.denied) = vec![
        "clipboard_client_to_host",
        "clipboard_host_to_client",
        "audio_out",
        "microphone_in",
    ];
    let three = recorder(&rdpd.server);
    let mut req = with_clipboard(request("127.0.0.1", port, PASSWORD));
    req.channels.rdpsnd = true;
    req.channels.audin = true;
    let session = connect(req, three.clone()).await;
    wait_until("quadros", || !lock(&three.frames).is_empty()).await;
    tokio::time::sleep(grace).await;
    // O ID do canal estático ainda é alocado, como no Windows: o canal só nunca fica pronto.
    let events = lock(&three.events).clone();
    assert!(
        !events.iter().any(|e| e == "cliprdr=Negotiated"),
        "{events:?}"
    );
    session.disconnect();
    wait_until("desconexão", || lock(&three.disconnect).is_some()).await;
    let log = rdpd.log();
    assert_eq!(
        log.matches("texto do cliente conferido").count(),
        1,
        "{log}"
    );
    // Só a terceira conexão: nas outras o microfone estava liberado, e o pedido sai mesmo sem o cliente.
    let third = log
        .find("audio_out: false, microphone_in: false")
        .map(|at| &log[at..])
        .unwrap_or_else(|| panic!("{log}"));
    assert!(!third.contains("canal do microfone pedido"), "{third}");
    assert!(!third.contains("tom de teste no canal de som"), "{third}");
    assert!(!third.contains("WaveConfirm"), "{third}");
    assert_no_clipboard_text(&log);
    assert_no_secrets(&log, PASSWORD);
}

/// Com a libopenh264 do sistema a tela vai em H.264 pelo canal gráfico (T-187). Com o `noopenh264`,
/// que recusa criar o codificador, `EVERYDESK_NOOPENH264=1` troca a expectativa pelo caminho clássico.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn screen_goes_in_h264_over_the_graphics_channel() {
    let rdpd = spawn_rdpd_h264(PASSWORD);
    let recorder = recorder(&rdpd.server);
    let session = FreeRdpEngine::new()
        .connect(
            request("localhost", rdpd.server.addr.port(), PASSWORD),
            recorder.clone(),
        )
        .await
        .expect("conexão com NLA no loopback");
    let block = (BLOCK_ORIGIN.0 + 3, BLOCK_ORIGIN.1 + 5);
    if std::env::var_os("EVERYDESK_NOOPENH264").is_some() {
        wait_until("bloco pelo caminho clássico", || {
            pixel_at(&lock(&recorder.frames), block.0, block.1) == Some(BLOCK)
        })
        .await;
        assert!(rdpd.log().contains("sem H.264"));
        session.disconnect();
        return;
    }
    wait_until("tela em H.264", || {
        let log = rdpd.log();
        assert!(
            !log.contains("sem H.264"),
            "servidor sem H.264: instale o openh264 da Cisco ou rode com EVERYDESK_NOOPENH264=1"
        );
        log.contains("tela em H.264 pelo canal gráfico")
    })
    .await;
    // Bitmaps de antes do canal pronto podem estar a caminho; daqui em diante só chega H.264.
    tokio::time::sleep(Duration::from_millis(300 * u64::from(slow_factor()))).await;
    lock(&recorder.frames).clear();
    wait_until("quadro H.264 com o bloco", || {
        pixel_at(&lock(&recorder.frames), block.0, block.1).is_some()
    })
    .await;
    let frames = lock(&recorder.frames).clone();
    assert_eq!(
        (frames[0].surface_width, frames[0].surface_height),
        SERVER_SIZE
    );
    let near = |pixel: [u8; 4], want: [u8; 4]| {
        pixel
            .iter()
            .zip(want)
            .take(3)
            .all(|(got, want)| got.abs_diff(want) <= 8)
    };
    let pixel = pixel_at(&frames, block.0, block.1).unwrap();
    assert!(near(pixel, BLOCK), "bloco {pixel:?} longe de {BLOCK:?}");
    // O quadro cobre a tela toda, até a última coluna e a última linha.
    let corner = pixel_at(&frames, SERVER_SIZE.0 - 1, SERVER_SIZE.1 - 1)
        .expect("canto inferior direito no quadro H.264");
    assert!(
        near(corner, [0, 0, 0, 0xFF]),
        "fundo {corner:?} não é preto"
    );
    wait_until("métrica do canal gráfico com H.264", || {
        lock(&recorder.metrics).iter().any(|m| {
            m.codec
                .as_deref()
                .is_some_and(|c| c.starts_with("rdpgfx/avc"))
        })
    })
    .await;

    session.disconnect();
    wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
    let log = rdpd.log();
    assert!(!log.contains("H.264 indisponível"), "o H.264 caiu no meio");
    assert_no_secrets(&log, PASSWORD);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_password_is_refused_in_nla() {
    let rdpd = spawn_rdpd(PASSWORD);
    let recorder = recorder(&rdpd.server);
    let err = FreeRdpEngine::new()
        .connect(
            request("127.0.0.1", rdpd.server.addr.port(), "senha-errada"),
            recorder.clone(),
        )
        .await
        .unwrap_err();
    assert_eq!(err, ConnectError::Auth(ReasonCode::AuthFailed));
    {
        let events = lock(&recorder.events);
        assert!(events.contains(&"Tls".to_owned()));
        assert!(!events.contains(&"Nla".to_owned()));
    }
    let log = rdpd.log();
    assert_no_secrets(&log, PASSWORD);
    assert!(!log.contains("senha-errada"), "log contém a senha tentada");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_owner_account_is_accepted() {
    let rdpd = spawn_rdpd(PASSWORD);
    let recorder = recorder(&rdpd.server);
    let err = FreeRdpEngine::new()
        .connect(
            request_as("intruso", "127.0.0.1", rdpd.server.addr.port(), PASSWORD),
            recorder.clone(),
        )
        .await
        .unwrap_err();
    assert_eq!(err, ConnectError::Auth(ReasonCode::AuthFailed));
    assert!(!lock(&recorder.events).contains(&"Nla".to_owned()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_password_applies_without_restart() {
    let rdpd = spawn_rdpd("senha-antiga-de-teste");
    let port = rdpd.server.addr.port();
    let err = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), recorder(&rdpd.server))
        .await
        .unwrap_err();
    assert_eq!(err, ConnectError::Auth(ReasonCode::AuthFailed));

    rdpd.set_password(PASSWORD);
    let recorder = recorder(&rdpd.server);
    let session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), recorder.clone())
        .await
        .expect("senha nova aceita sem reiniciar o servidor");
    session.disconnect();
    wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
}

/// NLA aceito e PAM recusando: a conexão cai antes de qualquer quadro.
async fn assert_refused_after_nla(rdpd: &Rdpd) {
    let recorder = recorder(&rdpd.server);
    let outcome = FreeRdpEngine::new()
        .connect(
            request("127.0.0.1", rdpd.server.addr.port(), PASSWORD),
            recorder.clone(),
        )
        .await;
    // O PAM confere depois da finalização, quando o cliente já se considera conectado.
    if outcome.is_ok() {
        wait_until("conexão derrubada pelo servidor", || {
            lock(&recorder.disconnect).is_some()
        })
        .await;
        assert_ended_by_server(&recorder, SERVER_DENIED_CONNECTION);
    }
    assert!(
        lock(&recorder.events).contains(&"Nla".to_owned()),
        "o NLA deveria passar com o hash certo"
    );
    assert!(
        lock(&recorder.frames).is_empty(),
        "quadro enviado antes da conferência pelo PAM"
    );
    let log = rdpd.log();
    assert!(log.contains("PAM recusou a senha delegada"));
    assert_no_secrets(&log, PASSWORD);
}

/// Hash NT certo e senha que o sistema não aceita mais (hash plantado, de senha antiga ou passado
/// adiante).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn password_refused_by_pam_drops_the_connection() {
    let rdpd = spawn_rdpd(PASSWORD);
    rdpd.set_system_password("senha-nova-do-sistema");
    assert_refused_after_nla(&rdpd).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_account_is_refused_with_right_password() {
    let rdpd = spawn_rdpd(PASSWORD);
    rdpd.block_account();
    assert_refused_after_nla(&rdpd).await;
}

/// Como em produção: o agentd confere o NLA de cada conexão pelo barramento, com o hash que não sai
/// dele. Sem hash no agente (senha ainda não confirmada), o NLA recusa a conta com o código do Windows
/// para conta sem direito de logon remoto, e não como senha errada; confirmada, entra sem reiniciar o
/// servidor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_checks_the_nla_of_each_connection() {
    let Some(bus) = PrivateBus::start() else {
        eprintln!("dbus-daemon indisponível; teste pulado");
        return;
    };
    let agent = FakeAgent::default();
    let _agent = serve_agent(&bus, agent.clone()).await;
    let _seat = serve_seat(&bus, FakeSeat::default()).await;
    let rdpd = spawn_rdpd_with_agent(PASSWORD, &bus.address);
    let port = rdpd.server.addr.port();

    let refused = recorder(&rdpd.server);
    let error = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), refused.clone())
        .await
        .expect_err("NLA sem senha confirmada");
    assert_eq!(
        error,
        ConnectError::Auth(ReasonCode::AuthRemoteLogonNotGranted)
    );
    assert!(!lock(&refused.events).contains(&"Nla".to_owned()));

    *lock(&agent.hash) = Some(nt_hash(PASSWORD));
    let recorder = recorder(&rdpd.server);
    let session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), recorder.clone())
        .await
        .expect("NLA conferido pelo agente");
    // O `connect` volta antes de o servidor passar pelo PAM; os quadros só saem depois dele.
    wait_until("quadros", || !lock(&recorder.frames).is_empty()).await;
    session.disconnect();
    wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
    let log = rdpd.log();
    // O FreeRDP refaz a tentativa quando a conexão cai: o que importa é um pedido por conexão.
    let connections = log.matches("conexão recebida").count();
    assert!(connections >= 2, "{log}");
    assert_eq!(agent.requests.load(Ordering::SeqCst), connections);
    assert!(
        log.contains("NTLM verification") && log.contains("senha da conta ainda não confirmada"),
        "{log}"
    );
    assert!(log.contains("senha delegada conferida pelo PAM"));
    assert_no_secrets(&log, PASSWORD);
}

/// Queda pelo servidor com o motivo do `ServerSetErrorInfo`: o cliente não tenta reconectar.
fn assert_ended_by_server(recorder: &Recorder, error_info: u32) {
    let reason = lock(&recorder.disconnect).clone();
    let detail = format!("error info 0x{error_info:08X}");
    let expected = if error_info == SERVER_DENIED_CONNECTION {
        DisconnectReason::ServerDenied { detail }
    } else {
        DisconnectReason::ServerRequested { detail }
    };
    assert_eq!(reason, Some(expected));
}

const DISCONNECTED_BY_OTHER_CONNECTION: u32 = 0x05;
const SERVER_DENIED_CONNECTION: u32 = 0x07;
const RPC_INITIATED_DISCONNECT_BY_USER: u32 = 0x0B;

/// Como no Windows: quem autentica assume a sessão, e a conexão anterior cai sabendo o motivo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_login_takes_over_the_session() {
    let rdpd = spawn_rdpd(PASSWORD);
    let port = rdpd.server.addr.port();
    let first = recorder(&rdpd.server);
    let _first_session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), first.clone())
        .await
        .expect("primeira conexão");
    wait_until("quadros na primeira conexão", || {
        !lock(&first.frames).is_empty()
    })
    .await;

    let second = recorder(&rdpd.server);
    let session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), second.clone())
        .await
        .expect("segunda conexão");
    wait_until("primeira conexão derrubada", || {
        lock(&first.disconnect).is_some()
    })
    .await;
    assert_ended_by_server(&first, DISCONNECTED_BY_OTHER_CONNECTION);
    wait_until("quadros na segunda conexão", || {
        !lock(&second.frames).is_empty()
    })
    .await;
    assert!(
        lock(&second.disconnect).is_none(),
        "a conexão nova caiu junto"
    );

    session.disconnect();
    wait_until("desconexão", || lock(&second.disconnect).is_some()).await;
    let log = rdpd.log();
    assert!(log.contains("nova conexão assumiu a sessão"), "{log}");
    assert_no_secrets(&log, PASSWORD);
}

fn events(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(kind, remote)| ((*kind).to_owned(), (*remote).to_owned()))
        .collect()
}

/// O que o agentd vê e pede: eventos na ordem, queda de uma conexão com o motivo que o cliente
/// entende, e o servidor se apresentando de novo ao agente reiniciado, cujo pedido também vale.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_follows_the_connection_and_can_end_it() {
    let Some(bus) = PrivateBus::start() else {
        eprintln!("dbus-daemon indisponível; teste pulado");
        return;
    };
    let agent = FakeAgent::with_password(PASSWORD);
    let agent_conn = serve_agent(&bus, agent.clone()).await;
    let _seat = serve_seat(&bus, FakeSeat::default()).await;
    let rdpd = spawn_rdpd_with_agent(PASSWORD, &bus.address);
    let port = rdpd.server.addr.port();
    wait_until("servidor se apresenta ao agente", || {
        agent.kinds() == ["listening"]
    })
    .await;

    let recorder = recorder(&rdpd.server);
    let _session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), recorder.clone())
        .await
        .expect("conexão conferida pelo agente");
    wait_until("autenticação comunicada ao agente", || {
        agent.kinds().len() >= 3
    })
    .await;
    let remote = lock(&agent.events)[1].1.clone();
    assert!(remote.starts_with("127.0.0.1:"), "{remote}");
    assert_eq!(
        *lock(&agent.events),
        events(&[
            ("listening", ""),
            ("connected", &remote),
            ("authenticated:SHARED_ASSISTANCE", &remote)
        ])
    );

    // O pedido para outro endereço não derruba ninguém; se derrubasse, o motivo seria o dele.
    agent.terminate(&agent_conn, "127.0.0.1:1", "denied").await;
    agent.terminate(&agent_conn, &remote, "reclaim").await;
    wait_until("conexão derrubada pelo agente", || {
        lock(&recorder.disconnect).is_some()
    })
    .await;
    assert_ended_by_server(&recorder, RPC_INITIATED_DISCONNECT_BY_USER);
    wait_until("saída comunicada ao agente", || agent.kinds().len() >= 4).await;
    assert_eq!(
        lock(&agent.events)[3..],
        events(&[("disconnected", &remote)])
    );

    drop(agent_conn);
    let restarted = FakeAgent::with_password(PASSWORD);
    let agent_conn = serve_agent(&bus, restarted.clone()).await;
    wait_until("servidor se apresenta ao agente reiniciado", || {
        restarted.kinds() == ["listening"]
    })
    .await;
    let recorder = self::recorder(&rdpd.server);
    let _session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), recorder.clone())
        .await
        .expect("conexão depois do agente reiniciado");
    wait_until("autenticação comunicada ao agente reiniciado", || {
        restarted.kinds().len() >= 3
    })
    .await;
    restarted.terminate(&agent_conn, "", "denied").await;
    wait_until("conexão derrubada pelo agente reiniciado", || {
        lock(&recorder.disconnect).is_some()
    })
    .await;
    assert_ended_by_server(&recorder, SERVER_DENIED_CONNECTION);
    assert_no_secrets(&rdpd.log(), PASSWORD);
}

/// Modo privado (SPEC §6.18): depois do PAM a conexão espera o agente, sem quadro nenhum e sem mexer na
/// tela física. Com a autorização, o seat0 vai para a tela de login e só então saem os quadros. A
/// conexão nova do titular não derruba a anterior sozinha: a troca vem do agente, e o seat, já na tela
/// de login, não troca de novo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_mode_hides_the_session_only_with_the_agent_authorization() {
    let Some(bus) = PrivateBus::start() else {
        eprintln!("dbus-daemon indisponível; teste pulado");
        return;
    };
    let agent = FakeAgent::with_password(PASSWORD);
    let agent_conn = serve_agent(&bus, agent.clone()).await;
    let seat = FakeSeat::default();
    let _seat = serve_seat(&bus, seat.clone()).await;
    let rdpd = spawn_rdpd_private(PASSWORD, &bus.address);
    let port = rdpd.server.addr.port();
    wait_until("servidor se apresenta ao agente", || {
        agent.kinds() == ["listening"]
    })
    .await;

    let first = recorder(&rdpd.server);
    let mut with_sound = request("127.0.0.1", port, PASSWORD);
    with_sound.channels.rdpsnd = true;
    with_sound.channels.audin = true;
    let _first_session = FreeRdpEngine::new()
        .connect(with_sound, first.clone())
        .await
        .expect("conexão no modo privado");
    wait_until("autenticação comunicada ao agente", || {
        authenticated(&agent).len() == 1
    })
    .await;
    let remote = authenticated(&agent)[0].clone();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        lock(&first.frames).is_empty(),
        "quadro antes da autorização"
    );
    assert!(
        !rdpd.log().contains("WaveConfirm"),
        "som antes da autorização"
    );
    assert!(
        !rdpd.log().contains("canal do microfone pedido"),
        "microfone antes da autorização"
    );
    assert_eq!(seat.switches(), 0);

    agent.handoff(&agent_conn, &remote).await;
    wait_until("quadros depois da autorização", || {
        !lock(&first.frames).is_empty()
    })
    .await;
    wait_until("som depois da autorização", || {
        rdpd.log().contains("WaveConfirm")
    })
    .await;
    wait_until("microfone depois da autorização", || {
        rdpd.log().contains("tom do microfone recebido")
    })
    .await;
    assert_eq!(seat.switches(), 1);
    assert!(seat.on_greeter.load(Ordering::SeqCst));

    let second = recorder(&rdpd.server);
    let session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), second.clone())
        .await
        .expect("segunda conexão no modo privado");
    wait_until("segunda autenticação comunicada ao agente", || {
        authenticated(&agent).len() == 2
    })
    .await;
    let second_remote = authenticated(&agent)[1].clone();
    assert!(
        lock(&first.disconnect).is_none(),
        "o servidor trocou a sessão sem o agente"
    );
    agent.terminate(&agent_conn, &remote, "replaced").await;
    agent.handoff(&agent_conn, &second_remote).await;
    wait_until("primeira conexão derrubada pela troca", || {
        lock(&first.disconnect).is_some()
    })
    .await;
    assert_ended_by_server(&first, DISCONNECTED_BY_OTHER_CONNECTION);
    wait_until("quadros na segunda conexão", || {
        !lock(&second.frames).is_empty()
    })
    .await;
    assert_eq!(seat.switches(), 1, "o seat já estava na tela de login");

    session.disconnect();
    wait_until("desconexão", || lock(&second.disconnect).is_some()).await;
    let log = rdpd.log();
    assert!(log.contains("seat0 na tela de login"), "{log}");
    assert!(!log.contains("nova conexão assumiu a sessão"), "{log}");
    assert_no_secrets(&log, PASSWORD);
}

/// Modo privado com o GDM (T-144), que não tem `org.freedesktop.DisplayManager`: como no "Trocar
/// usuário", a primeira conexão pede uma tela de login nova, e a seguinte ativa a que ficou aberta no
/// seat0 em vez de abrir outra.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_mode_goes_to_the_gdm_login_screen() {
    let Some(bus) = PrivateBus::start() else {
        eprintln!("dbus-daemon indisponível; teste pulado");
        return;
    };
    let agent = FakeAgent::with_password(PASSWORD);
    let agent_conn = serve_agent(&bus, agent.clone()).await;
    let seat = FakeSeat::default();
    let _seat = serve_gdm_seat(&bus, seat.clone()).await;
    let rdpd = spawn_rdpd_private(PASSWORD, &bus.address);
    let port = rdpd.server.addr.port();

    let first = recorder(&rdpd.server);
    let session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), first.clone())
        .await
        .expect("conexão no modo privado com o GDM");
    wait_until("autenticação comunicada ao agente", || {
        authenticated(&agent).len() == 1
    })
    .await;
    assert_eq!(seat.switches(), 0);
    agent.handoff(&agent_conn, &authenticated(&agent)[0]).await;
    wait_until("quadros depois da troca pelo GDM", || {
        !lock(&first.frames).is_empty()
    })
    .await;
    assert_eq!(seat.switches(), 1);
    assert_eq!(seat.activations(), 0);
    assert!(seat.on_greeter.load(Ordering::SeqCst));
    session.disconnect();
    wait_until("desconexão", || lock(&first.disconnect).is_some()).await;

    // O titular voltou para a sessão, e a tela de login aberta ficou no seat0.
    seat.on_greeter.store(false, Ordering::SeqCst);
    let second = recorder(&rdpd.server);
    let _session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), second.clone())
        .await
        .expect("segunda conexão no modo privado com o GDM");
    wait_until("segunda autenticação comunicada ao agente", || {
        authenticated(&agent).len() == 2
    })
    .await;
    agent.handoff(&agent_conn, &authenticated(&agent)[1]).await;
    wait_until("quadros na segunda conexão", || {
        !lock(&second.frames).is_empty()
    })
    .await;
    assert_eq!(seat.switches(), 1, "abriu outra tela de login");
    assert_eq!(seat.activations(), 1);
    assert!(seat.on_greeter.load(Ordering::SeqCst));
    let log = rdpd.log();
    assert!(log.contains("tela de login nova pedida ao GDM"), "{log}");
    assert!(
        log.contains("tela de login do GDM já aberta; ativada no seat0"),
        "{log}"
    );
    assert_no_secrets(&log, PASSWORD);
}

/// Fora do KDE o modo privado não tem como funcionar: o Mutter para de desenhar a sessão fora da tela
/// física. A conexão autorizada é recusada sem tirar a sessão de quem está no computador.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_mode_outside_kde_never_touches_the_physical_screen() {
    let Some(bus) = PrivateBus::start() else {
        eprintln!("dbus-daemon indisponível; teste pulado");
        return;
    };
    let agent = FakeAgent::with_password(PASSWORD);
    let agent_conn = serve_agent(&bus, agent.clone()).await;
    let seat = FakeSeat::default();
    let _seat = serve_gdm_seat(&bus, seat.clone()).await;
    let rdpd = spawn_rdpd_private_in_gnome(PASSWORD, &bus.address);
    let port = rdpd.server.addr.port();

    let recorder = recorder(&rdpd.server);
    let _session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), recorder.clone())
        .await
        .expect("conexão no modo privado numa sessão do GNOME");
    wait_until("autenticação comunicada ao agente", || {
        authenticated(&agent).len() == 1
    })
    .await;
    agent.handoff(&agent_conn, &authenticated(&agent)[0]).await;
    wait_until("conexão recusada", || lock(&recorder.disconnect).is_some()).await;
    assert_ended_by_server(&recorder, SERVER_DENIED_CONNECTION);
    assert!(lock(&recorder.frames).is_empty());
    assert_eq!(seat.switches() + seat.activations(), 0);
    assert!(!seat.on_greeter.load(Ordering::SeqCst));
    let log = rdpd.log();
    assert!(
        log.contains("o modo privado só funciona na sessão do KDE Plasma"),
        "{log}"
    );
    assert_no_secrets(&log, PASSWORD);
}

/// Privado e compartilhado da mesma conta no mesmo servidor (T-198), cada porta com o seu modo e uma
/// conexão por vez. A de outro modo é recusada com o motivo enquanto a primeira está no ar, sem chegar ao
/// agente nem à tela física; depois que a primeira sai, ela entra.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_and_private_ports_take_turns() {
    let Some(bus) = PrivateBus::start() else {
        eprintln!("dbus-daemon indisponível; teste pulado");
        return;
    };
    let agent = FakeAgent::with_password(PASSWORD);
    let agent_conn = serve_agent(&bus, agent.clone()).await;
    let seat = FakeSeat::default();
    let _seat = serve_seat(&bus, seat.clone()).await;
    let rdpd = spawn_rdpd_shared_and_private(PASSWORD, &bus.address);
    let [shared_port, private_port] = rdpd.server.ports[..] else {
        panic!("duas portas: {:?}", rdpd.server.ports);
    };

    let shared = recorder(&rdpd.server);
    let shared_session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", shared_port, PASSWORD), shared.clone())
        .await
        .expect("conexão compartilhada");
    wait_until("quadros no compartilhado", || {
        !lock(&shared.frames).is_empty()
    })
    .await;

    let refused = recorder(&rdpd.server);
    let _refused_session = FreeRdpEngine::new()
        .connect(
            request("127.0.0.1", private_port, PASSWORD),
            refused.clone(),
        )
        .await
        .expect("conexão privada");
    wait_until("recusa do privado", || lock(&refused.disconnect).is_some()).await;
    assert_ended_by_server(&refused, SERVER_DENIED_CONNECTION);
    assert!(lock(&refused.frames).is_empty());
    assert!(lock(&shared.disconnect).is_none(), "o compartilhado caiu");
    assert_eq!(authenticated(&agent).len(), 1, "a recusa chegou ao agente");
    assert_eq!(seat.switches(), 0);

    shared_session.disconnect();
    wait_until("saída do compartilhado", || {
        lock(&shared.disconnect).is_some()
    })
    .await;
    let private = recorder(&rdpd.server);
    let _private_session = FreeRdpEngine::new()
        .connect(
            request("127.0.0.1", private_port, PASSWORD),
            private.clone(),
        )
        .await
        .expect("conexão privada na vez dela");
    wait_until("autenticação do privado comunicada ao agente", || {
        authenticated(&agent).len() == 2
    })
    .await;
    agent.handoff(&agent_conn, &authenticated(&agent)[1]).await;
    wait_until("quadros no privado", || !lock(&private.frames).is_empty()).await;
    assert_eq!(seat.switches(), 1);

    let late = recorder(&rdpd.server);
    let _late_session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", shared_port, PASSWORD), late.clone())
        .await
        .expect("conexão compartilhada com o privado no ar");
    wait_until("recusa do compartilhado", || {
        lock(&late.disconnect).is_some()
    })
    .await;
    assert_ended_by_server(&late, SERVER_DENIED_CONNECTION);
    assert!(lock(&late.frames).is_empty(), "a recusada recebeu tela");
    assert!(lock(&private.disconnect).is_none(), "o privado caiu");
    let log = rdpd.log();
    assert!(log.contains("a sessão está no ar pelo outro modo"), "{log}");
    assert_no_secrets(&log, PASSWORD);
}

/// Um endpoint com os dois modos (T-255): o cliente diz o modo no MCS Connect Initial. O compartilhado
/// pedido entra sem esperar o agente nem trocar a tela física; quem não pede fica com o padrão da porta, o
/// privado, que espera a liberação do agente.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_port_serves_the_mode_the_client_asks_for() {
    let Some(bus) = PrivateBus::start() else {
        eprintln!("dbus-daemon indisponível; teste pulado");
        return;
    };
    let agent = FakeAgent::with_password(PASSWORD);
    let agent_conn = serve_agent(&bus, agent.clone()).await;
    let seat = FakeSeat::default();
    let _seat = serve_seat(&bus, seat.clone()).await;
    let rdpd = spawn_rdpd_both_modes(PASSWORD, &bus.address);
    let port = rdpd.server.addr.port();
    let asking_shared = || {
        let mut req = request("127.0.0.1", port, PASSWORD);
        req.mode = Some(SessionMode::SharedAssistance);
        req
    };

    let shared = recorder(&rdpd.server);
    let session = FreeRdpEngine::new()
        .connect(asking_shared(), shared.clone())
        .await
        .expect("conexão compartilhada pedida");
    wait_until("quadros no compartilhado", || {
        !lock(&shared.frames).is_empty()
    })
    .await;
    session.disconnect();
    wait_until("saída do compartilhado", || {
        lock(&shared.disconnect).is_some()
    })
    .await;
    let mut expected = vec!["authenticated:SHARED_ASSISTANCE"];

    #[cfg(feature = "ironrdp")]
    {
        let iron = recorder(&rdpd.server);
        let session = everydesk_rdp::iron::IronRdpEngine::new()
            .connect(asking_shared(), iron.clone())
            .await
            .expect("conexão compartilhada pedida pelo IronRDP");
        wait_until("quadros no compartilhado pelo IronRDP", || {
            !lock(&iron.frames).is_empty()
        })
        .await;
        session.disconnect();
        wait_until("saída do IronRDP", || lock(&iron.disconnect).is_some()).await;
        expected.push("authenticated:SHARED_ASSISTANCE");
    }
    assert_eq!(seat.switches(), 0, "o compartilhado trocou a tela física");

    let private = recorder(&rdpd.server);
    let _private_session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), private.clone())
        .await
        .expect("conexão sem pedido de modo");
    expected.push("authenticated:PRIVATE_EXISTING");
    wait_until("autenticação do privado comunicada ao agente", || {
        authenticated(&agent).len() == expected.len()
    })
    .await;
    assert!(
        lock(&private.frames).is_empty(),
        "o privado não espera o agente"
    );
    let remote = authenticated(&agent).last().cloned().unwrap();
    agent.handoff(&agent_conn, &remote).await;
    wait_until("quadros no privado", || !lock(&private.frames).is_empty()).await;
    assert_eq!(seat.switches(), 1);
    let kinds: Vec<String> = (agent.kinds().into_iter())
        .filter(|kind| kind.starts_with("authenticated"))
        .collect();
    assert_eq!(kinds, expected);
    let log = rdpd.log();
    assert!(log.contains("modo pedido pelo cliente"), "{log}");
    assert_no_secrets(&log, PASSWORD);
}

/// Depois de um acesso privado, o monitor está na tela de login (T-267): o compartilhado espera o agente trazer
/// a sessão de volta antes de abrir a captura. Se ela não volta (outra pessoa no monitor), ele é recusado com
/// o motivo, em vez de cair e reconectar sem parar.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_mode_waits_for_the_session_on_the_physical_screen() {
    let Some(bus) = PrivateBus::start() else {
        eprintln!("dbus-daemon indisponível; teste pulado");
        return;
    };
    let agent = FakeAgent::with_password(PASSWORD);
    let _agent_conn = serve_agent(&bus, agent.clone()).await;
    let seat = FakeSeat::default();
    seat.on_greeter.store(true, Ordering::SeqCst);
    let _seat = serve_seat(&bus, seat.clone()).await;
    let rdpd = spawn_rdpd_with_agent(PASSWORD, &bus.address);
    let port = rdpd.server.addr.port();

    let waiting = recorder(&rdpd.server);
    let _waiting_session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), waiting.clone())
        .await
        .expect("conexão compartilhada");
    wait_until("autenticação comunicada ao agente", || {
        authenticated(&agent).len() == 1
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        lock(&waiting.frames).is_empty(),
        "quadro com a sessão fora da tela física"
    );

    // Quem espera cede a vez na hora, sem segurar a conexão nova pelo resto do prazo.
    let next = recorder(&rdpd.server);
    let session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), next.clone())
        .await
        .expect("segunda conexão compartilhada");
    wait_until("troca da que esperava", || {
        lock(&waiting.disconnect).is_some()
    })
    .await;
    assert_ended_by_server(&waiting, DISCONNECTED_BY_OTHER_CONNECTION);
    assert!(lock(&waiting.frames).is_empty());

    seat.on_greeter.store(false, Ordering::SeqCst);
    wait_until("quadros com a sessão de volta", || {
        !lock(&next.frames).is_empty()
    })
    .await;
    assert!(lock(&next.disconnect).is_none());
    session.disconnect();
    wait_until("saída da segunda", || lock(&next.disconnect).is_some()).await;

    seat.on_greeter.store(true, Ordering::SeqCst);
    let refused = recorder(&rdpd.server);
    let started = Instant::now();
    let _session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), refused.clone())
        .await
        .expect("conexão compartilhada sem a sessão na tela");
    while lock(&refused.disconnect).is_none() {
        assert!(started.elapsed() < Duration::from_secs(30), "sem recusa");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_ended_by_server(&refused, SERVER_DENIED_CONNECTION);
    assert!(lock(&refused.frames).is_empty(), "a recusada recebeu tela");
    assert_eq!(seat.switches() + seat.activations(), 0);
    let log = rdpd.log();
    assert!(
        log.contains("a sessão do titular não apareceu no seat0"),
        "{log}"
    );
    assert_no_secrets(&log, PASSWORD);
}

/// Pedido de um modo que a porta não oferece (T-255): negado depois da conta conferida, com o motivo, sem
/// chegar ao agente nem à tela física. Ele nunca é trocado pelo modo da porta.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mode_the_port_does_not_offer_is_refused() {
    let Some(bus) = PrivateBus::start() else {
        eprintln!("dbus-daemon indisponível; teste pulado");
        return;
    };
    let agent = FakeAgent::with_password(PASSWORD);
    let _agent_conn = serve_agent(&bus, agent.clone()).await;
    let seat = FakeSeat::default();
    let _seat = serve_seat(&bus, seat.clone()).await;
    let rdpd = spawn_rdpd_with_agent(PASSWORD, &bus.address);
    let port = rdpd.server.addr.port();

    let refused = recorder(&rdpd.server);
    let mut req = request("127.0.0.1", port, PASSWORD);
    req.mode = Some(SessionMode::PrivateExisting);
    let _session = FreeRdpEngine::new()
        .connect(req, refused.clone())
        .await
        .expect("conexão até a recusa");
    wait_until("recusa do modo", || lock(&refused.disconnect).is_some()).await;
    assert_ended_by_server(&refused, SERVER_DENIED_CONNECTION);
    assert!(lock(&refused.frames).is_empty(), "a recusada recebeu tela");
    assert!(
        authenticated(&agent).is_empty(),
        "a recusa chegou ao agente"
    );
    assert_eq!(seat.switches() + seat.activations(), 0);
    let log = rdpd.log();
    assert!(
        log.contains("o cliente pediu um modo que esta porta não oferece"),
        "{log}"
    );
    assert_no_secrets(&log, PASSWORD);
}

/// Tentativa negada pelo agente no modo privado: o cliente fica sabendo por quê, e a tela física segue
/// com quem está no computador.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denied_private_connection_never_touches_the_physical_screen() {
    let Some(bus) = PrivateBus::start() else {
        eprintln!("dbus-daemon indisponível; teste pulado");
        return;
    };
    let agent = FakeAgent::with_password(PASSWORD);
    let agent_conn = serve_agent(&bus, agent.clone()).await;
    let seat = FakeSeat::default();
    let _seat = serve_seat(&bus, seat.clone()).await;
    let rdpd = spawn_rdpd_private(PASSWORD, &bus.address);
    let port = rdpd.server.addr.port();

    let recorder = recorder(&rdpd.server);
    let _session = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), recorder.clone())
        .await
        .expect("conexão no modo privado");
    wait_until("autenticação comunicada ao agente", || {
        authenticated(&agent).len() == 1
    })
    .await;
    let remote = authenticated(&agent)[0].clone();
    agent.terminate(&agent_conn, &remote, "denied").await;
    wait_until("conexão recusada pelo agente", || {
        lock(&recorder.disconnect).is_some()
    })
    .await;
    assert_ended_by_server(&recorder, SERVER_DENIED_CONNECTION);
    assert!(lock(&recorder.frames).is_empty());
    assert_eq!(seat.switches(), 0);
    assert!(!seat.on_greeter.load(Ordering::SeqCst));
    assert_no_secrets(&rdpd.log(), PASSWORD);
}

/// Senha errada em sequência põe a origem em espera antes da conferência pelo agente; passada a espera, a
/// senha certa entra e zera a contagem. As conexões que o FreeRDP refaz sozinho, cortadas pela espera
/// ou recusadas na negociação, não contam.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_failures_put_the_origin_on_hold() {
    let Some(bus) = PrivateBus::start() else {
        eprintln!("dbus-daemon indisponível; teste pulado");
        return;
    };
    let agent = FakeAgent::with_password(PASSWORD);
    let _agent = serve_agent(&bus, agent.clone()).await;
    let _seat = serve_seat(&bus, FakeSeat::default()).await;
    let rdpd = spawn_rdpd_with_agent(PASSWORD, &bus.address);
    let port = rdpd.server.addr.port();
    let refusals = || {
        rdpd.log()
            .lines()
            .filter(|l| l.contains("conexão encerrada com erro") && l.contains("senha recusada"))
            .count()
    };
    // O agente só fica sabendo da saída depois que o servidor contou a falha.
    let settled = || {
        let kinds = agent.kinds();
        let count = |kind: &str| kinds.iter().filter(|k| *k == kind).count();
        count("connected") == count("disconnected")
    };
    let wrong = |expected: usize| {
        let rdpd = &rdpd;
        async move {
            let err = FreeRdpEngine::new()
                .connect(
                    request("127.0.0.1", port, "senha-errada"),
                    recorder(&rdpd.server),
                )
                .await
                .unwrap_err();
            assert_eq!(err, ConnectError::Auth(ReasonCode::AuthFailed));
            wait_until("recusa contada pelo servidor", || {
                refusals() >= expected && settled()
            })
            .await;
        }
    };
    // Três falhas não custam nada; a quarta abre a primeira espera, de 2 s.
    for attempt in 1..=4 {
        wrong(attempt).await;
    }
    assert_eq!(rdpd.log().matches("origem em espera origin=").count(), 1);
    assert_eq!(
        agent.policy.load(Ordering::SeqCst),
        0,
        "conexão recusada no CredSSP chegou à política dos canais"
    );

    let asked = agent.requests.load(Ordering::SeqCst);
    let held = FreeRdpEngine::new()
        .connect(request("127.0.0.1", port, PASSWORD), recorder(&rdpd.server))
        .await
        .unwrap_err();
    assert!(
        matches!(held, ConnectError::Network(_)),
        "origem em espera deveria ter a conexão cortada, veio {held:?}"
    );
    assert_eq!(
        agent.requests.load(Ordering::SeqCst),
        asked,
        "origem em espera chegou à conferência pelo agente"
    );

    let mut entered = None;
    for _ in 0..40 * slow_factor() {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let recorder = recorder(&rdpd.server);
        if let Ok(session) = FreeRdpEngine::new()
            .connect(request("127.0.0.1", port, PASSWORD), recorder.clone())
            .await
        {
            entered = Some((session, recorder));
            break;
        }
    }
    let (session, recorder) = entered.expect("senha certa depois da espera");
    // O `connect` volta antes de o servidor passar pelo PAM, que é quem zera a contagem.
    wait_until("quadros depois da espera", || {
        !lock(&recorder.frames).is_empty()
    })
    .await;
    assert_eq!(agent.policy.load(Ordering::SeqCst), 1);
    session.disconnect();
    wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
    // Contagem zerada: a quinta senha errada é a primeira de novo e não abre espera.
    wrong(5).await;
    let log = rdpd.log();
    assert_eq!(log.matches("origem em espera origin=").count(), 1, "{log}");
    assert_no_secrets(&log, PASSWORD);
}
