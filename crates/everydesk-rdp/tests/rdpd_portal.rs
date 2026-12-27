//! Servidor próprio com tela, entrada (T-183), área de transferência (T-189) e os monitores dos dois modos
//! (T-190) reais: o motor FreeRDP do cliente contra o `everydesk-rdpd --display portal`, dentro do KWin
//! aninhado que `lab/nested-kwin/portal-e2e.sh` sobe com a pré-autorização do portal, a janela de prova
//! em tela cheia e o teclado ABNT2: com uma saída, e com duas para o modo compartilhado com vários
//! monitores. Fora dele os testes ficam ignorados.
#![cfg(feature = "freerdp")]

mod support;

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use everydesk_rdp::freerdp::FreeRdpEngine;
use everydesk_rdp::{
    InputEvent, Monitor, MonitorLayout, MouseButton, RdpEngine, Scancode, SessionHandle,
};
use support::*;

/// Cor da janela de prova (`probe.py`), em BGRA.
const PROBE: [u8; 4] = [0x90, 0x20, 0xD0, 0xFF];
/// Monitor virtual do KWin aninhado (`portal-e2e.sh`). Difere do tamanho que o servidor anuncia antes
/// da primeira captura, 1024×768, para o teste passar pelo redimensionamento.
const SCREEN: (u16, u16) = (1280, 800);

fn probe_log() -> String {
    let path =
        std::env::var("EVERYDESK_PROBE_LOG").expect("rode por lab/nested-kwin/portal-e2e.sh");
    std::fs::read_to_string(path).unwrap_or_default()
}

/// O RemoteFX perde um pouco de cor nos blocos.
fn close_to(pixel: [u8; 4], want: [u8; 4]) -> bool {
    pixel
        .iter()
        .zip(want)
        .take(3)
        .all(|(got, want)| got.abs_diff(want) <= 12)
}

/// Como `wait_until`, mas a falha mostra o registro da janela de prova e o fim do log do servidor.
async fn expect(what: &str, rdpd: &Rdpd, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5 * u64::from(slow_factor()));
    while !condition() {
        assert!(
            Instant::now() < deadline,
            "tempo esgotado esperando: {what}\n--- janela de prova\n{}\n--- everydesk-rdpd\n{}",
            probe_log(),
            tail(&rdpd.log(), 80)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn tail(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

/// Fora do KWin aninhado, o portal e a área de transferência seriam os da sessão de quem roda.
fn assert_nested() {
    let display = std::env::var("WAYLAND_DISPLAY").unwrap_or_default();
    assert!(
        display.starts_with("wayland-everydesk-"),
        "rode por lab/nested-kwin/portal-e2e.sh (WAYLAND_DISPLAY={display:?})"
    );
}

/// O agente falso nega som e microfone (ver `spawn_rdpd_on_portal`).
fn agent_without_sound() -> FakeAgent {
    let agent = FakeAgent::with_password(PASSWORD);
    *lock(&agent.denied) = vec!["audio_out", "microphone_in"];
    agent
}

async fn on_portal() -> (PrivateBus, [zbus::Connection; 2], Rdpd) {
    assert_nested();
    let bus = PrivateBus::start().expect("dbus-daemon do agente falso");
    let served = [
        serve_agent(&bus, agent_without_sound()).await,
        serve_seat(&bus, FakeSeat::default()).await,
    ];
    let rdpd = spawn_rdpd_on_portal(PASSWORD, &bus.address);
    (bus, served, rdpd)
}

/// A tela do cliente no tamanho `size`, com a janela de prova no centro. Pixels de antes do último
/// redimensionamento são de outra superfície.
fn shows_probe(recorder: &Recorder, size: (u16, u16)) -> bool {
    shows_probe_at(recorder, size, &[(size.0 / 2, size.1 / 2)])
}

/// Como `shows_probe`, com uma janela de prova em cada ponto.
fn shows_probe_at(recorder: &Recorder, size: (u16, u16), points: &[(u16, u16)]) -> bool {
    let frames = lock(&recorder.frames);
    let Some(last) = frames.last().map(|f| (f.surface_width, f.surface_height)) else {
        return false;
    };
    let start = frames
        .iter()
        .rposition(|f| (f.surface_width, f.surface_height) != last)
        .map_or(0, |i| i + 1);
    last == size
        && points
            .iter()
            .all(|&(x, y)| pixel_at(&frames[start..], x, y).is_some_and(|p| close_to(p, PROBE)))
}

fn click(session: &dyn SessionHandle, x: u16, y: u16) {
    session.send_input(InputEvent::MouseMove { x, y });
    for pressed in [true, false] {
        session.send_input(InputEvent::MouseButton {
            button: MouseButton::Left,
            pressed,
        });
    }
}

/// A tecla "a".
fn type_a(session: &dyn SessionHandle) {
    for pressed in [true, false] {
        session.send_input(InputEvent::Key {
            scancode: Scancode::new(0x1E, false),
            pressed,
        });
    }
}

/// Layout do cliente com o primeiro monitor como principal: esquerda, topo, largura e altura de cada um.
fn layout(monitors: &[(i32, i32, u32, u32)]) -> MonitorLayout {
    MonitorLayout {
        monitors: monitors
            .iter()
            .enumerate()
            .map(|(i, &(left, top, width, height))| Monitor {
                left,
                top,
                width,
                height,
                scale_percent: 100,
                primary: i == 0,
            })
            .collect(),
    }
}

/// Saída do KWin aninhado, como o `kscreen-doctor -j` a mostra.
#[derive(Debug)]
struct Output {
    name: String,
    pos: (i64, i64),
    size: (i64, i64),
}

fn kwin_outputs() -> Vec<Output> {
    let Ok(out) = Command::new("kscreen-doctor")
        .arg("-j")
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    let config: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
    let number = |value: &serde_json::Value| value.as_i64().unwrap_or(-1);
    config["outputs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|output| Output {
            name: output["name"].as_str().unwrap_or_default().to_owned(),
            pos: (number(&output["pos"]["x"]), number(&output["pos"]["y"])),
            size: (
                number(&output["size"]["width"]),
                number(&output["size"]["height"]),
            ),
        })
        .collect()
}

/// Os monitores virtuais do modo privado, um de cada tamanho e na ordem deles, quando o KWin tem só
/// esses; o de uma sessão que acabou de fechar ainda pode estar lá.
fn virtual_monitors(sizes: &[(i64, i64)]) -> Option<Vec<Output>> {
    let mut found: Vec<Output> = kwin_outputs()
        .into_iter()
        .filter(|output| output.name.contains("xdp-kde"))
        .collect();
    if found.len() != sizes.len() {
        return None;
    }
    sizes
        .iter()
        .map(|size| {
            let i = found.iter().position(|output| output.size == *size)?;
            Some(found.swap_remove(i))
        })
        .collect()
}

fn offset(from: &Output, to: &Output) -> (i64, i64) {
    (to.pos.0 - from.pos.0, to.pos.1 - from.pos.1)
}

/// Segunda janela de prova, em tela cheia num monitor do KWin; fecha com o teste.
struct VirtualProbe {
    child: Child,
    log: tempfile::NamedTempFile,
}

impl VirtualProbe {
    /// No monitor virtual do modo privado: o portal do KDE dá a ele o conector
    /// Virtual-virtual-xdp-kde-<app>.
    fn start() -> Self {
        Self::on("xdp-kde")
    }

    /// No monitor cujo conector contém `connector`, ou é igual a ele com "=" na frente.
    fn on(connector: &str) -> Self {
        let log = tempfile::NamedTempFile::new().expect("registro da janela de prova");
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/nested-kwin/probe.py");
        let child = Command::new("python3")
            .arg(script)
            .arg(log.path())
            .arg(connector)
            .spawn()
            .expect("janela de prova");
        Self { child, log }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.log.path()).unwrap_or_default()
    }
}

impl Drop for VirtualProbe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn assert_without_sound(log: &str) {
    assert!(log.contains("audio_out: false, microphone_in: false"));
    assert!(!log.contains("fonte virtual"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "roda dentro do KWin aninhado: lab/nested-kwin/portal-e2e.sh"]
async fn screen_and_abnt2_input_go_through_the_portal() {
    let (_bus, _agent, rdpd) = on_portal().await;
    let recorder = Arc::new(Recorder {
        pinned: Some(rdpd.server.fingerprint.clone()),
        ..Recorder::default()
    });
    let session = FreeRdpEngine::new()
        .connect(
            request("localhost", rdpd.server.addr.port(), PASSWORD),
            recorder.clone(),
        )
        .await
        .unwrap_or_else(|e| panic!("conexão: {e:?}\n{}", tail(&rdpd.log(), 80)));

    // O servidor anuncia um tamanho provisório e redimensiona para o do monitor na primeira captura.
    expect(
        "tela do KWin no tamanho real, com a janela de prova",
        &rdpd,
        || shows_probe(&recorder, SCREEN),
    )
    .await;

    // O clique primeiro dá o foco à janela de prova, que um teste anterior pode ter tirado.
    click(session.as_ref(), 300, 200);
    // "a", e as duas teclas a mais do ABNT2: "/?" ao lado do Shift direito e "\|" ao lado do esquerdo.
    for code in [0x1E, 0x73, 0x56] {
        for pressed in [true, false] {
            session.send_input(InputEvent::Key {
                scancode: Scancode::new(code, false),
                pressed,
            });
        }
    }
    expect(
        "teclas com o layout ABNT2 e clique na janela de prova",
        &rdpd,
        || {
            let log = probe_log();
            ["key a ", "key slash ", "key backslash ", "button 1 300 200"]
                .iter()
                .all(|line| log.contains(line))
        },
    )
    .await;

    session.disconnect();
    expect("desconexão", &rdpd, || {
        lock(&recorder.disconnect).is_some()
    })
    .await;
    expect("sessão do portal encerrada com a conexão", &rdpd, || {
        rdpd.log().contains("sessão do portal encerrada")
    })
    .await;
    let log = rdpd.log();
    assert!(log.contains("senha delegada conferida pelo PAM"));
    assert!(log.contains("sessão do portal iniciada"));
    assert_without_sound(&log);
    assert_no_secrets(&log, PASSWORD);
}

/// O que o `wl-copy` põe na sessão chega ao cliente, e o que o cliente copia sai no `wl-paste`, cada lado
/// com as suas quebras de linha.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "roda dentro do KWin aninhado: lab/nested-kwin/portal-e2e.sh"]
async fn clipboard_text_goes_both_ways_through_the_portal() {
    let (_bus, _agent, rdpd) = on_portal().await;
    let recorder = Arc::new(Recorder {
        pinned: Some(rdpd.server.fingerprint.clone()),
        ..Recorder::default()
    });
    let req = with_clipboard(request("localhost", rdpd.server.addr.port(), PASSWORD));
    let session = FreeRdpEngine::new()
        .connect(req, recorder.clone())
        .await
        .unwrap_or_else(|e| panic!("conexão: {e:?}\n{}", tail(&rdpd.log(), 80)));
    expect(
        "área de transferência liberada pelo portal",
        &rdpd,
        || rdpd.log().contains("clipboard=true"),
    )
    .await;

    // Em primeiro plano, o wl-copy fica com a seleção até outro dono tomá-la, e aí sai.
    let mut copy = Command::new("wl-copy")
        .args(["--foreground", "--type", "text/plain;charset=utf-8", "--"])
        .arg(HOST_TEXT.replace("\r\n", "\n"))
        .spawn()
        .expect("wl-copy");
    expect("texto da sessão no cliente", &rdpd, || {
        lock(&recorder.clipboard)
            .iter()
            .any(|text| text == HOST_TEXT)
    })
    .await;

    session
        .clipboard()
        .send_text(CLIENT_TEXT.to_owned())
        .unwrap();
    expect("seleção da sessão tomada pelo portal", &rdpd, || {
        copy.try_wait().expect("wl-copy").is_some()
    })
    .await;
    let mut paste = Command::new("wl-paste")
        .args(["--no-newline", "--type", "text/plain;charset=utf-8"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("wl-paste");
    expect("colagem na sessão", &rdpd, || {
        paste.try_wait().expect("wl-paste").is_some()
    })
    .await;
    let pasted = paste.wait_with_output().expect("saída do wl-paste");
    assert!(pasted.status.success());
    assert_eq!(
        String::from_utf8_lossy(&pasted.stdout),
        CLIENT_TEXT.replace("\r\n", "\n")
    );

    session.disconnect();
    expect("desconexão", &rdpd, || {
        lock(&recorder.disconnect).is_some()
    })
    .await;
    let log = rdpd.log();
    assert_without_sound(&log);
    assert_no_clipboard_text(&log);
    assert_no_secrets(&log, PASSWORD);
}

/// Modo privado (T-190): o monitor virtual nasce no tamanho que o cliente pede e acompanha o layout novo
/// sem reconectar. O clique cai no lugar antes e depois, porque o espaço lógico do monitor virtual é o
/// dos pixels do quadro.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "roda dentro do KWin aninhado: lab/nested-kwin/portal-e2e.sh"]
async fn private_virtual_monitor_follows_the_client_size() {
    assert_nested();
    let bus = PrivateBus::start().expect("dbus-daemon do agente falso");
    let agent = agent_without_sound();
    let agent_conn = serve_agent(&bus, agent.clone()).await;
    let seat = FakeSeat::default();
    let _seat = serve_seat(&bus, seat.clone()).await;
    let rdpd = spawn_rdpd_private_on_portal(PASSWORD, &bus.address);
    let recorder = Arc::new(Recorder {
        pinned: Some(rdpd.server.fingerprint.clone()),
        ..Recorder::default()
    });
    let mut req = request("localhost", rdpd.server.addr.port(), PASSWORD);
    req.desktop.width = 1600;
    req.desktop.height = 900;
    let session = FreeRdpEngine::new()
        .connect(req, recorder.clone())
        .await
        .unwrap_or_else(|e| panic!("conexão: {e:?}\n{}", tail(&rdpd.log(), 80)));
    expect("autenticação comunicada ao agente", &rdpd, || {
        authenticated(&agent).len() == 1
    })
    .await;
    agent.handoff(&agent_conn, &authenticated(&agent)[0]).await;

    let probe = VirtualProbe::start();
    expect(
        "monitor virtual no tamanho pedido, com a janela de prova",
        &rdpd,
        || shows_probe(&recorder, (1600, 900)),
    )
    .await;
    assert_eq!(seat.switches(), 1);
    assert!(
        !rdpd.log().contains("tela redimensionada"),
        "o monitor virtual nasceu em outro tamanho\n{}",
        tail(&rdpd.log(), 80)
    );
    click(session.as_ref(), 300, 200);
    expect(
        "clique na posição certa do monitor virtual",
        &rdpd,
        || probe.log().contains("button 1 300 200"),
    )
    .await;

    session.resize(MonitorLayout::single(1280, 720, 100));
    expect(
        "monitor virtual no tamanho novo, sem reconectar",
        &rdpd,
        || shows_probe(&recorder, (1280, 720)),
    )
    .await;
    click(session.as_ref(), 1000, 600);
    expect(
        "clique na posição certa depois do redimensionamento",
        &rdpd,
        || probe.log().contains("button 1 1000 600"),
    )
    .await;

    // Maior que o monitor do `Start`, além do qual o portal recusa a posição absoluta: o clique cai no
    // lugar na área nova, e o teclado segue depois dele (T-227).
    session.resize(MonitorLayout::single(1920, 1200, 100));
    expect(
        "monitor virtual maior que no início da sessão",
        &rdpd,
        || shows_probe(&recorder, (1920, 1200)),
    )
    .await;
    click(session.as_ref(), 1800, 1150);
    type_a(session.as_ref());
    expect(
        "clique na área nova do monitor e tecla depois dele",
        &rdpd,
        || {
            let log = probe.log();
            log.contains("button 1 1800 1150") && log.contains("key a ")
        },
    )
    .await;
    assert!(lock(&recorder.disconnect).is_none());

    session.disconnect();
    expect("desconexão", &rdpd, || {
        lock(&recorder.disconnect).is_some()
    })
    .await;
    expect("sessão do portal encerrada com a conexão", &rdpd, || {
        rdpd.log().contains("sessão do portal encerrada")
    })
    .await;
    let log = rdpd.log();
    assert!(
        log.contains("novo tamanho pedido ao monitor virtual"),
        "{log}"
    );
    assert_without_sound(&log);
    assert_no_secrets(&log, PASSWORD);
}

/// Modo privado com vários monitores (T-190): cada monitor do cliente vira um monitor virtual do KWin, na
/// posição relativa do layout, e o desktop do cliente é o retângulo que cobre todos. Os monitores chegam
/// na conexão, como no mstsc com "Usar todos os monitores", e mudam pelo `disp`. O clique cai na janela
/// do monitor sob ele, o teclado segue o foco, e o monitor que o cliente tira sai do KWin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "roda dentro do KWin aninhado: lab/nested-kwin/portal-e2e.sh"]
async fn private_mode_gives_each_client_monitor_its_own_virtual_monitor() {
    assert_nested();
    let bus = PrivateBus::start().expect("dbus-daemon do agente falso");
    let agent = agent_without_sound();
    let agent_conn = serve_agent(&bus, agent.clone()).await;
    let seat = FakeSeat::default();
    let _seat = serve_seat(&bus, seat.clone()).await;
    let rdpd = spawn_rdpd_private_on_portal(PASSWORD, &bus.address);
    let recorder = Arc::new(Recorder {
        pinned: Some(rdpd.server.fingerprint.clone()),
        ..Recorder::default()
    });
    // Lado a lado, o segundo mais alto que o primeiro.
    let sizes = [(1280, 720), (1024, 768)];
    let side_by_side = layout(&[(0, 0, 1280, 720), (1280, 0, 1024, 768)]);
    let mut req = request("localhost", rdpd.server.addr.port(), PASSWORD);
    req.monitors = Some(side_by_side.clone());
    let session = FreeRdpEngine::new()
        .connect(req, recorder.clone())
        .await
        .unwrap_or_else(|e| panic!("conexão: {e:?}\n{}", tail(&rdpd.log(), 80)));
    expect("autenticação comunicada ao agente", &rdpd, || {
        authenticated(&agent).len() == 1
    })
    .await;
    agent.handoff(&agent_conn, &authenticated(&agent)[0]).await;

    let mut found = None;
    expect(
        "dois monitores virtuais no KWin, lado a lado",
        &rdpd,
        || {
            found = virtual_monitors(&sizes).filter(|m| offset(&m[0], &m[1]) == (1280, 0));
            found.is_some()
        },
    )
    .await;
    let [main, extra] = <[Output; 2]>::try_from(found.unwrap()).unwrap();
    let main_probe = VirtualProbe::on(&format!("={}", main.name));
    let extra_probe = VirtualProbe::on(&format!("={}", extra.name));
    expect(
        "cada monitor no seu lugar do desktop, com a sua janela de prova",
        &rdpd,
        || shows_probe_at(&recorder, (2304, 768), &[(640, 360), (1280 + 512, 384)]),
    )
    .await;
    click(session.as_ref(), 300, 200);
    expect("clique no primeiro monitor", &rdpd, || {
        main_probe.log().contains("button 1 300 200")
    })
    .await;
    // O teclado é da sessão do primeiro monitor; o KWin o entrega à janela que o clique focou.
    click(session.as_ref(), 1280 + 100, 150);
    type_a(session.as_ref());
    expect(
        "clique no segundo monitor e tecla depois dele",
        &rdpd,
        || {
            let log = extra_probe.log();
            log.contains("button 1 100 150") && log.contains("key a ")
        },
    )
    .await;

    // O KWin põe cada monitor novo à direita; o servidor leva o segundo para baixo do primeiro.
    session.resize(layout(&[(0, 0, 1280, 720), (0, 720, 1024, 768)]));
    expect("segundo monitor embaixo do primeiro no KWin", &rdpd, || {
        virtual_monitors(&sizes).is_some_and(|m| offset(&m[0], &m[1]) == (0, 720))
    })
    .await;
    expect("desktop com um monitor embaixo do outro", &rdpd, || {
        shows_probe_at(&recorder, (1280, 1488), &[(640, 360), (512, 720 + 384)])
    })
    .await;
    click(session.as_ref(), 200, 720 + 250);
    expect("clique no segundo monitor, agora embaixo", &rdpd, || {
        extra_probe.log().contains("button 1 200 250")
    })
    .await;

    // De volta a um monitor: a sessão do segundo fecha e ele sai do KWin.
    drop(extra_probe);
    session.resize(MonitorLayout::single(1280, 720, 100));
    expect("um monitor virtual só", &rdpd, || {
        virtual_monitors(&sizes[..1]).is_some()
    })
    .await;
    expect("desktop no tamanho do monitor que ficou", &rdpd, || {
        shows_probe(&recorder, (1280, 720))
    })
    .await;
    click(session.as_ref(), 600, 500);
    expect("clique no monitor que ficou", &rdpd, || {
        main_probe.log().contains("button 1 600 500")
    })
    .await;

    // E outro monitor na conexão aberta, de novo ao lado.
    session.resize(side_by_side);
    let mut found = None;
    expect("segundo monitor de volta ao KWin, ao lado", &rdpd, || {
        found = virtual_monitors(&sizes).filter(|m| offset(&m[0], &m[1]) == (1280, 0));
        found.is_some()
    })
    .await;
    let [_, extra] = <[Output; 2]>::try_from(found.unwrap()).unwrap();
    let extra_probe = VirtualProbe::on(&format!("={}", extra.name));
    expect("os dois monitores de novo no desktop", &rdpd, || {
        shows_probe_at(&recorder, (2304, 768), &[(640, 360), (1280 + 512, 384)])
    })
    .await;
    click(session.as_ref(), 1280 + 300, 400);
    expect("clique no segundo monitor que voltou", &rdpd, || {
        extra_probe.log().contains("button 1 300 400")
    })
    .await;
    assert_eq!(seat.switches(), 1);
    assert!(lock(&recorder.disconnect).is_none());

    session.disconnect();
    expect("desconexão", &rdpd, || {
        lock(&recorder.disconnect).is_some()
    })
    .await;
    expect("sessão do portal encerrada com a conexão", &rdpd, || {
        rdpd.log().contains("sessão do portal encerrada")
    })
    .await;
    let log = rdpd.log();
    assert!(log.contains("monitores do cliente na conexão"), "{log}");
    assert!(
        log.contains("monitores virtuais na posição do layout do cliente"),
        "{log}"
    );
    assert_without_sound(&log);
    assert_no_secrets(&log, PASSWORD);
}

/// Modo compartilhado com duas saídas no KWin (T-190): o cliente vê as duas lado a lado, onde o
/// compositor as põe, e o clique em cada uma cai na janela dela. A segunda rodada do `portal-e2e.sh`
/// sobe o KWin com as duas saídas e a janela de prova principal na primeira.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "roda dentro do KWin aninhado com duas saídas: lab/nested-kwin/portal-e2e.sh"]
async fn shared_mode_shows_every_physical_monitor() {
    let (_bus, _agent, rdpd) = on_portal().await;
    let second = VirtualProbe::on("=Virtual-1");
    let recorder = Arc::new(Recorder {
        pinned: Some(rdpd.server.fingerprint.clone()),
        ..Recorder::default()
    });
    let session = FreeRdpEngine::new()
        .connect(
            request("localhost", rdpd.server.addr.port(), PASSWORD),
            recorder.clone(),
        )
        .await
        .unwrap_or_else(|e| panic!("conexão: {e:?}\n{}", tail(&rdpd.log(), 80)));
    let (width, height) = SCREEN;
    expect(
        "as duas saídas lado a lado, cada uma com a sua janela de prova",
        &rdpd,
        || {
            shows_probe_at(
                &recorder,
                (2 * width, height),
                &[(width / 2, height / 2), (width + width / 2, height / 2)],
            )
        },
    )
    .await;
    click(session.as_ref(), 300, 200);
    expect("clique na primeira saída", &rdpd, || {
        probe_log().contains("button 1 300 200")
    })
    .await;
    click(session.as_ref(), width + 400, 500);
    expect("clique na segunda saída", &rdpd, || {
        second.log().contains("button 1 400 500")
    })
    .await;

    session.disconnect();
    expect("desconexão", &rdpd, || {
        lock(&recorder.disconnect).is_some()
    })
    .await;
    expect("sessão do portal encerrada com a conexão", &rdpd, || {
        rdpd.log().contains("sessão do portal encerrada")
    })
    .await;
    let log = rdpd.log();
    assert_without_sound(&log);
    assert_no_secrets(&log, PASSWORD);
}
