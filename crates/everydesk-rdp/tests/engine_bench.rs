//! T-005: comparação FreeRDP × IronRDP em loopback contra o mesmo servidor de teste. Mede tempo
//! de conexão (TLS + NLA + sequência), quadros/s, megapixels/s e CPU do processo do cliente (o
//! servidor roda em outro processo e não entra na conta). É indicativo: o servidor manda bitmap
//! sem compressão; codecs (AVC/Progressive) só aparecem contra servidores reais.
//!
//! `cargo test -p everydesk-rdp --features freerdp,ironrdp --test engine_bench -- --ignored --nocapture`
#![cfg(all(feature = "freerdp", feature = "ironrdp"))]

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use everydesk_rdp::freerdp::FreeRdpEngine;
use everydesk_rdp::iron::IronRdpEngine;
use everydesk_rdp::testing::{TestServerOptions, spawn_test_server};
use everydesk_rdp::{MonitorLayout, RdpEngine};
use support::*;

const CONNECTS: u32 = 5;
const WINDOW: Duration = Duration::from_secs(5);

fn cpu_seconds() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    // Campos 14 e 15 (utime, stime) depois do nome do processo entre parênteses.
    let after = stat.rsplit_once(')').map_or("", |(_, rest)| rest);
    let fields: Vec<&str> = after.split_whitespace().collect();
    let ticks: f64 = fields
        .get(11..13)
        .map(|f| f.iter().filter_map(|v| v.parse::<f64>().ok()).sum())
        .unwrap_or(0.0);
    ticks / 100.0
}

struct Row {
    engine: &'static str,
    connect_ms: f64,
    fps: f64,
    mpix_s: f64,
    cpu_pct: f64,
}

async fn measure(engine: Arc<dyn RdpEngine>, name: &'static str) -> Row {
    let server = spawn_test_server(&TestServerOptions {
        size: Some((1280, 720)),
        block: Some((0, 0, 256)),
        interval_ms: Some(5),
        ..TestServerOptions::default()
    });
    let mut connect_total = Duration::ZERO;
    for _ in 0..CONNECTS {
        let recorder = Arc::new(Recorder {
            pinned: Some(server.fingerprint.clone()),
            ..Recorder::default()
        });
        let started = Instant::now();
        let session = engine
            .connect(
                request("127.0.0.1", server.addr.port(), PASSWORD),
                recorder.clone(),
            )
            .await
            .expect("conexão no loopback");
        connect_total += started.elapsed();
        session.disconnect();
        wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
    }

    let recorder = Arc::new(Recorder {
        pinned: Some(server.fingerprint.clone()),
        ..Recorder::default()
    });
    let session = engine
        .connect(
            request("127.0.0.1", server.addr.port(), PASSWORD),
            recorder.clone(),
        )
        .await
        .expect("conexão no loopback");
    session.resize(MonitorLayout::single(1280, 720, 100));
    tokio::time::sleep(Duration::from_millis(500)).await;
    lock(&recorder.frames).clear();
    let cpu_before = cpu_seconds();
    let started = Instant::now();
    tokio::time::sleep(WINDOW).await;
    let elapsed = started.elapsed().as_secs_f64();
    let cpu = cpu_seconds() - cpu_before;
    let (frames, pixels) = {
        let frames = lock(&recorder.frames);
        let pixels: usize = frames
            .iter()
            .flat_map(|f| f.regions.iter())
            .map(|r| usize::from(r.rect.width) * usize::from(r.rect.height))
            .sum();
        (frames.len(), pixels)
    };
    session.disconnect();
    wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
    Row {
        engine: name,
        connect_ms: connect_total.as_secs_f64() * 1000.0 / f64::from(CONNECTS),
        fps: frames as f64 / elapsed,
        mpix_s: pixels as f64 / elapsed / 1_000_000.0,
        cpu_pct: cpu / elapsed * 100.0,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "medição manual (T-005); não roda na suíte normal"]
async fn compare_engines_in_loopback() {
    let rows = vec![
        measure(Arc::new(FreeRdpEngine::new()), "freerdp").await,
        measure(Arc::new(IronRdpEngine::new()), "ironrdp").await,
    ];
    println!("| motor | conexão média (ms) | quadros/s | Mpixel/s | CPU do cliente (%) |");
    println!("|---|---|---|---|---|");
    for row in rows {
        println!(
            "| {} | {:.1} | {:.1} | {:.2} | {:.1} |",
            row.engine, row.connect_ms, row.fps, row.mpix_s, row.cpu_pct
        );
    }
}

/// Com a tela parada, o laço da sessão não pode consumir CPU (espera bloqueante nos handles).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "medição manual (T-005); não roda na suíte normal"]
async fn idle_session_does_not_spin() {
    let server = spawn_test_server(&TestServerOptions {
        interval_ms: Some(1000),
        ..TestServerOptions::default()
    });
    for (name, engine) in [
        (
            "freerdp",
            Arc::new(FreeRdpEngine::new()) as Arc<dyn RdpEngine>,
        ),
        (
            "ironrdp",
            Arc::new(IronRdpEngine::new()) as Arc<dyn RdpEngine>,
        ),
    ] {
        let recorder = Arc::new(Recorder {
            pinned: Some(server.fingerprint.clone()),
            ..Recorder::default()
        });
        let session = engine
            .connect(
                request("127.0.0.1", server.addr.port(), PASSWORD),
                recorder.clone(),
            )
            .await
            .expect("conexão no loopback");
        tokio::time::sleep(Duration::from_secs(1)).await;
        let before = cpu_seconds();
        tokio::time::sleep(WINDOW).await;
        let cpu = (cpu_seconds() - before) / WINDOW.as_secs_f64() * 100.0;
        println!("{name}: CPU ociosa {cpu:.1}%");
        session.disconnect();
        wait_until("desconexão", || lock(&recorder.disconnect).is_some()).await;
    }
}
