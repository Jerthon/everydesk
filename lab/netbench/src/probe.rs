//! Uma medição: o servidor de marcadores (`ed-netbench-server`, processo à parte) e o motor do
//! cliente em loopback, já dentro do namespace com o perfil aplicado. O servidor carimba cada quadro
//! com a sequência e o último token de input recebido. O cliente mede o atraso de quadro (servidor →
//! tela, relógio de parede compartilhado pelos dois processos) e o de input (mouse → quadro que o
//! reflete, só no relógio do cliente), proxy de software do input-to-photon enquanto o emulador HID
//! (T-013) não está na bancada.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, bail};
use async_trait::async_trait;
use everydesk_core::{Identity, ReasonCode};
use everydesk_rdp::iron::IronRdpEngine;
use everydesk_rdp::{
    CertContext, CertVerdict, ChannelId, ChannelState, ConnectRequest, Credentials,
    DisconnectReason, EngineCallbacks, EngineMetrics, EngineStage, FrameUpdate, InputEvent,
    PeerCertificate, RdpEngine,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::profiles::NetProfile;

/// Credencial fixa do servidor de marcadores, que só escuta no loopback do namespace.
const USER: &str = "bancada";
const PASSWORD: &str = "senha-local-da-bancada";
const MARKER_PIXELS: usize = 8;
/// Tokens de input viram coordenada X do mouse; precisam caber na largura da superfície (320).
const MAX_TOKEN: u16 = 300;
/// Lacuna entre quadros que a pessoa percebe como travamento.
const STALL: Duration = Duration::from_millis(500);

#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub duration: Duration,
    pub connect_timeout: Duration,
    pub frame_interval: Duration,
    pub input_interval: Duration,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            duration: Duration::from_secs(8),
            connect_timeout: Duration::from_secs(30),
            frame_interval: Duration::from_millis(33),
            input_interval: Duration::from_millis(250),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Stats {
    pub samples: usize,
    pub p50: Option<f64>,
    pub p95: Option<f64>,
    pub max: Option<f64>,
}

impl Stats {
    pub fn from_ms(mut values: Vec<f64>) -> Self {
        if values.is_empty() {
            return Self::default();
        }
        values.sort_by(f64::total_cmp);
        let at = |q: f64| {
            // "Nearest rank": estável para amostras pequenas.
            let rank = (q * values.len() as f64).ceil() as usize;
            values[rank.saturating_sub(1).min(values.len() - 1)]
        };
        Self {
            samples: values.len(),
            p50: Some(at(0.50)),
            p95: Some(at(0.95)),
            max: values.last().copied(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProbeResult {
    pub profile: Option<NetProfile>,
    pub engine: String,
    pub netem_applied: bool,
    pub connected: bool,
    pub connect_ms: Option<f64>,
    pub error: Option<String>,
    pub duration_s: f64,
    pub frames: u64,
    pub fps: f64,
    pub frame_latency_ms: Stats,
    pub input_latency_ms: Stats,
    pub inputs_sent: u64,
    pub inputs_lost: u64,
    pub stalls: u64,
    pub max_gap_ms: f64,
    pub kbps_in: f64,
    pub kbps_out: f64,
    pub disconnect: Option<String>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos())
}

/// Inverso do `encode_marker` do servidor: média dos três canais, nibble na faixa alta.
pub fn decode_marker(pixels: &[[u8; 4]]) -> Option<u32> {
    if pixels.len() < MARKER_PIXELS {
        return None;
    }
    let mut value = 0u32;
    for (index, pixel) in pixels.iter().take(MARKER_PIXELS).enumerate() {
        let average = (u16::from(pixel[0]) + u16::from(pixel[1]) + u16::from(pixel[2])) / 3;
        value |= u32::from((average >> 4) as u8 & 0xF) << (4 * index);
    }
    Some(value)
}

/// Processo do servidor; soltar fecha a entrada padrão dele, o que o encerra.
struct ServerProcess {
    child: Child,
    _stdin: ChildStdin,
}

impl Drop for ServerProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Server {
    _process: ServerProcess,
    port: u16,
    fingerprint: String,
    sent: Arc<Mutex<HashMap<u32, u128>>>,
}

fn start_server(binary: &Path, interval: Duration) -> anyhow::Result<Server> {
    let millis = interval.as_millis().to_string();
    let mut child = Command::new(binary)
        .args(["--interval-ms", &millis])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("iniciando o servidor de marcadores {}", binary.display()))?;
    let stdin = child.stdin.take().context("stdin do servidor")?;
    let stdout = child.stdout.take().context("stdout do servidor")?;
    let process = ServerProcess {
        child,
        _stdin: stdin,
    };
    let mut lines = BufReader::new(stdout).lines();
    let ready = lines.next().context("servidor encerrou antes do READY")??;
    let mut port = None;
    let mut fingerprint = None;
    for field in ready.split_whitespace().skip(1) {
        match field.split_once('=') {
            Some(("port", value)) => port = value.parse().ok(),
            Some(("sha256", value)) => fingerprint = Some(value.to_owned()),
            _ => {}
        }
    }
    if !ready.starts_with("READY ") {
        bail!("primeira linha inesperada do servidor: {ready}");
    }
    let sent = Arc::new(Mutex::new(HashMap::new()));
    let shared = Arc::clone(&sent);
    std::thread::spawn(move || {
        for line in lines.map_while(Result::ok) {
            let mut parts = line.split_whitespace();
            if parts.next() != Some("FRAME") {
                continue;
            }
            let seq = parts.next().and_then(|v| v.parse::<u32>().ok());
            let at = parts.next().and_then(|v| v.parse::<u128>().ok());
            if let (Some(seq), Some(at)) = (seq, at) {
                lock(&shared).insert(seq, at);
            }
        }
    });
    Ok(Server {
        _process: process,
        port: port.context("READY sem porta")?,
        fingerprint: fingerprint.context("READY sem impressão")?,
        sent,
    })
}

#[derive(Default)]
struct ClientState {
    active_at: Mutex<Option<Instant>>,
    last_seq: Mutex<u32>,
    last_token: Mutex<u16>,
    frame_times: Mutex<Vec<Instant>>,
    frame_latency: Mutex<Vec<f64>>,
    input_latency: Mutex<Vec<f64>>,
    pending_inputs: Mutex<HashMap<u16, Instant>>,
    metrics: Mutex<Option<EngineMetrics>>,
    disconnect: Mutex<Option<DisconnectReason>>,
}

struct Recorder {
    fingerprint: String,
    sent: Arc<Mutex<HashMap<u32, u128>>>,
    client: Arc<ClientState>,
}

fn marker_row(update: &FrameUpdate, y: u16) -> Option<Vec<[u8; 4]>> {
    update.regions.iter().rev().find_map(|region| {
        let rect = region.rect;
        let width = usize::from(rect.width);
        let covers = rect.x == 0 && y >= rect.y && y < rect.bottom() && width >= MARKER_PIXELS;
        if !covers {
            return None;
        }
        let start = usize::from(y - rect.y) * width * 4;
        let bytes = region.pixels.get(start..start + MARKER_PIXELS * 4)?;
        Some(bytes.as_chunks::<4>().0.to_vec())
    })
}

#[async_trait]
impl EngineCallbacks for Recorder {
    async fn verify_certificate(&self, cert: &PeerCertificate, _ctx: &CertContext) -> CertVerdict {
        // Fixação pela impressão anunciada pelo servidor recém-iniciado, como em produção.
        if cert.sha256.eq_ignore_ascii_case(&self.fingerprint) {
            CertVerdict::Accept
        } else {
            CertVerdict::Reject(ReasonCode::CertPinMismatch)
        }
    }

    fn on_stage(&self, stage: EngineStage) {
        if stage == EngineStage::Active {
            *lock(&self.client.active_at) = Some(Instant::now());
        }
    }

    fn on_frame(&self, update: FrameUpdate) {
        let now = Instant::now();
        let now_unix = unix_nanos();
        if let Some(seq) = marker_row(&update, 0).and_then(|row| decode_marker(&row)) {
            let mut last = lock(&self.client.last_seq);
            if seq > *last {
                *last = seq;
                lock(&self.client.frame_times).push(now);
                if let Some(sent) = lock(&self.sent).remove(&seq) {
                    let elapsed = now_unix.saturating_sub(sent);
                    lock(&self.client.frame_latency).push(elapsed as f64 / 1_000_000.0);
                }
            }
        }
        if let Some(token) = marker_row(&update, 1)
            .and_then(|row| decode_marker(&row))
            .and_then(|value| u16::try_from(value).ok())
        {
            let mut last = lock(&self.client.last_token);
            if token != 0 && token != *last {
                *last = token;
                if let Some(sent) = lock(&self.client.pending_inputs).remove(&token) {
                    lock(&self.client.input_latency)
                        .push(now.duration_since(sent).as_secs_f64() * 1000.0);
                }
            }
        }
    }

    fn on_channel_state(&self, _channel: ChannelId, _state: ChannelState) {}

    fn on_metrics(&self, metrics: EngineMetrics) {
        *lock(&self.client.metrics) = Some(metrics);
    }

    fn on_disconnect(&self, reason: DisconnectReason) {
        *lock(&self.client.disconnect) = Some(reason);
    }
}

pub fn measure(
    profile: Option<NetProfile>,
    server_binary: &Path,
    config: &ProbeConfig,
) -> anyhow::Result<ProbeResult> {
    let server = start_server(server_binary, config.frame_interval)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(measure_async(profile, &server, config))
}

async fn measure_async(
    profile: Option<NetProfile>,
    server: &Server,
    config: &ProbeConfig,
) -> anyhow::Result<ProbeResult> {
    let client = Arc::new(ClientState::default());
    let recorder = Arc::new(Recorder {
        fingerprint: server.fingerprint.clone(),
        sent: Arc::clone(&server.sent),
        client: Arc::clone(&client),
    });
    let identity = Identity::parse(USER).context("identidade da bancada")?;
    let mut request = ConnectRequest::new(
        "127.0.0.1",
        server.port,
        Credentials::new(identity, Zeroizing::new(PASSWORD.to_owned())),
    );
    request.connect_timeout = config.connect_timeout;

    let mut result = ProbeResult {
        profile,
        engine: "ironrdp".to_owned(),
        ..ProbeResult::default()
    };
    let started = Instant::now();
    let session = match IronRdpEngine::new()
        .connect(request, Arc::clone(&recorder) as Arc<dyn EngineCallbacks>)
        .await
    {
        Ok(session) => session,
        Err(error) => {
            result.error = Some(error.to_string());
            return Ok(result);
        }
    };
    result.connected = true;
    let active = (*lock(&client.active_at)).unwrap_or_else(Instant::now);
    result.connect_ms = Some(active.duration_since(started).as_secs_f64() * 1000.0);

    let window_start = Instant::now();
    let mut token = 0u16;
    let mut ticker = tokio::time::interval(config.input_interval);
    while window_start.elapsed() < config.duration {
        ticker.tick().await;
        if lock(&client.disconnect).is_some() {
            break;
        }
        token = token % MAX_TOKEN + 1;
        lock(&client.pending_inputs).insert(token, Instant::now());
        session.send_input(InputEvent::MouseMove { x: token, y: 5 });
        result.inputs_sent += 1;
    }
    // Espera a última volta do input antes de fechar a janela de medição.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let elapsed = window_start.elapsed();
    session.disconnect();

    let frame_times = lock(&client.frame_times).clone();
    result.duration_s = elapsed.as_secs_f64();
    result.frames = frame_times.len() as u64;
    result.fps = result.frames as f64 / result.duration_s.max(f64::EPSILON);
    let mut previous = window_start.min(frame_times.first().copied().unwrap_or(window_start));
    let mut max_gap = Duration::ZERO;
    for at in frame_times
        .iter()
        .copied()
        .chain(std::iter::once(window_start + elapsed))
    {
        let gap = at.saturating_duration_since(previous);
        if gap > STALL {
            result.stalls += 1;
        }
        max_gap = max_gap.max(gap);
        previous = at;
    }
    result.max_gap_ms = max_gap.as_secs_f64() * 1000.0;
    result.frame_latency_ms = Stats::from_ms(lock(&client.frame_latency).clone());
    result.input_latency_ms = Stats::from_ms(lock(&client.input_latency).clone());
    result.inputs_lost = lock(&client.pending_inputs).len() as u64;
    if let Some(metrics) = lock(&client.metrics).clone() {
        let seconds = started.elapsed().as_secs_f64().max(f64::EPSILON);
        result.kbps_in = metrics.bytes_received as f64 * 8.0 / 1000.0 / seconds;
        result.kbps_out = metrics.bytes_sent as f64 * 8.0 / 1000.0 / seconds;
    }
    result.disconnect = lock(&client.disconnect)
        .clone()
        .filter(|reason| *reason != DisconnectReason::UserRequested)
        .map(|reason| format!("{reason:?}"));
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(value: u32, error: i16) -> Vec<[u8; 4]> {
        (0..MARKER_PIXELS)
            .map(|index| {
                let nibble = ((value >> (4 * index)) & 0xF) as i16;
                let level = ((nibble << 4) | 0x08) + error;
                let level = level.clamp(0, 255) as u8;
                [level, level, level, 0xFF]
            })
            .collect()
    }

    #[test]
    fn marker_survives_small_color_error() {
        assert_eq!(decode_marker(&encoded(0xDEAD_BEEF, 2)), Some(0xDEAD_BEEF));
        assert_eq!(decode_marker(&encoded(0x0000_0017, -2)), Some(0x17));
        assert_eq!(decode_marker(&encoded(1, 0)[..3]), None);
    }

    #[test]
    fn percentiles_use_nearest_rank() {
        let stats = Stats::from_ms((1..=100).map(f64::from).collect());
        assert_eq!(stats.samples, 100);
        assert_eq!(stats.p50, Some(50.0));
        assert_eq!(stats.p95, Some(95.0));
        assert_eq!(stats.max, Some(100.0));
        assert_eq!(Stats::from_ms(Vec::new()), Stats::default());
        assert_eq!(Stats::from_ms(vec![7.0]).p95, Some(7.0));
    }
}
