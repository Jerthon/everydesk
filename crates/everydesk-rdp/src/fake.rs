//! Motor de testes determinístico: roteiro explícito por tentativa, sem rede e sem relógio
//! próprio (usa o tempo do tokio, que os testes pausam).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use everydesk_core::profile::ClientKnobs;
use everydesk_core::{ReasonCode, SessionMode};
use tokio::sync::mpsc;

use crate::{
    CertContext, CertTarget, CertVerdict, ChannelId, ChannelSet, ChannelState, ClipboardBridge,
    ClipboardError, ConnectError, ConnectRequest, Credentials, DesktopSpec, DirtyRegion,
    DisconnectReason, EngineCallbacks, EngineMetrics, EngineStage, FrameUpdate, GatewayRequest,
    InputEvent, MonitorLayout, PeerCertificate, RdpEngine, Rect, RemoteCursor, SessionHandle,
    sha256_fingerprint,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FakeAttempt {
    Succeed { drop_after_frames: Option<u32> },
    FailNetwork,
    FailAuth,
}

#[derive(Debug, Clone)]
pub struct FakeScript {
    pub host_certificate: PeerCertificate,
    pub gateway_certificate: PeerCertificate,
    /// `None` aceita qualquer senha.
    pub host_password: Option<String>,
    pub gateway_password: Option<String>,
    pub server_channels: Vec<ChannelId>,
    pub surface: (u16, u16),
    pub frames_per_session: u32,
    pub frame_interval: Duration,
    /// Consumido a cada `connect`; esgotado, a tentativa tem sucesso e a sessão não cai.
    pub attempts: VecDeque<FakeAttempt>,
    /// Como o KRdp: depois do primeiro layout da sessão, os seguintes só escalariam o vídeo.
    pub rescales_on_resize: bool,
    /// Texto que o host "copia" logo depois de abrir a sessão. Entregue sem filtrar pela direção:
    /// quem testa confere o filtro do núcleo do cliente.
    pub host_clipboard: Option<String>,
    /// Cursores que o host manda logo depois de abrir a sessão, na ordem, repetições incluídas.
    pub host_cursors: Vec<RemoteCursor>,
    /// O host começa a tocar logo depois de abrir a sessão.
    pub host_sound: bool,
}

impl Default for FakeScript {
    fn default() -> Self {
        Self {
            host_certificate: Self::trusted_certificate("fake-host"),
            gateway_certificate: Self::trusted_certificate("fake-gateway"),
            host_password: None,
            gateway_password: None,
            server_channels: ChannelId::ALL.to_vec(),
            surface: (64, 48),
            frames_per_session: 3,
            frame_interval: Duration::from_millis(16),
            attempts: VecDeque::new(),
            rescales_on_resize: false,
            host_clipboard: None,
            host_cursors: Vec::new(),
            host_sound: false,
        }
    }
}

impl FakeScript {
    pub fn trusted_certificate(seed: &str) -> PeerCertificate {
        Self::certificate(seed, true)
    }

    pub fn self_signed_certificate(seed: &str) -> PeerCertificate {
        Self::certificate(seed, false)
    }

    fn certificate(seed: &str, trusted: bool) -> PeerCertificate {
        let der = format!("certificado-falso:{seed}").into_bytes();
        PeerCertificate {
            sha256: sha256_fingerprint(&der),
            der,
            subject: format!("CN={seed}"),
            issuer: if trusted {
                "CN=CA de teste".to_owned()
            } else {
                format!("CN={seed}")
            },
            not_before_unix: Some(1_700_000_000),
            not_after_unix: Some(2_000_000_000),
            chain_trusted: trusted,
            hostname_matches: trusted,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RecordedConnect {
    pub host: String,
    pub port: u16,
    pub credentials: Credentials,
    pub gateway: Option<GatewayRequest>,
    pub channels: ChannelSet,
    pub knobs: ClientKnobs,
    pub desktop: DesktopSpec,
    pub announce_layout: bool,
    pub drive: Option<crate::DriveShare>,
    pub mode: Option<SessionMode>,
}

#[derive(Debug, Clone, Default)]
pub struct FakeLog {
    pub attempts: u32,
    pub connects: Vec<RecordedConnect>,
    pub inputs: Vec<InputEvent>,
    pub mic: Vec<bool>,
    pub visible: Vec<bool>,
    pub volumes: Vec<u8>,
    pub resizes: Vec<MonitorLayout>,
    pub clipboard_sent: usize,
    pub disconnects: u32,
}

#[derive(Debug, Clone, Default)]
pub struct FakeEngine {
    script: Arc<Mutex<FakeScript>>,
    log: Arc<Mutex<FakeLog>>,
}

impl FakeEngine {
    pub fn new(script: FakeScript) -> Self {
        Self {
            script: Arc::new(Mutex::new(script)),
            log: Arc::default(),
        }
    }

    pub fn log(&self) -> FakeLog {
        lock(&self.log).clone()
    }

    pub fn push_attempts(&self, attempts: impl IntoIterator<Item = FakeAttempt>) {
        lock(&self.script).attempts.extend(attempts);
    }

    pub fn set_attempts(&self, attempts: impl IntoIterator<Item = FakeAttempt>) {
        lock(&self.script).attempts = attempts.into_iter().collect();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Um teste que entrou em pânico segurando a trava não deve mascarar os demais.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[async_trait]
impl RdpEngine for FakeEngine {
    fn name(&self) -> &'static str {
        "fake"
    }

    fn supports_clipboard(&self) -> bool {
        true
    }

    fn supports_drive(&self) -> bool {
        true
    }

    fn supports_camera(&self) -> bool {
        true
    }

    async fn connect(
        &self,
        req: ConnectRequest,
        cb: Arc<dyn EngineCallbacks>,
    ) -> Result<Box<dyn SessionHandle>, ConnectError> {
        let (attempt, script) = {
            let mut log = lock(&self.log);
            log.attempts += 1;
            log.connects.push(RecordedConnect {
                host: req.host.clone(),
                port: req.port,
                credentials: req.credentials.clone(),
                gateway: req.gateway.clone(),
                channels: req.channels,
                knobs: req.knobs,
                desktop: req.desktop,
                announce_layout: req.announce_layout,
                drive: req.drive.clone(),
                mode: req.mode,
            });
            let mut script = lock(&self.script);
            let attempt = script.attempts.pop_front().unwrap_or(FakeAttempt::Succeed {
                drop_after_frames: None,
            });
            (attempt, script.clone())
        };
        let drop_after = match attempt {
            FakeAttempt::FailNetwork => {
                return Err(ConnectError::Network("queda simulada".to_owned()));
            }
            FakeAttempt::FailAuth => return Err(ConnectError::Auth(ReasonCode::AuthFailed)),
            FakeAttempt::Succeed { drop_after_frames } => drop_after_frames,
        };

        if let Some(gateway) = &req.gateway {
            let ctx = CertContext {
                target: CertTarget::Gateway,
                server_name: gateway.host.clone(),
                port: gateway.port,
            };
            if let CertVerdict::Reject(code) = cb
                .verify_certificate(&script.gateway_certificate, &ctx)
                .await
            {
                return Err(ConnectError::CertificateRejected(code));
            }
            if !password_matches(script.gateway_password.as_deref(), &gateway.credentials) {
                return Err(ConnectError::Gateway {
                    code: ReasonCode::GwAuthFailed,
                    detail: "credencial de gateway recusada".to_owned(),
                });
            }
            cb.on_stage(EngineStage::Gateway);
        }

        cb.on_stage(EngineStage::Transport);
        let ctx = CertContext {
            target: CertTarget::Host,
            server_name: req.host.clone(),
            port: req.port,
        };
        if let CertVerdict::Reject(code) =
            cb.verify_certificate(&script.host_certificate, &ctx).await
        {
            return Err(ConnectError::CertificateRejected(code));
        }
        cb.on_stage(EngineStage::Tls);

        if !password_matches(script.host_password.as_deref(), &req.credentials) {
            return Err(ConnectError::Auth(ReasonCode::AuthFailed));
        }
        cb.on_stage(EngineStage::Nla);

        let mut negotiated = Vec::new();
        for channel in req.channels.iter() {
            if script.server_channels.contains(&channel) {
                negotiated.push(channel);
                cb.on_channel_state(channel, ChannelState::Negotiated);
            } else {
                cb.on_channel_state(channel, ChannelState::RefusedByServer);
            }
        }
        cb.on_stage(EngineStage::Channels);
        cb.on_stage(EngineStage::Active);

        let (commands, rx) = mpsc::unbounded_channel();
        let rescales = script.rescales_on_resize;
        tokio::spawn(run_session(script, drop_after, cb, rx, negotiated));
        Ok(Box::new(FakeSession {
            commands,
            log: Arc::clone(&self.log),
            clipboard: FakeClipboard {
                log: Arc::clone(&self.log),
            },
            rescales,
            // O layout anunciado na conexão conta como o primeiro da sessão.
            layout_sent: AtomicBool::new(req.announce_layout),
        }))
    }
}

fn password_matches(expected: Option<&str>, credentials: &Credentials) -> bool {
    expected.is_none_or(|p| p == credentials.password.as_str())
}

#[derive(Debug)]
enum FakeCommand {
    Disconnect,
}

async fn run_session(
    script: FakeScript,
    drop_after: Option<u32>,
    cb: Arc<dyn EngineCallbacks>,
    mut commands: mpsc::UnboundedReceiver<FakeCommand>,
    negotiated: Vec<ChannelId>,
) {
    let mut ticker = tokio::time::interval(script.frame_interval);
    ticker.tick().await;
    if let Some(text) = script.host_clipboard.clone() {
        cb.on_clipboard_text(text);
    }
    for cursor in script.host_cursors.iter().cloned() {
        cb.on_cursor(cursor);
    }
    if script.host_sound {
        cb.on_sound(true);
    }
    let mut seq: u64 = 0;
    let reason = loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(FakeCommand::Disconnect) | None => break DisconnectReason::UserRequested,
            },
            _ = ticker.tick() => {
                if drop_after.is_some_and(|n| seq >= u64::from(n)) {
                    break DisconnectReason::NetworkLost { detail: "queda simulada".to_owned() };
                }
                if seq < u64::from(script.frames_per_session) {
                    seq += 1;
                    cb.on_frame(pattern_frame(seq, script.surface));
                    cb.on_metrics(metrics(seq, &script));
                }
            }
        }
    };
    for channel in negotiated {
        cb.on_channel_state(channel, ChannelState::Closed);
    }
    cb.on_disconnect(reason);
}

/// Superfície inteira numa cor derivada da sequência: o teste sabe o pixel esperado de cada quadro.
pub fn pattern_frame(seq: u64, (width, height): (u16, u16)) -> FrameUpdate {
    let pixel = pattern_pixel(seq);
    let count = usize::from(width) * usize::from(height);
    FrameUpdate {
        seq,
        surface_width: width,
        surface_height: height,
        regions: vec![DirtyRegion {
            rect: Rect {
                x: 0,
                y: 0,
                width,
                height,
            },
            pixels: pixel.repeat(count),
        }],
    }
}

pub fn pattern_pixel(seq: u64) -> [u8; 4] {
    [seq.to_le_bytes()[0], 0x80, 0x40, 0xFF]
}

fn metrics(seq: u64, script: &FakeScript) -> EngineMetrics {
    let interval_ms = u32::try_from(script.frame_interval.as_millis()).unwrap_or(u32::MAX);
    EngineMetrics {
        interval_ms,
        rtt_ms: Some(12.0),
        fps: 1000.0 / interval_ms.max(1) as f32,
        bitrate_kbps: 900.0,
        bytes_received: seq * 4096,
        bytes_sent: seq * 64,
        frames_decoded: seq,
        frames_dropped: 0,
        packet_loss_pct: Some(0.0),
        decode_ms_avg: 1.0,
        decode_ms_max: 2.0,
        codec: Some("fake".to_owned()),
        surface_width: script.surface.0,
        surface_height: script.surface.1,
        jitter_ms: Some(1.0),
        transport: Some("tcp".to_owned()),
        quality: None,
    }
}

#[derive(Debug)]
struct FakeSession {
    commands: mpsc::UnboundedSender<FakeCommand>,
    log: Arc<Mutex<FakeLog>>,
    clipboard: FakeClipboard,
    rescales: bool,
    layout_sent: AtomicBool,
}

impl SessionHandle for FakeSession {
    fn send_input(&self, event: InputEvent) {
        lock(&self.log).inputs.push(event);
    }

    fn resize(&self, layout: MonitorLayout) {
        self.layout_sent.store(true, Ordering::SeqCst);
        lock(&self.log).resizes.push(layout);
    }

    fn resize_needs_reconnect(&self) -> bool {
        self.rescales && self.layout_sent.load(Ordering::SeqCst)
    }

    fn set_mic_enabled(&self, enabled: bool) {
        lock(&self.log).mic.push(enabled);
    }

    fn set_sound_volume(&self, percent: u8) {
        lock(&self.log).volumes.push(percent);
    }

    fn set_visible(&self, visible: bool) {
        lock(&self.log).visible.push(visible);
    }

    fn clipboard(&self) -> &dyn ClipboardBridge {
        &self.clipboard
    }

    fn disconnect(&self) {
        lock(&self.log).disconnects += 1;
        // Sessão já encerrada: não há tarefa para avisar.
        let _ = self.commands.send(FakeCommand::Disconnect);
    }
}

#[derive(Debug)]
struct FakeClipboard {
    log: Arc<Mutex<FakeLog>>,
}

impl ClipboardBridge for FakeClipboard {
    fn send_text(&self, _text: String) -> Result<(), ClipboardError> {
        // Só a contagem: nem o motor de testes guarda conteúdo de clipboard.
        lock(&self.log).clipboard_sent += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use everydesk_core::Identity;
    use zeroize::Zeroizing;

    use super::*;

    #[derive(Default)]
    struct Recorder {
        events: Mutex<Vec<String>>,
        verdict: Option<CertVerdict>,
    }

    #[async_trait]
    impl EngineCallbacks for Recorder {
        async fn verify_certificate(
            &self,
            cert: &PeerCertificate,
            ctx: &CertContext,
        ) -> CertVerdict {
            lock(&self.events).push(format!("cert:{:?}:{}", ctx.target, cert.sha256));
            self.verdict.clone().unwrap_or(CertVerdict::Accept)
        }

        fn on_stage(&self, stage: EngineStage) {
            lock(&self.events).push(format!("stage:{stage:?}"));
        }

        fn on_frame(&self, update: FrameUpdate) {
            lock(&self.events).push(format!("frame:{}", update.seq));
        }

        fn on_channel_state(&self, channel: ChannelId, state: ChannelState) {
            lock(&self.events).push(format!("channel:{channel}:{state:?}"));
        }

        fn on_metrics(&self, _metrics: EngineMetrics) {}

        fn on_disconnect(&self, reason: DisconnectReason) {
            lock(&self.events).push(format!("disconnect:{reason:?}"));
        }
    }

    fn request() -> ConnectRequest {
        let creds = Credentials::new(
            Identity::parse("maria").unwrap(),
            Zeroizing::new("senha".to_owned()),
        );
        ConnectRequest::new("host.example", 3389, creds)
    }

    #[tokio::test(start_paused = true)]
    async fn scripted_session_emits_frames_then_drops() {
        let engine = FakeEngine::new(FakeScript {
            attempts: VecDeque::from([FakeAttempt::Succeed {
                drop_after_frames: Some(2),
            }]),
            server_channels: vec![ChannelId::Rdpgfx],
            ..FakeScript::default()
        });
        let recorder = Arc::new(Recorder::default());
        let _session = engine.connect(request(), recorder.clone()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let events = lock(&recorder.events).clone();
        assert!(events.iter().any(|e| e == "frame:2"));
        assert!(!events.iter().any(|e| e == "frame:3"));
        assert!(events.contains(&"channel:disp:RefusedByServer".to_owned()));
        assert!(events.last().unwrap().starts_with("disconnect:NetworkLost"));
    }

    #[tokio::test(start_paused = true)]
    async fn rejected_certificate_stops_before_authentication() {
        let engine = FakeEngine::new(FakeScript::default());
        let recorder = Arc::new(Recorder {
            verdict: Some(CertVerdict::Reject(ReasonCode::CertUntrusted)),
            ..Recorder::default()
        });
        let err = engine
            .connect(request(), recorder.clone())
            .await
            .unwrap_err();
        assert_eq!(
            err,
            ConnectError::CertificateRejected(ReasonCode::CertUntrusted)
        );
        assert!(!lock(&recorder.events).contains(&"stage:Nla".to_owned()));
    }

    #[test]
    fn pattern_pixel_tracks_sequence() {
        let frame = pattern_frame(7, (2, 1));
        assert_eq!(
            frame.regions[0].pixels,
            [7, 0x80, 0x40, 0xFF, 7, 0x80, 0x40, 0xFF]
        );
    }
}
