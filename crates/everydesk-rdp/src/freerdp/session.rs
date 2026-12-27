//! Estado compartilhado entre a thread do FreeRDP, os callbacks de C e o núcleo do cliente, e o
//! laço de eventos da sessão.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use everydesk_core::ReasonCode;
use freerdp_sys as sys;
use tokio::sync::oneshot;

use super::context::Context;
use super::input::InputState;
use super::plan::{BuildFeatures, Plan};
use super::{clipboard, errors, input, net};
use crate::quality::{Controller, Estimator, NetSample, QualityDecision};
use crate::{
    CameraChoice, CertContext, CertTarget, CertVerdict, ChannelId, ChannelSet, ChannelState,
    ClipboardBridge, ClipboardDirections, ClipboardError, ConnectError, ConnectRequest,
    DisconnectReason, EngineCallbacks, EngineMetrics, EngineStage, InputEvent, MonitorLayout,
    PeerCertificate, SessionHandle, trust,
};

const METRICS_INTERVAL: Duration = Duration::from_secs(1);

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug)]
pub(super) enum Command {
    Input(InputEvent),
    Resize(MonitorLayout),
    ClipboardText(String),
    Disconnect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Abort {
    Timeout,
    Cancelled,
}

/// Ponteiro do contexto, guardado só para abortar a conexão de outra thread.
struct ContextPtr(*mut sys::rdpContext);
// SAFETY: o FreeRDP documenta `freerdp_abort_connect_context` como seguro entre threads; o
// ponteiro só é usado sob a trava e removido antes do contexto ser liberado.
unsafe impl Send for ContextPtr {}

/// Evento WinPR que acorda o laço da sessão quando chega um comando.
pub(super) struct Wake(pub sys::HANDLE);
// SAFETY: eventos WinPR são objetos de sincronização feitos para uso entre threads; o handle só
// é usado sob a trava e fechado depois de removido dela.
unsafe impl Send for Wake {}

/// Ponteiros de canal entregues pelo FreeRDP; válidos entre os eventos de conexão e desconexão.
#[derive(Default)]
pub(super) struct ChannelHandles {
    pub disp: Option<usize>,
    pub cliprdr: Option<usize>,
    pub disp_ready: bool,
    /// `MaxNumMonitors` das capacidades do `disp`; 0 enquanto o servidor não anunciou.
    pub disp_max_monitors: u32,
}

#[derive(Default)]
struct Outcome {
    cert_rejected: Option<ReasonCode>,
    gateway_declined: bool,
    abort: Option<Abort>,
    logon_error: Option<(u32, u32)>,
    /// Área de trabalho do host acima do teto: o detalhe vira a mensagem da recusa.
    oversized: Option<String>,
}

#[derive(Default)]
struct DecisionClock {
    total: Duration,
    since: Option<Instant>,
}

pub(super) struct Shared {
    pub cb: Arc<dyn EngineCallbacks>,
    runtime: tokio::runtime::Handle,
    pub features: BuildFeatures,
    pub requested: ChannelSet,
    pub clipboard: ClipboardDirections,
    via_gateway: bool,
    gateway_host: Option<String>,
    started: Instant,
    commands: Mutex<VecDeque<Command>>,
    pub wake: Mutex<Option<Wake>>,
    context: Mutex<Option<ContextPtr>>,
    decision: Mutex<DecisionClock>,
    outcome: Mutex<Outcome>,
    pub gateway_passed: AtomicBool,
    pub host_tls_done: AtomicBool,
    pub post_connected: AtomicBool,
    user_disconnect: AtomicBool,
    pub frame_seq: AtomicU64,
    pub frames_window: AtomicU32,
    pub frames_total: AtomicU64,
    pub paint_nanos: AtomicU64,
    pub paint_max_nanos: AtomicU64,
    pub paint_count: AtomicU32,
    pub bytes_received: AtomicU64,
    pub tcp_fd: AtomicI32,
    pub mic_enabled: AtomicBool,
    pub channels: Mutex<ChannelHandles>,
    states: Mutex<HashMap<ChannelId, ChannelState>>,
    pub clip: Mutex<clipboard::ClipState>,
    pub gfx_active: AtomicBool,
    pub desktop: (u16, u16, u16),
    pub announce_layout: bool,
    /// Algum layout já saiu pelo `disp` nesta sessão.
    pub layout_sent: AtomicBool,
    pub knobs: everydesk_core::profile::ClientKnobs,
    /// Câmera do perfil (T-243); `None` deixa o plugin escolher a primeira que servir.
    pub camera: Option<CameraChoice>,
}

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shared")
            .field("via_gateway", &self.via_gateway)
            .field("requested", &self.requested)
            .finish_non_exhaustive()
    }
}

impl Shared {
    pub fn new(
        req: &ConnectRequest,
        cb: Arc<dyn EngineCallbacks>,
        runtime: tokio::runtime::Handle,
        features: BuildFeatures,
    ) -> Self {
        Self {
            cb,
            runtime,
            features,
            requested: req.channels,
            clipboard: req.clipboard,
            via_gateway: req.gateway.is_some(),
            gateway_host: req.gateway.as_ref().map(|g| g.host.clone()),
            started: Instant::now(),
            commands: Mutex::new(VecDeque::new()),
            wake: Mutex::new(None),
            context: Mutex::new(None),
            decision: Mutex::new(DecisionClock::default()),
            outcome: Mutex::new(Outcome::default()),
            gateway_passed: AtomicBool::new(false),
            host_tls_done: AtomicBool::new(false),
            post_connected: AtomicBool::new(false),
            user_disconnect: AtomicBool::new(false),
            frame_seq: AtomicU64::new(0),
            frames_window: AtomicU32::new(0),
            frames_total: AtomicU64::new(0),
            paint_nanos: AtomicU64::new(0),
            paint_max_nanos: AtomicU64::new(0),
            paint_count: AtomicU32::new(0),
            bytes_received: AtomicU64::new(0),
            tcp_fd: AtomicI32::new(-1),
            mic_enabled: AtomicBool::new(true),
            channels: Mutex::new(ChannelHandles::default()),
            states: Mutex::new(HashMap::new()),
            clip: Mutex::new(clipboard::ClipState::default()),
            gfx_active: AtomicBool::new(false),
            desktop: (
                req.desktop.width,
                req.desktop.height,
                req.desktop.scale_percent,
            ),
            announce_layout: req.announce_layout && req.channels.disp,
            layout_sent: AtomicBool::new(false),
            knobs: req.knobs,
            camera: req.camera.clone(),
        }
    }

    /// Tempo de conexão sem contar a espera pela decisão do usuário sobre o certificado.
    pub fn network_time(&self) -> Duration {
        let clock = lock(&self.decision);
        let pending = clock.since.map(|s| s.elapsed()).unwrap_or_default();
        self.started
            .elapsed()
            .saturating_sub(clock.total)
            .saturating_sub(pending)
    }

    pub fn set_context(&self, ctx: *mut sys::rdpContext) {
        *lock(&self.context) = Some(ContextPtr(ctx));
    }

    pub fn clear_context(&self) {
        *lock(&self.context) = None;
    }

    pub fn abort(&self, cause: Abort) {
        let guard = lock(&self.context);
        lock(&self.outcome).abort.get_or_insert(cause);
        if let Some(ctx) = guard.as_ref() {
            // SAFETY: o contexto continua vivo enquanto está registrado (ver `clear_context`).
            unsafe {
                sys::freerdp_abort_connect_context(ctx.0);
            }
        }
    }

    pub fn aborted(&self) -> Option<Abort> {
        lock(&self.outcome).abort
    }

    pub fn push(&self, command: Command) {
        lock(&self.commands).push_back(command);
        if let Some(wake) = lock(&self.wake).as_ref() {
            // SAFETY: handle vivo enquanto registrado; fechado só depois de removido.
            unsafe {
                sys::SetEvent(wake.0);
            }
        }
    }

    fn take_commands(&self) -> VecDeque<Command> {
        std::mem::take(&mut *lock(&self.commands))
    }

    pub fn record_logon_error(&self, data: u32, kind: u32) {
        lock(&self.outcome).logon_error = Some((data, kind));
    }

    pub fn decline_gateway_consent(&self) {
        lock(&self.outcome).gateway_declined = true;
    }

    /// Encerra por aqui mesmo: no RDPGFX o FreeRDP ignora a recusa do `DesktopResize` e seguiria no
    /// tamanho antigo.
    ///
    /// # Safety
    /// `ctx` é o contexto vivo desta sessão, na thread dona.
    pub unsafe fn refuse_desktop(&self, ctx: *mut sys::rdpContext, detail: String) {
        tracing::warn!("{detail}");
        lock(&self.outcome).oversized.get_or_insert(detail);
        // SAFETY: garantido pelo chamador.
        unsafe {
            sys::freerdp_abort_connect_context(ctx);
        }
    }

    /// Estado de canal reportado só quando muda, para a UI não receber repetições.
    pub fn set_channel_state(&self, channel: ChannelId, state: ChannelState) {
        if !self.requested.contains(channel) {
            return;
        }
        let changed = {
            let mut states = lock(&self.states);
            if states.get(&channel) == Some(&state) {
                false
            } else {
                states.insert(channel, state.clone());
                true
            }
        };
        if changed {
            self.cb.on_channel_state(channel, state);
        }
    }

    fn channel_state(&self, channel: ChannelId) -> Option<ChannelState> {
        lock(&self.states).get(&channel).cloned()
    }

    /// Avalia o certificado apresentado (PEM com a cadeia) e espera a decisão do núcleo do
    /// cliente. Roda na thread do FreeRDP, antes de qualquer credencial ser enviada.
    pub fn verify_certificate(&self, pem: &[u8], host: &str, port: u16, gateway: bool) -> bool {
        if !gateway {
            if self.via_gateway && !self.gateway_passed.swap(true, Ordering::SeqCst) {
                self.cb.on_stage(EngineStage::Gateway);
            }
            self.cb.on_stage(EngineStage::Transport);
        }
        let peer = match parse_chain(pem, host) {
            Ok(peer) => peer,
            Err(_) => {
                lock(&self.outcome).cert_rejected = Some(ReasonCode::CertUntrusted);
                return false;
            }
        };
        let ctx = CertContext {
            target: if gateway {
                CertTarget::Gateway
            } else {
                CertTarget::Host
            },
            server_name: if gateway {
                self.gateway_host.clone().unwrap_or_else(|| host.to_owned())
            } else {
                host.to_owned()
            },
            port,
        };
        // Abortada, o motivo que vale é o do abort, não uma recusa do certificado.
        let Some(verdict) = self.ask(peer, ctx) else {
            return false;
        };
        match verdict {
            CertVerdict::Accept => {
                if !gateway {
                    self.host_tls_done.store(true, Ordering::SeqCst);
                    self.cb.on_stage(EngineStage::Tls);
                }
                true
            }
            CertVerdict::Reject(code) => {
                lock(&self.outcome).cert_rejected = Some(code);
                false
            }
        }
    }

    /// A decisão pode esperar o usuário; roda no runtime enquanto esta thread aguarda. `None` quando
    /// a conexão foi abortada: a pergunta é largada, senão a thread e o socket ficavam presos até a
    /// resposta, e uma resposta tardia ainda fixaria o certificado de uma conexão abandonada.
    fn ask(&self, peer: PeerCertificate, ctx: CertContext) -> Option<CertVerdict> {
        let (tx, rx) = std::sync::mpsc::channel();
        let cb = Arc::clone(&self.cb);
        lock(&self.decision).since = Some(Instant::now());
        let question = self.runtime.spawn(async move {
            let verdict = cb.verify_certificate(&peer, &ctx).await;
            let _ = tx.send(verdict);
        });
        let verdict = loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(verdict) => break Some(verdict),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) if self.aborted().is_none() => {}
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    question.abort();
                    break None;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    break Some(CertVerdict::Reject(ReasonCode::CertUntrusted));
                }
            }
        };
        let mut clock = lock(&self.decision);
        if let Some(since) = clock.since.take() {
            clock.total += since.elapsed();
        }
        verdict
    }

    pub fn connect_error(&self, ctx: *mut sys::rdpContext) -> ConnectError {
        let outcome = lock(&self.outcome);
        if let Some(detail) = &outcome.oversized {
            return ConnectError::Protocol(detail.clone());
        }
        // SAFETY: contexto vivo, chamado na thread dona logo após `freerdp_connect` falhar.
        let (last_error, error_info, name) = unsafe { errors::read(ctx) };
        errors::connect_error(&errors::Failure {
            last_error,
            error_info,
            name,
            via_gateway: self.via_gateway,
            gateway_passed: self.gateway_passed.load(Ordering::SeqCst),
            host_tls_done: self.host_tls_done.load(Ordering::SeqCst),
            post_connected: self.post_connected.load(Ordering::SeqCst),
            cert_rejected: outcome.cert_rejected,
            gateway_declined: outcome.gateway_declined,
            abort: outcome.abort,
        })
    }
}

fn parse_chain(pem: &[u8], host: &str) -> Result<PeerCertificate, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;

    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("PEM inválido: {e:?}"))?;
    let (leaf, intermediates) = chain
        .split_first()
        .ok_or_else(|| "nenhum certificado no PEM".to_owned())?;
    let (trusted, name_ok) = trust::assess(leaf, intermediates, host);
    trust::describe(leaf.as_ref().to_vec(), trusted, name_ok)
}

/// Sessão ativa vista pelo núcleo do cliente.
#[derive(Debug)]
pub(super) struct FreeRdpSession {
    shared: Arc<Shared>,
    clipboard: ClipboardHandle,
}

impl FreeRdpSession {
    pub fn new(shared: Arc<Shared>) -> Self {
        Self {
            clipboard: ClipboardHandle(Arc::clone(&shared)),
            shared,
        }
    }
}

impl SessionHandle for FreeRdpSession {
    fn send_input(&self, event: InputEvent) {
        self.shared.push(Command::Input(event));
    }

    fn resize(&self, layout: MonitorLayout) {
        self.shared.push(Command::Resize(layout));
    }

    fn resize_needs_reconnect(&self) -> bool {
        let shared = &self.shared;
        if !shared.requested.disp {
            return false;
        }
        match shared.channel_state(ChannelId::Disp) {
            Some(ChannelState::RefusedByServer) => true,
            // Um monitor só é a marca do KRdp: ele cria a tela virtual com o primeiro layout e os
            // seguintes só mudam a escala do vídeo, o que borra a imagem.
            Some(ChannelState::Negotiated) => {
                shared.layout_sent.load(Ordering::SeqCst)
                    && lock(&shared.channels).disp_max_monitors == 1
            }
            // Ainda negociando: o pedido fica pendente e sai pelo `disp` quando o canal abrir.
            _ => false,
        }
    }

    fn set_mic_enabled(&self, enabled: bool) {
        // O subsistema embrulhado lê a flag a cada pacote: mudo vira silêncio sem fechar o canal.
        self.shared.mic_enabled.store(enabled, Ordering::SeqCst);
    }

    fn clipboard(&self) -> &dyn ClipboardBridge {
        &self.clipboard
    }

    fn disconnect(&self) {
        self.shared.user_disconnect.store(true, Ordering::SeqCst);
        self.shared.push(Command::Disconnect);
    }
}

#[derive(Debug)]
struct ClipboardHandle(Arc<Shared>);

impl ClipboardBridge for ClipboardHandle {
    fn send_text(&self, text: String) -> Result<(), ClipboardError> {
        let shared = &self.0;
        let negotiated = shared.channel_state(ChannelId::Cliprdr) == Some(ChannelState::Negotiated);
        if !shared.clipboard.client_to_host || !negotiated {
            return Err(ClipboardError::NotNegotiated);
        }
        shared.push(Command::ClipboardText(text));
        Ok(())
    }
}

/// Corpo da thread da sessão: cria o contexto, conecta, avisa quem esperava e roda o laço.
pub(super) fn run(
    plan: Plan,
    shared: Arc<Shared>,
    ready: oneshot::Sender<Result<(), ConnectError>>,
) {
    let ctx = match Context::create(&shared) {
        Ok(ctx) => ctx,
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    let applied = ctx.apply(&plan);
    drop(plan);
    if let Err(e) = applied {
        ctx.free();
        let _ = ready.send(Err(e));
        return;
    }
    // SAFETY: cria um evento WinPR próprio, fechado ao fim desta função.
    let wake = unsafe { sys::CreateEventA(std::ptr::null_mut(), 0, 0, std::ptr::null()) };
    if wake.is_null() {
        ctx.free();
        let _ = ready.send(Err(ConnectError::Protocol(
            "falha ao criar o evento da sessão".to_owned(),
        )));
        return;
    }
    *lock(&shared.wake) = Some(Wake(wake));
    shared.set_context(ctx.raw());

    let connected = shared.aborted().is_none() && ctx.connect();
    if !connected {
        let error = shared.connect_error(ctx.raw());
        finish(&ctx, &shared);
        let _ = ready.send(Err(error));
        return;
    }
    report_initial_channels(&ctx, &shared);
    shared.cb.on_stage(EngineStage::Channels);
    shared.cb.on_stage(EngineStage::Active);
    if ready.send(Ok(())).is_err() {
        // Quem pediu a conexão desistiu antes de recebê-la; a sessão nunca existiu para ele.
        finish(&ctx, &shared);
        return;
    }
    let reason = event_loop(&ctx, &shared);
    ctx.disconnect();
    for channel in shared.requested.iter() {
        let state = shared.channel_state(channel);
        // O microfone fica esperando entre uma gravação do host e outra.
        let waiting = channel == ChannelId::Audin && state == Some(ChannelState::Negotiating);
        if waiting || state == Some(ChannelState::Negotiated) {
            shared.set_channel_state(channel, ChannelState::Closed);
        }
    }
    shared.cb.on_disconnect(reason);
    finish(&ctx, &shared);
}

fn finish(ctx: &Context, shared: &Shared) {
    shared.clear_context();
    if let Some(wake) = lock(&shared.wake).take() {
        // SAFETY: handle criado em `run` e já fora da trava, ninguém mais o usa.
        unsafe {
            sys::CloseHandle(wake.0);
        }
    }
    ctx.disconnect();
    ctx.free();
}

/// Canais estáticos são confirmados pelo id atribuído pelo servidor; os dinâmicos, quando o
/// servidor os abre (eventos de canal).
fn report_initial_channels(ctx: &Context, shared: &Shared) {
    for channel in shared.requested.iter() {
        if shared.channel_state(channel).is_some() {
            continue;
        }
        let state = match channel {
            ChannelId::Rdpsnd if ctx.static_channel_joined(c"rdpsnd") => ChannelState::Negotiated,
            ChannelId::Cliprdr if !ctx.static_channel_joined(c"cliprdr") => {
                ChannelState::RefusedByServer
            }
            _ => ChannelState::Negotiating,
        };
        shared.set_channel_state(channel, state);
    }
}

fn event_loop(ctx: &Context, shared: &Shared) -> DisconnectReason {
    let mut handles = [std::ptr::null_mut(); sys::MAXIMUM_WAIT_OBJECTS as usize];
    let mut input_state = InputState::default();
    let mut metrics = MetricsState::new(shared);
    let mut quality = QualityState::new(shared);
    let mut next_tick = Instant::now() + METRICS_INTERVAL;
    let Some(wake) = lock(&shared.wake).as_ref().map(|w| w.0) else {
        return DisconnectReason::ProtocolError {
            detail: "evento da sessão ausente".to_owned(),
        };
    };
    let started = Instant::now();
    loop {
        if ctx.shall_disconnect() {
            return disconnect_reason(ctx, shared);
        }
        let room = handles.len() - 1;
        let count = ctx.event_handles(&mut handles[..room]);
        if count == 0 {
            return DisconnectReason::ProtocolError {
                detail: "FreeRDP sem handles de evento".to_owned(),
            };
        }
        handles[count] = wake;
        let timeout = next_tick
            .saturating_duration_since(Instant::now())
            .as_millis()
            .clamp(1, 1000);
        // SAFETY: `handles[..=count]` são handles vivos (do FreeRDP e o evento da sessão).
        let status = unsafe {
            sys::WaitForMultipleObjects(
                u32::try_from(count + 1).unwrap_or(1),
                handles.as_ptr(),
                0,
                u32::try_from(timeout).unwrap_or(1000),
            )
        };
        if status == sys::WAIT_FAILED {
            return DisconnectReason::ProtocolError {
                detail: "falha na espera de eventos".to_owned(),
            };
        }
        for command in shared.take_commands() {
            match command {
                Command::Disconnect => return DisconnectReason::UserRequested,
                Command::Input(event) => {
                    for raw in input::translate(event, &mut input_state) {
                        ctx.send_input(raw);
                    }
                }
                Command::Resize(layout) => quality.resize(ctx, shared, layout),
                Command::ClipboardText(text) => clipboard::offer_local_text(shared, text),
            }
        }
        if !ctx.check_event_handles() {
            return disconnect_reason(ctx, shared);
        }
        quality.retry_pending(ctx, shared, started);
        if Instant::now() >= next_tick {
            next_tick = Instant::now() + METRICS_INTERVAL;
            let (sample, mut report) = metrics.sample(ctx, shared);
            report.quality = Some(quality.observe(&sample));
            shared.cb.on_metrics(report);
        }
    }
}

fn disconnect_reason(ctx: &Context, shared: &Shared) -> DisconnectReason {
    if shared.user_disconnect.load(Ordering::SeqCst) {
        return DisconnectReason::UserRequested;
    }
    if let Some(detail) = lock(&shared.outcome).oversized.clone() {
        return DisconnectReason::ProtocolError { detail };
    }
    // SAFETY: contexto vivo na thread dona.
    let (last_error, error_info, name) = unsafe { errors::read(ctx.raw()) };
    errors::disconnect_reason(last_error, error_info, &name)
}

struct MetricsState {
    last: Instant,
    last_bytes_in: u64,
    last_tcp: Option<net::TcpCounters>,
    last_sent: u64,
}

impl MetricsState {
    fn new(shared: &Shared) -> Self {
        Self {
            last: Instant::now(),
            last_bytes_in: shared.bytes_received.load(Ordering::Relaxed),
            last_tcp: None,
            last_sent: 0,
        }
    }

    fn sample(&mut self, ctx: &Context, shared: &Shared) -> (NetSample, EngineMetrics) {
        let elapsed = self.last.elapsed();
        self.last = Instant::now();
        let secs = elapsed.as_secs_f32().max(0.001);
        let bytes_in = shared.bytes_received.load(Ordering::Relaxed);
        let delta_in = bytes_in.saturating_sub(self.last_bytes_in);
        self.last_bytes_in = bytes_in;
        let bytes_out = ctx.bytes_sent();
        let delta_out = bytes_out.saturating_sub(self.last_sent);
        self.last_sent = bytes_out;

        let tcp = net::tcp_counters(shared.tcp_fd.load(Ordering::Relaxed));
        let loss_pct = match (tcp, self.last_tcp) {
            (Some(now), Some(before)) => now.loss_pct_since(&before, delta_out),
            _ => None,
        };
        self.last_tcp = tcp;
        let rtt_ms = tcp
            .map(|t| t.rtt_ms)
            .filter(|rtt| *rtt > 0.0)
            .or_else(|| ctx.server_rtt_ms());

        let frames = shared.frames_window.swap(0, Ordering::Relaxed);
        let paint_count = shared.paint_count.swap(0, Ordering::Relaxed);
        let paint_nanos = shared.paint_nanos.swap(0, Ordering::Relaxed);
        let paint_max = shared.paint_max_nanos.swap(0, Ordering::Relaxed);
        let decode_ms_avg = if paint_count == 0 {
            0.0
        } else {
            paint_nanos as f32 / paint_count as f32 / 1_000_000.0
        };
        let (width, height) = ctx.surface_size();
        let sample = NetSample {
            interval: elapsed,
            rtt_ms,
            bytes_received: delta_in,
            loss_pct,
        };
        let gfx = shared.channel_state(ChannelId::Rdpgfx) == Some(ChannelState::Negotiated);
        let report = EngineMetrics {
            interval_ms: u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX),
            rtt_ms,
            fps: frames as f32 / secs,
            bitrate_kbps: delta_in as f32 * 8.0 / 1000.0 / secs,
            bytes_received: bytes_in,
            bytes_sent: bytes_out,
            frames_decoded: shared.frames_total.load(Ordering::Relaxed),
            frames_dropped: 0,
            packet_loss_pct: loss_pct,
            decode_ms_avg,
            decode_ms_max: paint_max as f32 / 1_000_000.0,
            codec: Some(codec_label(gfx, shared.features)),
            surface_width: width,
            surface_height: height,
            jitter_ms: tcp.map(|t| t.rttvar_ms),
            // Sem o túnel UDP no build, o transporte é sempre TCP; com ele, o FreeRDP não expõe
            // em qual dos dois a sessão está, então não se afirma nada.
            transport: (!shared.features.udp).then(|| "tcp".to_owned()),
            quality: None,
        };
        (sample, report)
    }
}

fn codec_label(gfx: bool, features: BuildFeatures) -> String {
    match (gfx, features.h264, features.hw_decode) {
        (false, _, _) => "rdp-bitmap/remotefx".to_owned(),
        (true, true, true) => "rdpgfx/avc+progressive (hw)".to_owned(),
        (true, true, false) => "rdpgfx/avc+progressive".to_owned(),
        (true, false, _) => "rdpgfx/progressive".to_owned(),
    }
}

/// Qualidade adaptativa (T-307): a decisão só vai para as métricas, e a resolução segue a janela.
/// Trocar a resolução pela rede redesenha a tela inteira, e a rajada sobe o RTT: o controle lia o
/// efeito da própria troca como congestionamento, a tela ficava menor que a janela (esticada) e
/// mudava de tamanho sozinha a cada poucos segundos.
struct QualityState {
    estimator: Estimator,
    controller: Controller,
    /// O que vai pelo `disp`, já com a redução fixa do perfil de rede ("Economia").
    requested: MonitorLayout,
    resolution_cap: u8,
    pending: bool,
}

impl QualityState {
    fn new(shared: &Shared) -> Self {
        let (w, h, scale) = shared.desktop;
        Self {
            estimator: Estimator::default(),
            controller: Controller::new(&shared.knobs),
            // O tamanho da conexão já vem reduzido pelo perfil.
            requested: MonitorLayout::single(u32::from(w), u32::from(h), scale),
            resolution_cap: shared.knobs.max_resolution_scale_percent,
            pending: shared.announce_layout,
        }
    }

    fn observe(&mut self, sample: &NetSample) -> QualityDecision {
        let estimate = self.estimator.push(sample);
        self.controller.observe(&estimate);
        self.controller.current()
    }

    /// A mesma redução que o tamanho inicial e as reconexões recebem: sem ela, o primeiro
    /// redimensionamento no perfil "Economia" pedia a janela inteira.
    fn resize(&mut self, ctx: &Context, shared: &Shared, layout: MonitorLayout) {
        self.requested = scale_layout(&layout, self.resolution_cap);
        self.send(ctx, shared);
    }

    /// Um redimensionamento pedido antes do `disp` negociar é aplicado assim que ele fica pronto.
    fn retry_pending(&mut self, ctx: &Context, shared: &Shared, started: Instant) {
        if self.pending && lock(&shared.channels).disp_ready {
            self.send(ctx, shared);
        }
        if !self.pending
            && shared.requested.disp
            && started.elapsed() > Duration::from_secs(5)
            && shared.channel_state(ChannelId::Disp) == Some(ChannelState::Negotiating)
        {
            shared.set_channel_state(ChannelId::Disp, ChannelState::RefusedByServer);
        }
        if shared.requested.rdpgfx
            && started.elapsed() > Duration::from_secs(5)
            && shared.channel_state(ChannelId::Rdpgfx) == Some(ChannelState::Negotiating)
        {
            shared.set_channel_state(ChannelId::Rdpgfx, ChannelState::RefusedByServer);
        }
    }

    fn send(&mut self, ctx: &Context, shared: &Shared) {
        self.pending = !ctx.send_monitor_layout(shared, &self.requested);
        if !self.pending {
            shared.layout_sent.store(true, Ordering::SeqCst);
        }
    }
}

fn scale_layout(layout: &MonitorLayout, percent: u8) -> MonitorLayout {
    if percent >= 100 {
        return layout.clone();
    }
    let scale = |v: u32| (v.saturating_mul(u32::from(percent)) / 100).max(200);
    let mut out = layout.clone();
    for m in &mut out.monitors {
        m.width = scale(m.width) & !1;
        m.height = scale(m.height);
        m.left = i32::try_from(i64::from(m.left) * i64::from(percent) / 100).unwrap_or(m.left);
        m.top = i32::try_from(i64::from(m.top) * i64::from(percent) / 100).unwrap_or(m.top);
    }
    out
}

#[cfg(test)]
mod tests {
    use everydesk_core::Identity;
    use zeroize::Zeroizing;

    use super::*;
    use crate::{Credentials, FrameUpdate};

    struct SetOnDrop(Arc<AtomicBool>);

    impl Drop for SetOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// Pergunta de certificado que ninguém responde; marca quando a pergunta é largada.
    struct NeverAnswers(Arc<AtomicBool>);

    #[async_trait::async_trait]
    impl EngineCallbacks for NeverAnswers {
        async fn verify_certificate(&self, _: &PeerCertificate, _: &CertContext) -> CertVerdict {
            let _dropped = SetOnDrop(Arc::clone(&self.0));
            std::future::pending().await
        }
        fn on_frame(&self, _: FrameUpdate) {}
        fn on_channel_state(&self, _: ChannelId, _: ChannelState) {}
        fn on_metrics(&self, _: EngineMetrics) {}
        fn on_disconnect(&self, _: DisconnectReason) {}
    }

    #[test]
    fn cancelled_connection_releases_the_pending_certificate_question() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let dropped = Arc::new(AtomicBool::new(false));
        let creds = Credentials::new(
            Identity::parse("maria").unwrap(),
            Zeroizing::new("segredo".to_owned()),
        );
        let shared = Arc::new(Shared::new(
            &ConnectRequest::new("host.example", 3389, creds),
            Arc::new(NeverAnswers(Arc::clone(&dropped))),
            runtime.handle().clone(),
            BuildFeatures {
                h264: false,
                hw_decode: false,
                udp: false,
            },
        ));
        let peer = PeerCertificate {
            der: Vec::new(),
            sha256: "0".repeat(64),
            subject: String::new(),
            issuer: String::new(),
            not_before_unix: None,
            not_after_unix: None,
            chain_trusted: false,
            hostname_matches: false,
        };
        let ctx = CertContext {
            target: CertTarget::Host,
            server_name: "host.example".to_owned(),
            port: 3389,
        };
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let asking = Arc::clone(&shared);
        std::thread::spawn(move || {
            let _ = done_tx.send(asking.ask(peer, ctx));
        });
        std::thread::sleep(Duration::from_millis(50));
        shared.abort(Abort::Cancelled);

        let verdict = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("a thread do FreeRDP continuou presa na pergunta");
        assert!(
            verdict.is_none(),
            "cancelamento não é recusa do certificado"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while !dropped.load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(dropped.load(Ordering::SeqCst), "a pergunta seguiu aberta");
    }

    #[test]
    fn scaling_keeps_even_width_and_minimum() {
        let layout = MonitorLayout::single(1921, 1080, 100);
        let scaled = scale_layout(&layout, 50);
        let m = scaled.monitors[0];
        assert_eq!(m.width % 2, 0);
        assert_eq!((m.width, m.height), (960, 540));
        let tiny = scale_layout(&MonitorLayout::single(300, 300, 100), 50);
        assert!(tiny.monitors[0].width >= 200 && tiny.monitors[0].height >= 200);
        assert_eq!(scale_layout(&layout, 100), layout);
    }

    #[test]
    fn codec_label_reflects_build_and_channel() {
        let soft = BuildFeatures {
            h264: true,
            hw_decode: false,
            udp: false,
        };
        assert_eq!(codec_label(true, soft), "rdpgfx/avc+progressive");
        assert_eq!(codec_label(false, soft), "rdp-bitmap/remotefx");
    }
}
