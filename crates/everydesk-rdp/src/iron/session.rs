use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ironrdp_connector::ConnectionResult;
use ironrdp_connector::Sequence as _;
use ironrdp_connector::connection_activation::{
    ConnectionActivationFactory, ConnectionActivationSequence, ConnectionActivationState,
};
use ironrdp_core::{MonotonicInstant, WriteBuf};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_graphics::pointer::DecodedPointer;
use ironrdp_input::{Database, MousePosition, Operation, WheelRotations};
use ironrdp_pdu::Action;
use ironrdp_pdu::gcc::{Monitor as LayoutMonitor, MonitorFlags};
use ironrdp_pdu::geometry::InclusiveRectangle;
use ironrdp_pdu::mcs::decode_send_data_indication;
use ironrdp_pdu::rdp::autodetect::AutoDetectRequest;
use ironrdp_pdu::rdp::headers::ShareDataPdu;
use ironrdp_pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode};
use ironrdp_pdu::rdp::suppress_output::SuppressOutputPdu;
use ironrdp_rdpeai::client::RdpeaiClient;
use ironrdp_rdpsnd::client::Rdpsnd;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{
    ActiveStage, ActiveStageBuilder, ActiveStageOutput, GracefulDisconnectReason,
};
use ironrdp_tokio::bytes::BytesMut;
use ironrdp_tokio::{FramedWrite as _, TokioFramed, split_tokio_framed};
use tokio::io::{AsyncWriteExt as _, WriteHalf};
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;
use tokio_rustls::client::TlsStream;

use super::audio;
use crate::{
    ChannelId, ChannelSet, ChannelState, ClipboardBridge, ClipboardError, CursorImage, DirtyRegion,
    DisconnectReason, EngineCallbacks, EngineMetrics, FrameUpdate, InputEvent, Monitor,
    MonitorLayout, MouseButton, Rect, RemoteCursor, SessionHandle,
};

type Stream = TlsStream<super::Transport>;
type Writer = TokioFramed<WriteHalf<Stream>>;
type Pdu = io::Result<(Action, BytesMut)>;

/// Relógio monotônico em milissegundos exigido pelo IronRDP para medir RTT e prazos.
fn monotonic_now() -> MonotonicInstant {
    static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let base = BASE.get_or_init(Instant::now);
    MonotonicInstant::from_millis(u64::try_from(base.elapsed().as_millis()).unwrap_or(u64::MAX))
}

/// Agrupa no máximo esta quantidade de PDUs num único quadro, para não atrasar a tela.
const MAX_PDUS_PER_FRAME: usize = 32;

/// O host manda os formatos do som logo depois de liberar a tela, o que no modo privado espera a cortina.
const SOUND_OFFER: Duration = Duration::from_secs(20);

#[derive(Debug)]
enum Command {
    Input(InputEvent),
    Resize(MonitorLayout),
    Visible(bool),
    Disconnect,
}

#[derive(Debug)]
pub(super) struct IronSession {
    commands: mpsc::UnboundedSender<Command>,
    audio: audio::Controls,
    clipboard: NoClipboard,
}

impl SessionHandle for IronSession {
    fn send_input(&self, event: InputEvent) {
        // Erro só quando a sessão já terminou; não há a quem entregar.
        let _ = self.commands.send(Command::Input(event));
    }

    fn resize(&self, layout: MonitorLayout) {
        let _ = self.commands.send(Command::Resize(layout));
    }

    fn set_mic_enabled(&self, enabled: bool) {
        self.audio.set_mic_enabled(enabled);
    }

    fn set_sound_volume(&self, percent: u8) {
        self.audio.set_volume(percent);
    }

    fn set_visible(&self, visible: bool) {
        let _ = self.commands.send(Command::Visible(visible));
    }

    fn clipboard(&self) -> &dyn ClipboardBridge {
        &self.clipboard
    }

    fn disconnect(&self) {
        let _ = self.commands.send(Command::Disconnect);
    }
}

#[derive(Debug)]
struct NoClipboard;

impl ClipboardBridge for NoClipboard {
    fn send_text(&self, _text: String) -> Result<(), ClipboardError> {
        Err(ClipboardError::Unsupported)
    }
}

pub(super) fn start(
    result: ConnectionResult,
    framed: TokioFramed<Stream>,
    cb: Arc<dyn EngineCallbacks>,
    channels: ChannelSet,
    controls: audio::Controls,
    microphone: mpsc::Receiver<audio::Packet>,
) -> IronSession {
    let (commands, command_rx) = mpsc::unbounded_channel();
    let (mut reader, writer) = split_tokio_framed(framed);
    // Fila limitada: se a decodificação atrasar, o TCP segura o servidor em vez de acumular memória.
    let (pdu_tx, pdu_rx) = mpsc::channel::<Pdu>(64);
    let reader_task = tokio::spawn(async move {
        loop {
            let pdu = reader.read_pdu().await;
            let failed = pdu.is_err();
            if pdu_tx.send(pdu).await.is_err() || failed {
                break;
            }
        }
    });

    let mut session = ActiveSession::new(result, writer, cb, channels);
    tokio::spawn(async move {
        let reason = session.run(command_rx, pdu_rx, microphone).await;
        reader_task.abort();
        session.finish(reason);
    });
    IronSession {
        commands,
        audio: controls,
        clipboard: NoClipboard,
    }
}

enum Mode {
    Active,
    Reactivating(Box<ConnectionActivationSequence>),
}

struct ActiveSession {
    stage: ActiveStage,
    image: DecodedImage,
    input: Database,
    writer: Writer,
    cb: Arc<dyn EngineCallbacks>,
    activation: ConnectionActivationFactory,
    mode: Mode,
    dirty: Vec<InclusiveRectangle>,
    seq: u64,
    stats: Stats,
    channels: ChannelSet,
    /// Até quando o host pode oferecer o som sem a tela dizer que ele não oferece.
    sound_offer: Option<Instant>,
    /// Último aviso de `set_visible`; `None` até o primeiro.
    visible: Option<bool>,
}

#[derive(Default)]
struct Stats {
    frames_window: u32,
    frames_total: u64,
    bytes_in_window: u64,
    bytes_in: u64,
    bytes_out: u64,
    decode_total: Duration,
    decode_max: Duration,
    decode_count: u32,
    rtt_ms: Option<f32>,
}

impl ActiveSession {
    fn new(
        result: ConnectionResult,
        writer: Writer,
        cb: Arc<dyn EngineCallbacks>,
        channels: ChannelSet,
    ) -> Self {
        let image = DecodedImage::new(
            PixelFormat::BgrA32,
            result.desktop_size.width,
            result.desktop_size.height,
        );
        cb.on_remote_monitors(remote_monitors(
            result.monitor_layout.map(|layout| layout.monitors),
            result.desktop_size.width,
            result.desktop_size.height,
        ));
        let stage = ActiveStageBuilder {
            static_channels: result.static_channels,
            user_channel_id: result.user_channel_id,
            io_channel_id: result.io_channel_id,
            message_channel_id: result.message_channel_id,
            share_id: result.share_id,
            compression_type: result.compression_type,
            enable_server_pointer: result.enable_server_pointer,
            pointer_software_rendering: result.pointer_software_rendering,
        }
        .build();
        Self {
            stage,
            image,
            input: Database::new(),
            writer,
            cb,
            activation: result.activation_factory,
            mode: Mode::Active,
            dirty: Vec::new(),
            seq: 0,
            stats: Stats::default(),
            channels,
            sound_offer: Some(Instant::now() + SOUND_OFFER),
            visible: None,
        }
    }

    async fn run(
        &mut self,
        mut commands: mpsc::UnboundedReceiver<Command>,
        mut pdus: mpsc::Receiver<Pdu>,
        mut microphone: mpsc::Receiver<audio::Packet>,
    ) -> DisconnectReason {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ticker.tick().await;
        let mut window_start = Instant::now();
        let mut pending = 0usize;
        loop {
            tokio::select! {
                command = commands.recv() => match command {
                    Some(Command::Input(event)) => {
                        if let Err(reason) = self.handle_input(event).await {
                            return reason;
                        }
                    }
                    Some(Command::Resize(layout)) => {
                        if let Err(reason) = self.handle_resize(&layout).await {
                            return reason;
                        }
                    }
                    Some(Command::Visible(visible)) => {
                        self.visible = Some(visible);
                        // No meio da reativação o servidor não espera este PDU: vai no fim dela.
                        if matches!(self.mode, Mode::Active)
                            && let Err(reason) = self.send_visibility().await
                        {
                            return reason;
                        }
                    }
                    Some(Command::Disconnect) | None => return self.shutdown(&mut pdus).await,
                },
                pdu = pdus.recv() => {
                    match pdu {
                        Some(Ok((action, bytes))) => {
                            match self.handle_pdu(action, &bytes).await {
                                Ok(None) => {}
                                Ok(Some(reason)) | Err(reason) => return reason,
                            }
                            pending += 1;
                            if pdus.is_empty() || pending >= MAX_PDUS_PER_FRAME {
                                self.flush_frame();
                                pending = 0;
                            }
                        }
                        Some(Err(e)) => return DisconnectReason::NetworkLost { detail: e.to_string() },
                        None => return DisconnectReason::NetworkLost {
                            detail: "leitura encerrada".to_owned(),
                        },
                    }
                }
                Some(packet) = microphone.recv() => {
                    if let Err(reason) = self.send_microphone(packet).await {
                        return reason;
                    }
                }
                _ = ticker.tick() => {
                    self.emit_metrics(window_start.elapsed());
                    window_start = Instant::now();
                    self.notice_missing_sound();
                }
            }
        }
    }

    fn finish(self, reason: DisconnectReason) {
        // Solta o alto-falante e o microfone antes de avisar o fim.
        drop(self.stage);
        for channel in self.channels.iter() {
            let carried = match channel {
                ChannelId::Disp => true,
                ChannelId::Rdpsnd | ChannelId::Audin => audio::AVAILABLE,
                ChannelId::Rdpgfx | ChannelId::Cliprdr | ChannelId::Camera => false,
            };
            if carried {
                self.cb.on_channel_state(channel, ChannelState::Closed);
            }
        }
        self.cb.on_disconnect(reason);
    }

    async fn send_microphone(
        &mut self,
        (channel_id, messages): audio::Packet,
    ) -> Result<(), DisconnectReason> {
        // No meio de uma troca de tamanho o pacote sobra, e o que ficou na fila depois de o host fechar o canal
        // iria para um canal que não existe mais.
        let open = self
            .stage
            .get_dvc::<RdpeaiClient>()
            .is_some_and(|channel| channel.channel_id() == channel_id);
        if !open || matches!(self.mode, Mode::Reactivating(_)) {
            return Ok(());
        }
        let frame = self.stage.encode_dvc_messages(messages).map_err(|e| {
            DisconnectReason::ProtocolError {
                detail: e.to_string(),
            }
        })?;
        self.write(&frame).await
    }

    /// Host sem som, ou com ele negado pela política, não responde nada: sem isto a tela diria "negociando" para
    /// sempre. Se a oferta vier depois, o estado muda de novo.
    fn notice_missing_sound(&mut self) {
        if self.sound_offer.is_none_or(|limit| Instant::now() < limit) {
            return;
        }
        self.sound_offer = None;
        let silent = self
            .stage
            .get_svc_processor::<Rdpsnd>()
            .is_some_and(|sound| sound.version().is_err());
        if silent {
            self.cb
                .on_channel_state(ChannelId::Rdpsnd, ChannelState::RefusedByServer);
        }
    }

    async fn write(&mut self, frame: &[u8]) -> Result<(), DisconnectReason> {
        if frame.is_empty() {
            return Ok(());
        }
        self.stats.bytes_out += frame.len() as u64;
        self.writer
            .write_all(frame)
            .await
            .map_err(|e| DisconnectReason::NetworkLost {
                detail: e.to_string(),
            })
    }

    async fn handle_pdu(
        &mut self,
        action: Action,
        bytes: &[u8],
    ) -> Result<Option<DisconnectReason>, DisconnectReason> {
        self.stats.bytes_in += bytes.len() as u64;
        self.stats.bytes_in_window += bytes.len() as u64;
        if matches!(self.mode, Mode::Reactivating(_)) && !self.is_channel_data(action, bytes) {
            return self.step_reactivation(action, bytes).await.map(|()| None);
        }

        let started = Instant::now();
        let outputs = self
            .stage
            .process(&mut self.image, action, bytes, Some(monotonic_now()))
            .map_err(|e| DisconnectReason::ProtocolError {
                detail: e.to_string(),
            })?;
        let elapsed = started.elapsed();
        self.stats.decode_total += elapsed;
        self.stats.decode_max = self.stats.decode_max.max(elapsed);
        self.stats.decode_count += 1;

        let mut cursor = None;
        for output in outputs {
            match output {
                ActiveStageOutput::ResponseFrame(frame) => self.write(&frame).await?,
                ActiveStageOutput::GraphicsUpdate(rect) => self.dirty.push(rect),
                ActiveStageOutput::Terminate(reason) => return Ok(Some(graceful(reason))),
                ActiveStageOutput::DeactivateAll => {
                    self.mode = Mode::Reactivating(Box::new(self.activation.create()));
                }
                ActiveStageOutput::AutoDetect(
                    AutoDetectRequest::NetworkCharacteristicsResult { average_rtt_ms, .. },
                ) => self.stats.rtt_ms = Some(average_rtt_ms as f32),
                ActiveStageOutput::PointerDefault => cursor = Some(RemoteCursor::Default),
                ActiveStageOutput::PointerHidden => cursor = Some(RemoteCursor::Hidden),
                ActiveStageOutput::PointerBitmap(pointer) => cursor = Some(remote_cursor(&pointer)),
                ActiveStageOutput::MonitorLayout(monitors) => {
                    self.cb.on_remote_monitors(remote_monitors(
                        Some(monitors),
                        self.image.width(),
                        self.image.height(),
                    ));
                }
                _ => {}
            }
        }
        // O ponteiro em cache chega como "escondido" seguido da imagem: só a última forma vai à UI,
        // senão o cursor piscaria a cada troca.
        if let Some(cursor) = cursor {
            self.cb.on_cursor(cursor);
        }
        Ok(None)
    }

    /// O som não para enquanto o servidor muda o tamanho da tela, e a sequência de reativação encerraria a sessão
    /// com um pacote que não é dela.
    fn is_channel_data(&self, action: Action, bytes: &[u8]) -> bool {
        action == Action::X224
            && decode_send_data_indication(bytes)
                .is_ok_and(|data| data.channel_id != self.activation.io_channel_id())
    }

    /// Sequência de desativação-reativação (MS-RDPBCGR 1.3.1.3): o servidor mudou o tamanho.
    async fn step_reactivation(
        &mut self,
        action: Action,
        bytes: &[u8],
    ) -> Result<(), DisconnectReason> {
        if action != Action::X224 {
            return Ok(());
        }
        let mut buf = WriteBuf::new();
        let mut frames = Vec::new();
        let (finalized, layout) = {
            let Mode::Reactivating(sequence) = &mut self.mode else {
                return Ok(());
            };
            let written = sequence
                .step(bytes, Some(monotonic_now()), &mut buf)
                .map_err(protocol)?;
            if let Some(len) = written.size() {
                frames.push(buf.filled()[..len].to_vec());
            }
            while sequence.next_pdu_hint().is_none() && !sequence.state().is_terminal() {
                buf.clear();
                let written = sequence.step_no_input(&mut buf).map_err(protocol)?;
                if let Some(len) = written.size() {
                    frames.push(buf.filled()[..len].to_vec());
                }
            }
            (
                sequence.connection_activation_state(),
                sequence.monitor_layout(),
            )
        };
        for frame in frames {
            self.write(&frame).await?;
        }
        if let ConnectionActivationState::Finalized {
            desktop_size,
            share_id,
            enable_server_pointer,
            pointer_software_rendering,
            static_channel_chunk_size,
            ..
        } = finalized
        {
            crate::event::check_desktop_size(desktop_size.width.into(), desktop_size.height.into())
                .map_err(|detail| DisconnectReason::ProtocolError { detail })?;
            let reactivated = self.stage.reactivate(
                self.activation.io_channel_id(),
                self.activation.user_channel_id(),
                share_id,
                enable_server_pointer,
                pointer_software_rendering,
                static_channel_chunk_size,
            );
            if !reactivated {
                return Err(DisconnectReason::ProtocolError {
                    detail: "reativação com tamanho de bloco de canal inválido".to_owned(),
                });
            }
            self.image =
                DecodedImage::new(PixelFormat::BgrA32, desktop_size.width, desktop_size.height);
            self.mode = Mode::Active;
            self.cb.on_remote_monitors(remote_monitors(
                layout.map(|layout| layout.monitors),
                desktop_size.width,
                desktop_size.height,
            ));
            self.send_visibility().await?;
        }
        Ok(())
    }

    async fn send_visibility(&mut self) -> Result<(), DisconnectReason> {
        let Some(visible) = self.visible else {
            return Ok(());
        };
        let desktop_rect = visible.then(|| InclusiveRectangle {
            left: 0,
            top: 0,
            right: self.image.width().saturating_sub(1),
            bottom: self.image.height().saturating_sub(1),
        });
        let mut frame = WriteBuf::new();
        self.stage
            .encode_static(
                &mut frame,
                ShareDataPdu::SuppressOutput(SuppressOutputPdu { desktop_rect }),
            )
            .map_err(|e| DisconnectReason::ProtocolError {
                detail: e.to_string(),
            })?;
        self.write(frame.filled()).await
    }

    async fn handle_input(&mut self, event: InputEvent) -> Result<(), DisconnectReason> {
        let events = match event {
            InputEvent::ReleaseAll => self.input.release_all(),
            InputEvent::Wheel { vertical, delta } => self.input.apply(wheel_steps(vertical, delta)),
            other => self.input.apply(to_operation(other)),
        };
        let outputs = self
            .stage
            .process_fastpath_input(&mut self.image, &events)
            .map_err(|e| DisconnectReason::ProtocolError {
                detail: e.to_string(),
            })?;
        for output in outputs {
            match output {
                ActiveStageOutput::ResponseFrame(frame) => self.write(&frame).await?,
                ActiveStageOutput::GraphicsUpdate(rect) => self.dirty.push(rect),
                _ => {}
            }
        }
        Ok(())
    }

    async fn handle_resize(&mut self, layout: &MonitorLayout) -> Result<(), DisconnectReason> {
        let Some(monitor) = layout.primary() else {
            return Ok(());
        };
        // MS-RDPEDISP 2.2.2.2.1: largura par entre 200 e 8192, altura entre 200 e 8192.
        let width = (monitor.width.clamp(200, 8192)) & !1;
        let height = monitor.height.clamp(200, 8192);
        let scale = u32::from(monitor.scale_percent);
        match self.stage.encode_resize(width, height, Some(scale), None) {
            Some(Ok(frame)) => self.write(&frame).await,
            Some(Err(e)) => {
                tracing::warn!(erro = %e, "falha ao codificar redimensionamento");
                Ok(())
            }
            None => Ok(()),
        }
    }

    async fn shutdown(&mut self, pdus: &mut mpsc::Receiver<Pdu>) -> DisconnectReason {
        if let Ok(outputs) = self.stage.graceful_shutdown() {
            for output in outputs {
                if let ActiveStageOutput::ResponseFrame(frame) = output
                    && self.write(&frame).await.is_err()
                {
                    return DisconnectReason::UserRequested;
                }
            }
            // Esperar a resposta do servidor evita deixar a sessão pendurada do lado dele.
            let _ = tokio::time::timeout(Duration::from_secs(2), self.drain_until_terminate(pdus))
                .await;
        }
        let _ = self.writer.get_inner_mut().0.shutdown().await;
        DisconnectReason::UserRequested
    }

    async fn drain_until_terminate(&mut self, pdus: &mut mpsc::Receiver<Pdu>) {
        while let Some(Ok((action, bytes))) = pdus.recv().await {
            let Ok(outputs) =
                self.stage
                    .process(&mut self.image, action, &bytes, Some(monotonic_now()))
            else {
                return;
            };
            for output in outputs {
                match output {
                    ActiveStageOutput::ResponseFrame(frame) => {
                        if self.write(&frame).await.is_err() {
                            return;
                        }
                    }
                    ActiveStageOutput::Terminate(_) => return,
                    _ => {}
                }
            }
        }
    }

    fn flush_frame(&mut self) {
        if self.dirty.is_empty() {
            return;
        }
        let width = self.image.width();
        let height = self.image.height();
        let stride = self.image.stride();
        let data = self.image.data();
        let regions = self
            .dirty
            .drain(..)
            .filter_map(|rect| copy_region(data, stride, width, height, &rect))
            .collect();
        self.seq += 1;
        self.stats.frames_window += 1;
        self.stats.frames_total += 1;
        self.cb.on_frame(FrameUpdate {
            seq: self.seq,
            surface_width: width,
            surface_height: height,
            regions,
        });
    }

    fn emit_metrics(&mut self, elapsed: Duration) {
        let secs = elapsed.as_secs_f32().max(0.001);
        let stats = &mut self.stats;
        let decode_ms_avg = if stats.decode_count == 0 {
            0.0
        } else {
            stats.decode_total.as_secs_f32() * 1000.0 / stats.decode_count as f32
        };
        self.cb.on_metrics(EngineMetrics {
            interval_ms: u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX),
            rtt_ms: stats.rtt_ms,
            fps: stats.frames_window as f32 / secs,
            bitrate_kbps: stats.bytes_in_window as f32 * 8.0 / 1000.0 / secs,
            bytes_received: stats.bytes_in,
            bytes_sent: stats.bytes_out,
            frames_decoded: stats.frames_total,
            frames_dropped: 0,
            packet_loss_pct: None,
            decode_ms_avg,
            decode_ms_max: stats.decode_max.as_secs_f32() * 1000.0,
            codec: Some("rdp-bitmap/remotefx".to_owned()),
            surface_width: self.image.width(),
            surface_height: self.image.height(),
            jitter_ms: None,
            transport: Some("tcp".to_owned()),
            quality: None,
        });
        stats.frames_window = 0;
        stats.bytes_in_window = 0;
        stats.decode_total = Duration::ZERO;
        stats.decode_max = Duration::ZERO;
        stats.decode_count = 0;
    }
}

fn protocol(error: ironrdp_connector::ConnectorError) -> DisconnectReason {
    DisconnectReason::ProtocolError {
        detail: error.to_string(),
    }
}

fn graceful(reason: GracefulDisconnectReason) -> DisconnectReason {
    match reason {
        GracefulDisconnectReason::UserInitiated => DisconnectReason::UserRequested,
        GracefulDisconnectReason::ServerInitiated => DisconnectReason::ServerRequested {
            detail: reason.description(),
        },
        // O IronRDP só entrega o texto do código.
        GracefulDisconnectReason::Other(detail) if detail == SERVER_DENIED.description() => {
            DisconnectReason::ServerDenied { detail }
        }
        GracefulDisconnectReason::Other(detail) => DisconnectReason::ServerRequested { detail },
    }
}

const SERVER_DENIED: ErrorInfo =
    ErrorInfo::ProtocolIndependentCode(ProtocolIndependentCode::ServerDeniedConnection);

/// Monitores do Monitor Layout PDU (bordas inclusivas, primário em 0,0) no espaço do quadro, que começa
/// no canto do conjunto. O que passa do quadro é cortado: o `rdpd` manda o monitor único com a borda
/// exclusiva.
fn remote_monitors(layout: Option<Vec<LayoutMonitor>>, width: u16, height: u16) -> Vec<Monitor> {
    let layout = layout.unwrap_or_default();
    let (Some(left), Some(top)) = (
        layout.iter().map(|m| m.left).min(),
        layout.iter().map(|m| m.top).min(),
    ) else {
        return Vec::new();
    };
    layout
        .iter()
        .filter_map(|m| {
            let x = i64::from(m.left) - i64::from(left);
            let y = i64::from(m.top) - i64::from(top);
            let w = (i64::from(m.right) - i64::from(m.left) + 1).min(i64::from(width) - x);
            let h = (i64::from(m.bottom) - i64::from(m.top) + 1).min(i64::from(height) - y);
            if w <= 0 || h <= 0 {
                return None;
            }
            Some(Monitor {
                left: i32::try_from(x).ok()?,
                top: i32::try_from(y).ok()?,
                width: u32::try_from(w).ok()?,
                height: u32::try_from(h).ok()?,
                scale_percent: 100,
                primary: m.flags.contains(MonitorFlags::PRIMARY),
            })
        })
        .collect()
}

/// O alvo acelerado do IronRDP entrega RGBA sem pré-multiplicar; o motor fala BGRA.
fn remote_cursor(pointer: &DecodedPointer) -> RemoteCursor {
    if pointer.width == 0 || pointer.height == 0 {
        return RemoteCursor::Hidden;
    }
    let mut pixels = pointer.bitmap_data.clone();
    for pixel in pixels.as_chunks_mut::<4>().0 {
        pixel.swap(0, 2);
    }
    let hotspot = (pointer.hotspot_x, pointer.hotspot_y);
    CursorImage::new(pointer.width, pointer.height, hotspot, pixels)
        .map_or(RemoteCursor::Default, RemoteCursor::Image)
}

/// O campo da roda tem 9 bits com sinal e o IronRDP satura o que passar disso: a rolagem rápida
/// vira vários eventos, como no motor FreeRDP.
fn wheel_steps(vertical: bool, delta: i16) -> Vec<Operation> {
    let mut remaining = delta;
    let mut steps = Vec::new();
    while remaining != 0 {
        let step = remaining.clamp(-255, 255);
        remaining -= step;
        steps.push(Operation::WheelRotations(WheelRotations {
            is_vertical: vertical,
            rotation_units: step,
        }));
    }
    steps
}

fn to_operation(event: InputEvent) -> Option<Operation> {
    use ironrdp_input::{MouseButton as IronButton, Scancode as IronScancode};
    let button = |b: MouseButton| match b {
        MouseButton::Left => IronButton::Left,
        MouseButton::Middle => IronButton::Middle,
        MouseButton::Right => IronButton::Right,
        MouseButton::X1 => IronButton::X1,
        MouseButton::X2 => IronButton::X2,
    };
    Some(match event {
        InputEvent::Key { scancode, pressed } => {
            let code = IronScancode::from_u8(scancode.extended, scancode.code);
            if pressed {
                Operation::KeyPressed(code)
            } else {
                Operation::KeyReleased(code)
            }
        }
        InputEvent::Unicode { ch, pressed } => {
            if pressed {
                Operation::UnicodeKeyPressed(ch)
            } else {
                Operation::UnicodeKeyReleased(ch)
            }
        }
        InputEvent::MouseMove { x, y } => Operation::MouseMove(MousePosition { x, y }),
        InputEvent::MouseButton { button: b, pressed } => {
            if pressed {
                Operation::MouseButtonPressed(button(b))
            } else {
                Operation::MouseButtonReleased(button(b))
            }
        }
        InputEvent::Wheel { .. } | InputEvent::ReleaseAll => return None,
    })
}

fn copy_region(
    data: &[u8],
    stride: usize,
    width: u16,
    height: u16,
    rect: &InclusiveRectangle,
) -> Option<DirtyRegion> {
    if rect.left >= width || rect.top >= height || rect.left > rect.right || rect.top > rect.bottom
    {
        return None;
    }
    let right = rect.right.min(width - 1);
    let bottom = rect.bottom.min(height - 1);
    let region_width = right - rect.left + 1;
    let region_height = bottom - rect.top + 1;
    let row_bytes = usize::from(region_width) * 4;
    let mut pixels = Vec::with_capacity(row_bytes * usize::from(region_height));
    for row in rect.top..=bottom {
        let start = usize::from(row) * stride + usize::from(rect.left) * 4;
        pixels.extend_from_slice(data.get(start..start + row_bytes)?);
    }
    Some(DirtyRegion {
        rect: Rect {
            x: rect.left,
            y: rect.top,
            width: region_width,
            height: region_height,
        },
        pixels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_region_clips_to_surface() {
        let width = 4u16;
        let height = 2u16;
        let data: Vec<u8> = (0..u8::try_from(width * height * 4).unwrap()).collect();
        let rect = InclusiveRectangle {
            left: 2,
            top: 1,
            right: 10,
            bottom: 10,
        };
        let region = copy_region(&data, usize::from(width) * 4, width, height, &rect).unwrap();
        assert_eq!(
            region.rect,
            Rect {
                x: 2,
                y: 1,
                width: 2,
                height: 1
            }
        );
        assert_eq!(region.pixels, data[24..32]);
    }

    #[test]
    fn a_denied_connection_is_told_apart_from_other_endings() {
        let ended = |code| {
            let info = ErrorInfo::ProtocolIndependentCode(code);
            graceful(GracefulDisconnectReason::Other(info.description()))
        };
        assert!(matches!(
            ended(ProtocolIndependentCode::ServerDeniedConnection),
            DisconnectReason::ServerDenied { .. }
        ));
        assert!(matches!(
            ended(ProtocolIndependentCode::DisconnectedByOtherconnection),
            DisconnectReason::ServerRequested { .. }
        ));
    }

    #[test]
    fn remote_monitors_start_at_the_frame_corner() {
        let monitor = |left, top, right, bottom, primary: bool| LayoutMonitor {
            left,
            top,
            right,
            bottom,
            flags: if primary {
                MonitorFlags::PRIMARY
            } else {
                MonitorFlags::empty()
            },
        };
        // Secundário à esquerda do primário, como o Windows descreve.
        let layout = vec![
            monitor(0, 0, 1919, 1079, true),
            monitor(-1280, 56, -1, 1079, false),
        ];
        let monitors = remote_monitors(Some(layout), 3200, 1080);
        assert_eq!(
            monitors
                .iter()
                .map(|m| (m.left, m.top, m.width, m.height, m.primary))
                .collect::<Vec<_>>(),
            vec![(1280, 0, 1920, 1080, true), (0, 56, 1280, 1024, false)]
        );
        // Monitor único com a borda exclusiva: cortado no quadro.
        let single = remote_monitors(Some(vec![monitor(0, 0, 1280, 800, true)]), 1280, 800);
        assert_eq!((single[0].width, single[0].height), (1280, 800));
        assert!(remote_monitors(None, 1280, 800).is_empty());
    }

    #[test]
    fn release_all_has_no_single_operation() {
        assert!(to_operation(InputEvent::ReleaseAll).is_none());
    }

    /// O app manda até ±480 por evento; o IronRDP satura em 255, e a rolagem rápida perdia metade.
    #[test]
    fn fast_wheel_keeps_the_whole_rotation() {
        let mut input = Database::new();
        let sent: i32 = [480i16, -480, i16::MIN]
            .into_iter()
            .flat_map(|delta| input.apply(wheel_steps(true, delta)))
            .map(|event| match event {
                ironrdp_pdu::input::fast_path::FastPathInputEvent::MouseEvent(mouse) => {
                    i32::from(mouse.number_of_wheel_rotation_units)
                }
                other => panic!("esperado evento de roda: {other:?}"),
            })
            .sum();
        assert_eq!(sent, i32::from(i16::MIN), "480 e -480 se anulam");
    }

    #[test]
    fn decoded_pointer_becomes_bgra_cursor() {
        let pointer = DecodedPointer {
            width: 1,
            height: 2,
            hotspot_x: 0,
            hotspot_y: 1,
            bitmap_data: vec![1, 2, 3, 4, 5, 6, 7, 8],
        };
        let RemoteCursor::Image(image) = remote_cursor(&pointer) else {
            panic!("esperado cursor com imagem");
        };
        assert_eq!(image.pixels, [3, 2, 1, 4, 7, 6, 5, 8]);
        assert_eq!((image.hotspot_x, image.hotspot_y), (0, 1));
        assert_eq!(
            remote_cursor(&DecodedPointer::new_invisible()),
            RemoteCursor::Hidden
        );
    }
}
