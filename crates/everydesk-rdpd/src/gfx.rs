//! H.264 pelo canal gráfico (EGFX, AVC420) quando o cliente e o sistema permitem; RemoteFX quando não
//! (SPEC §6.18, T-187). A tela de cada conexão continua produzindo bitmaps, um por monitor no lugar dele
//! (T-190). Aqui eles são compostos numa tela inteira, codificada fora do laço da conexão; com o canal
//! pronto, ela vai só por ele. O cursor segue pelo caminho de sempre.

use std::ffi::OsString;
use std::num::{NonZeroU16, NonZeroUsize};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use everydesk_h264::{Bgrx, Encoder};
use futures_util::future::OptionFuture;
use ironrdp_displaycontrol::pdu::DisplayControlMonitorLayout;
use ironrdp_dvc::DvcMessage;
use ironrdp_egfx::pdu::{Avc420Region, CapabilitiesAdvertisePdu, CapabilitySet};
use ironrdp_egfx::server::{GraphicsPipelineHandler, GraphicsPipelineServer};
use ironrdp_pdu::gcc::{Monitor, MonitorFlags};
use ironrdp_server::{
    BitmapUpdate, DesktopSize, DisplayUpdate, EgfxServerMessage, EgfxWritten, GfxDvcBridge,
    GfxServerFactory, GfxServerHandle, PixelFormat, RdpServerDisplay, RdpServerDisplayUpdates,
    ServerEvent, ServerEventSender,
};
use ironrdp_svc::ChannelFlags;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::{JoinError, JoinHandle};
use tokio::time::Instant;

/// O mesmo teto do RemoteFX (desktop.rs): trabalho de escritório não pede mais.
const FRAME_INTERVAL: Duration = Duration::from_millis(33);
/// Só informativo para o cliente; a quantização real é do controle de taxa do codificador.
const REGION_QP: u8 = 22;
/// O mstsc também manda o SuppressOutput no começo da conexão, antes de a tela existir, e por
/// instantes sob carga: a marca só para os quadros depois do primeiro e com 1 s seguido.
const SUPPRESS_DEBOUNCE: Duration = Duration::from_secs(1);
/// O cliente que volta não acorda este laço: a tela parada confere a marca de tempos em tempos.
const SUPPRESS_POLL: Duration = Duration::from_millis(100);
/// Eventos do canal entregues ao laço do servidor e ainda não escritos ao cliente. Além disso a rede não
/// acompanha e o quadro novo só esperaria na fila. Vale também com os acks suspensos (MS-RDPEGFX), quando
/// a contrapressão pelas confirmações não age e a fila do laço cresceria sem teto.
const WRITE_BACKLOG: usize = 2;
/// Parte mínima da taxa de criação do codificador (`everydesk_h264::max_bitrate`).
const RATE_MIN_SHARE: f32 = 0.125;
/// Espera pela contrapressão que conta como rede ou cliente sem acompanhar: a vez de um quadro perdida.
const RATE_HOLD: Duration = FRAME_INTERVAL;
/// Entre quedas: o efeito de uma queda aparece em poucos quadros, com a fila de escrita curta.
const RATE_STEP: Duration = Duration::from_millis(500);
/// Sem espera por esse tempo, a taxa sobe um degrau.
const RATE_RECOVERY: Duration = Duration::from_secs(2);

/// Estado de uma conexão compartilhado entre o canal (callbacks do IronRDP) e a tela.
struct Shared {
    server: Mutex<Option<GfxServerHandle>>,
    events: Mutex<Option<mpsc::UnboundedSender<ServerEvent>>>,
    /// Muda a cada negociação do canal (a primeira e as renegociações do cliente) e quando ele fecha.
    changes: watch::Sender<u64>,
    /// Confirmação de quadro do cliente ou escrita concluída: a contrapressão pode ter acabado.
    progress: Notify,
    /// Eventos do canal entregues ao laço do servidor e ainda não escritos (`WRITE_BACKLOG`).
    queued: AtomicUsize,
    /// O H.264 falhou nesta conexão e não volta.
    failed: AtomicBool,
    /// O cliente recusou o AVC420; avisado uma vez.
    refused: AtomicBool,
    /// SuppressOutput do cliente (minimizado), marcado pelo IronRDP.
    suppressed: Arc<AtomicBool>,
}

/// Canal gráfico de uma conexão: a fábrica vai para o IronRDP, o elo para a tela. `suppressed` é a
/// mesma marca entregue ao IronRDP (`with_display_suppressed_handle`).
pub fn channel(library: OsString, suppressed: Arc<AtomicBool>) -> (Factory, Link) {
    let shared = Arc::new(Shared {
        server: Mutex::default(),
        events: Mutex::default(),
        changes: watch::Sender::new(0),
        progress: Notify::new(),
        queued: AtomicUsize::new(0),
        failed: AtomicBool::new(false),
        refused: AtomicBool::new(false),
        suppressed,
    });
    (Factory(Arc::clone(&shared)), Link { shared, library })
}

/// Elo sem canal gráfico (sem H.264 utilizável): a tela segue no caminho clássico, ainda parando os
/// quadros com o cliente minimizado.
pub fn classic(suppressed: Arc<AtomicBool>) -> Link {
    let (_, link) = channel(OsString::new(), suppressed);
    link.shared.failed.store(true, Ordering::Relaxed);
    link
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct Factory(Arc<Shared>);

impl ServerEventSender for Factory {
    fn set_sender(&mut self, sender: mpsc::UnboundedSender<ServerEvent>) {
        *lock(&self.0.events) = Some(sender);
    }
}

impl GfxServerFactory for Factory {
    fn build_gfx_handler(&self) -> Box<dyn GraphicsPipelineHandler> {
        Box::new(Handler(Arc::clone(&self.0)))
    }

    fn build_server_with_handle(&self) -> Option<(GfxDvcBridge, GfxServerHandle)> {
        let handle = Arc::new(Mutex::new(GraphicsPipelineServer::new(
            self.build_gfx_handler(),
        )));
        *lock(&self.0.server) = Some(Arc::clone(&handle));
        Some((GfxDvcBridge::new(Arc::clone(&handle)), handle))
    }
}

/// Chamado com o canal travado: só sinaliza, nunca mexe nele.
struct Handler(Arc<Shared>);

impl GraphicsPipelineHandler for Handler {
    fn capabilities_advertise(&mut self, _pdu: &CapabilitiesAdvertisePdu) {}

    fn on_ready(&mut self, negotiated: &CapabilitySet) {
        tracing::debug!(?negotiated, "canal gráfico negociado");
        self.0.changes.send_modify(|n| *n += 1);
    }

    fn on_close(&mut self) {
        self.0.changes.send_modify(|n| *n += 1);
    }

    fn on_frame_ack(&mut self, _frame_id: u32, _queue_depth: u32, _total_frames_decoded: u32) {
        self.0.progress.notify_one();
    }
}

#[derive(Clone)]
pub struct Link {
    shared: Arc<Shared>,
    library: OsString,
}

impl Link {
    fn server(&self) -> Option<GfxServerHandle> {
        lock(&self.shared.server).clone()
    }

    /// Para o IronRDP avisar quantos eventos do canal cada escrita levou ao cliente
    /// (`with_egfx_written`).
    pub fn written(&self) -> EgfxWritten {
        let shared = Arc::clone(&self.shared);
        Arc::new(move |count| {
            let _ = shared
                .queued
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |queued| {
                    Some(queued.saturating_sub(count))
                });
            shared.progress.notify_one();
        })
    }

    /// Mensagens que o canal acumulou, para a fila de eventos da conexão.
    fn flush(&self, server: &mut GraphicsPipelineServer) {
        let messages = server.drain_output();
        let Some(channel) = server.channel_id() else {
            return;
        };
        self.send(channel, messages);
    }

    fn send(&self, channel: u32, messages: Vec<DvcMessage>) {
        if messages.is_empty() {
            return;
        }
        let Some(events) = lock(&self.shared.events).clone() else {
            return;
        };
        match ironrdp_dvc::encode_dvc_messages(channel, messages, ChannelFlags::SHOW_PROTOCOL) {
            Ok(messages) => {
                self.shared.queued.fetch_add(1, Ordering::Relaxed);
                // Fila fechada é conexão terminando.
                let _ = events.send(ServerEvent::Egfx(EgfxServerMessage::SendMessages {
                    messages,
                }));
            }
            Err(e) => tracing::warn!(error = %e, "mensagens do canal gráfico não codificadas"),
        }
    }
}

/// Tela com o H.264 por cima, quando o elo tem canal gráfico.
pub struct Gfx<D> {
    inner: D,
    link: Link,
}

impl<D> Gfx<D> {
    pub fn new(inner: D, link: Link) -> Self {
        Self { inner, link }
    }
}

#[async_trait]
impl<D: RdpServerDisplay> RdpServerDisplay for Gfx<D> {
    async fn size(&mut self) -> DesktopSize {
        self.inner.size().await
    }

    async fn request_initial_size(&mut self, client_size: DesktopSize) -> DesktopSize {
        self.inner.request_initial_size(client_size).await
    }

    async fn updates(&mut self) -> anyhow::Result<Box<dyn RdpServerDisplayUpdates>> {
        let link = self.link.clone();
        // Antes do fluxo, que não é `Send` e não atravessa um `await`. Se a tela mudar de tamanho ao
        // começar, o primeiro quadro chega como redimensionamento.
        let size = self.inner.size().await;
        let inner = self.inner.updates().await?;
        Ok(Box::new(Updates::new(inner, link, size)))
    }

    fn request_layout(&mut self, layout: DisplayControlMonitorLayout) {
        self.inner.request_layout(layout);
    }

    fn request_client_monitors(&mut self, monitors: &[Monitor]) {
        self.inner.request_client_monitors(monitors);
    }

    fn monitor_layout(&self) -> Vec<Monitor> {
        self.inner.monitor_layout()
    }
}

type Update = anyhow::Result<Option<DisplayUpdate>>;
/// Codificador (sem ele quando não abriu), quadro e a superfície da época em que ele foi pedido.
type Encoded = (Option<Encoder>, anyhow::Result<Vec<u8>>, u64);

/// Encerra a leitura da tela de dentro junto com o fluxo.
struct Reader(JoinHandle<()>);

impl Drop for Reader {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Updates {
    /// A tela de dentro é lida por uma tarefa à parte, a pedido: o fluxo dela não é `Send`, e a leitura
    /// não pode ser interrompida no meio a cada quadro codificado.
    requests: mpsc::Sender<()>,
    updates: mpsc::Receiver<Update>,
    /// Pedido feito e ainda sem resposta.
    asked: bool,
    _reader: Reader,
    link: Link,
    changes: watch::Receiver<u64>,
    canvas: Canvas,
    /// Tamanho que o IronRDP conhece desde a ativação; o canal gráfico muda de tamanho sem ele saber.
    activation: DesktopSize,
    /// Canal pronto e com H.264: a tela é codificada e não sai mais pelo caminho clássico, nem à espera
    /// do primeiro quadro. O mstsc que recebe bitmap clássico depois do canal negociado, sem reativação
    /// no meio, fica com a tela preta mesmo decodificando o H.264 (modo privado, 09/12/2026).
    h264: bool,
    /// Superfície do canal gráfico, criada com o primeiro quadro codificado.
    surface: Option<u16>,
    /// Muda a cada superfície recriada: quadro codificado antes dela não vale mais.
    epoch: u64,
    /// Codificador parado; durante a codificação ele está na tarefa.
    encoder: Option<Encoder>,
    encoding: Option<JoinHandle<Encoded>>,
    dirty: bool,
    keyframe: bool,
    next_frame: Instant,
    started: Instant,
    suppression: Suppression,
    rate: Rate,
    /// Bitmap já entregue pelo caminho clássico nesta ativação.
    classic_sent: bool,
    /// Bitmaps retidos pelo caminho clássico com o cliente minimizado: os parciais não somam a tela, e
    /// na volta vai a tela inteira.
    held: bool,
}

/// Cliente minimizado: sem quadros, que ele acumularia para mostrar todos ao voltar, com a entrada
/// travada enquanto isso. A tela continua composta, e o primeiro quadro na volta já é o atual. Vale
/// para o H.264 e para o caminho clássico, onde o IronRDP só guarda a marca.
struct Suppression {
    flag: Arc<AtomicBool>,
    since: Option<Instant>,
    engaged: bool,
}

impl Suppression {
    fn engaged(&mut self, first_frame_sent: bool, now: Instant) -> bool {
        let raised = first_frame_sent && self.flag.load(Ordering::Relaxed);
        if !raised {
            self.since = None;
        }
        let engaged =
            raised && now.duration_since(*self.since.get_or_insert(now)) >= SUPPRESS_DEBOUNCE;
        if engaged != std::mem::replace(&mut self.engaged, engaged) {
            if engaged {
                tracing::debug!("cliente minimizado (SuppressOutput): quadros parados");
            } else {
                tracing::debug!("cliente de volta: quadros retomados");
            }
        }
        engaged
    }
}

/// Taxa do H.264 que acompanha a rede e o cliente, como parte da taxa de criação do codificador: cai
/// quando o quadro pronto espera a contrapressão e volta aos poucos com os quadros saindo na vez (AIMD).
/// No conteúdo de tela, o OpenH264 sem pular quadro só encolhe o quadro até um teto de quantização; daí
/// em diante, a própria espera reduz os quadros por segundo.
struct Rate {
    share: f32,
    /// Desde quando o quadro pronto espera a contrapressão.
    held_since: Option<Instant>,
    last_hold: Instant,
    last_change: Instant,
}

impl Rate {
    fn new(now: Instant) -> Self {
        Self {
            share: 1.0,
            held_since: None,
            last_hold: now,
            last_change: now,
        }
    }

    fn held(&mut self, now: Instant) {
        self.held_since.get_or_insert(now);
    }

    /// A espera que não foi da rede (cliente minimizado) não conta.
    fn idle(&mut self) {
        self.held_since = None;
    }

    /// Quadro começando agora: ajusta a parte pela espera que ele teve.
    fn started(&mut self, now: Instant) {
        let held = self
            .held_since
            .take()
            .is_some_and(|since| now.duration_since(since) >= RATE_HOLD);
        let share = if held {
            self.last_hold = now;
            if now.duration_since(self.last_change) < RATE_STEP {
                return;
            }
            (self.share * 0.75).max(RATE_MIN_SHARE)
        } else if now.duration_since(self.last_hold) >= RATE_RECOVERY
            && now.duration_since(self.last_change) >= RATE_RECOVERY
        {
            (self.share + 0.125).min(1.0)
        } else {
            return;
        };
        if share != self.share {
            tracing::debug!(share, "taxa do H.264 ajustada à rede");
            self.share = share;
            self.last_change = now;
        }
    }

    fn bitrate(&self, width: u16, height: u16) -> u32 {
        (everydesk_h264::max_bitrate(width, height) as f32 * self.share) as u32
    }
}

impl Updates {
    fn new(mut inner: Box<dyn RdpServerDisplayUpdates>, link: Link, size: DesktopSize) -> Self {
        let (requests, mut asked) = mpsc::channel(1);
        let (sender, updates) = mpsc::channel(1);
        let reader = tokio::task::spawn_local(async move {
            while asked.recv().await.is_some() {
                let update = inner.next_update().await;
                let last = !matches!(update, Ok(Some(_)));
                if sender.send(update).await.is_err() || last {
                    break;
                }
            }
        });
        let changes = link.shared.changes.subscribe();
        let suppression = Suppression {
            flag: Arc::clone(&link.shared.suppressed),
            since: None,
            engaged: false,
        };
        let mut updates = Self {
            requests,
            updates,
            asked: false,
            _reader: Reader(reader),
            link,
            changes,
            canvas: Canvas::new(size),
            activation: size,
            h264: false,
            surface: None,
            epoch: 0,
            encoder: None,
            encoding: None,
            dirty: false,
            keyframe: false,
            next_frame: Instant::now(),
            rate: Rate::new(Instant::now()),
            started: Instant::now(),
            suppression,
            classic_sent: false,
            held: false,
        };
        // Canal negociado antes desta ativação: o IronRDP refaz o fluxo depois de redimensionar pelo
        // caminho clássico. Sem superfície ainda, não há tela a repor.
        if *updates.changes.borrow_and_update() > 0 {
            updates.activate();
        }
        updates
    }

    /// Segue o estado do canal. Devolve o que repõe a tela pelo caminho clássico quando o H.264 sai com
    /// ele.
    fn activate(&mut self) -> Option<DisplayUpdate> {
        let shared = &self.link.shared;
        if shared.failed.load(Ordering::Relaxed) {
            return None;
        }
        let server = self.link.server()?;
        let mut gfx = lock(&server);
        let ready = gfx.is_ready();
        if ready && !gfx.supports_avc420() && !shared.refused.swap(true, Ordering::Relaxed) {
            tracing::info!("o cliente não aceita H.264 no canal gráfico; a tela segue em RemoteFX");
        }
        if !ready || !gfx.supports_avc420() {
            drop(gfx);
            // Canal fechado, ou renegociado sem H.264: a superfície no ar o cliente já descartou, e a
            // tela à espera do primeiro quadro nunca saiu. Nos dois casos ela volta pelo caminho clássico.
            self.surface = None;
            let was_h264 = std::mem::replace(&mut self.h264, false);
            return if was_h264 { self.classic() } else { None };
        }
        self.h264 = true;
        self.dirty = self.canvas.painted;
        // Superfície nova, agora ou no primeiro quadro: o cliente não tem quadro anterior.
        self.keyframe = true;
        // Sem superfície, ela só entra com o primeiro quadro pronto (`finish`): se o codificador não
        // abre neste tamanho, o cliente não chega a recebê-la.
        self.surface?;
        // Redimensionamento ou renegociação com a superfície no ar.
        self.surface = self.create_surface(&mut gfx);
        drop(gfx);
        if self.surface.is_none() {
            self.h264 = false;
            return self.classic();
        }
        self.epoch += 1;
        let size = (self.canvas.width, self.canvas.height);
        // O que estiver codificando volta e é descartado (`finish`).
        self.encoder = self
            .encoder
            .take()
            .filter(|encoder| encoder.input_size() == size);
        None
    }

    /// Superfície do tamanho do quadro H.264, múltiplo de 16. A tela (ResetGraphics) fica no tamanho
    /// real e o cliente recorta a sobra, como no gnome-remote-desktop.
    fn create_surface(&self, gfx: &mut GraphicsPipelineServer) -> Option<u16> {
        let (width, height) = (self.canvas.width, self.canvas.height);
        // O ResetGraphics vai sempre com o monitor: o FreeRDP recusa a lista vazia e fecha o canal. O
        // `resize` também apaga a superfície de antes do redimensionamento; depois de uma renegociação
        // a tabela já vem vazia.
        let monitor = Monitor {
            left: 0,
            top: 0,
            right: i32::from(width) - 1,
            bottom: i32::from(height) - 1,
            flags: MonitorFlags::PRIMARY,
        };
        gfx.resize_with_monitors(width, height, vec![monitor]);
        let (surface_width, surface_height) = everydesk_h264::coded_size(width, height);
        let surface = gfx.create_surface(surface_width, surface_height);
        if let Some(id) = surface {
            gfx.map_surface_to_output(id, 0, 0);
        }
        self.link.flush(gfx);
        surface
    }

    fn backpressured(&self) -> bool {
        self.link.shared.queued.load(Ordering::Relaxed) >= WRITE_BACKLOG
            || self
                .link
                .server()
                .is_some_and(|server| lock(&server).should_backpressure())
    }

    /// O primeiro quadro, por qualquer dos caminhos, sai mesmo com a marca (`SUPPRESS_DEBOUNCE`).
    fn suppressed(&mut self) -> bool {
        let first_frame_sent = self.surface.is_some() || self.classic_sent;
        self.suppression.engaged(first_frame_sent, Instant::now())
    }

    /// Começa a codificar a tela quando há mudança, a vez chegou e o cliente acompanha.
    fn pump(&mut self) {
        if !self.h264 || !self.dirty || self.encoding.is_some() {
            return;
        }
        let now = Instant::now();
        if now < self.next_frame {
            return;
        }
        if self.backpressured() {
            self.rate.held(now);
            return;
        }
        if self.suppressed() {
            self.rate.idle();
            self.next_frame = now + SUPPRESS_POLL;
            return;
        }
        self.rate.started(now);
        let encoder = self.encoder.take();
        let keyframe = std::mem::take(&mut self.keyframe);
        let library = self.link.library.clone();
        let frame = self.canvas.frame();
        let bitrate = self.rate.bitrate(frame.width, frame.height);
        let epoch = self.epoch;
        self.dirty = false;
        self.next_frame = now + FRAME_INTERVAL;
        self.encoding = Some(tokio::task::spawn_blocking(move || {
            let mut encoder = match encoder {
                Some(encoder) => encoder,
                // Carregar a biblioteca e preparar o codificador também fica fora do laço.
                None => match Encoder::open(&library, frame.width, frame.height) {
                    Ok(encoder) => encoder,
                    Err(e) => return (None, Err(e), epoch),
                },
            };
            // Codificador novo começa pela taxa cheia no quadro IDR e só depois segue a da conexão.
            encoder.set_bitrate(bitrate);
            if keyframe {
                encoder.force_keyframe();
            }
            let stream = encoder.encode(&frame.as_bgrx());
            (Some(encoder), stream, epoch)
        }));
    }

    fn finish(&mut self, done: Result<Encoded, JoinError>) -> Option<DisplayUpdate> {
        let (encoder, stream, epoch) = match done {
            Ok(done) => done,
            Err(e) => {
                return self.fall_back(&anyhow::Error::new(e).context("tarefa do codificador"));
            }
        };
        if epoch != self.epoch || !self.h264 {
            // Superfície recriada durante a codificação, ou canal fechado, com a tela já de volta ao
            // caminho clássico (`activate`). Do mesmo tamanho, o codificador serve, e o próximo quadro
            // sai como IDR.
            let size = (self.canvas.width, self.canvas.height);
            self.encoder = encoder.filter(|encoder| encoder.input_size() == size);
            return None;
        }
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => return self.fall_back(&e),
        };
        self.encoder = encoder;
        if self.surface.is_none() && !self.open_surface() {
            return self.classic();
        }
        self.submit(&stream);
        None
    }

    /// Primeiro quadro codificado: a superfície entra com ele.
    fn open_surface(&mut self) -> bool {
        let created = self.link.server().and_then(|server| {
            let mut gfx = lock(&server);
            if gfx.is_ready() && gfx.supports_avc420() {
                self.create_surface(&mut gfx)
            } else {
                None
            }
        });
        let Some(surface) = created else {
            // O canal fechou durante a codificação.
            self.h264 = false;
            return false;
        };
        self.surface = Some(surface);
        tracing::info!(
            width = self.canvas.width,
            height = self.canvas.height,
            library = %self.link.library.to_string_lossy(),
            "tela em H.264 pelo canal gráfico"
        );
        true
    }

    fn submit(&mut self, stream: &[u8]) {
        let (Some(surface), Some(server)) = (self.surface, self.link.server()) else {
            return;
        };
        let (width, height) = everydesk_h264::coded_size(self.canvas.width, self.canvas.height);
        let region = Avc420Region::full_frame(width, height, REGION_QP);
        // O EGFX só usa o relógio do quadro para ordenar; dar a volta em 49 dias não importa.
        let timestamp = self.started.elapsed().as_millis() as u32;
        let mut gfx = lock(&server);
        if gfx
            .send_avc420_frame(surface, stream, &[region], timestamp)
            .is_none()
        {
            tracing::debug!("quadro H.264 recusado pelo canal gráfico");
        }
        self.link.flush(&mut gfx);
    }

    /// Desiste do H.264 nesta conexão e devolve o que repõe a tela pelo caminho clássico, que não a
    /// levava desde o canal pronto.
    fn fall_back(&mut self, error: &anyhow::Error) -> Option<DisplayUpdate> {
        tracing::warn!(
            error = format!("{error:#}"),
            "H.264 indisponível; a tela segue em RemoteFX"
        );
        self.link.shared.failed.store(true, Ordering::Relaxed);
        self.h264 = false;
        self.encoder = None;
        if let (Some(surface), Some(server)) = (self.surface.take(), self.link.server()) {
            let mut gfx = lock(&server);
            gfx.delete_surface(surface);
            self.link.flush(&mut gfx);
        }
        self.classic()
    }

    /// Tela de volta ao caminho clássico: reativação se o IronRDP ainda está no tamanho antigo (o fluxo
    /// novo nasce nele), senão a tela inteira.
    fn classic(&mut self) -> Option<DisplayUpdate> {
        let size = DesktopSize {
            width: self.canvas.width,
            height: self.canvas.height,
        };
        if size != self.activation {
            return Some(DisplayUpdate::Resize(size));
        }
        let bitmap = self.canvas.bitmap()?;
        self.classic_sent = true;
        Some(DisplayUpdate::Bitmap(bitmap))
    }

    fn take_inner(&mut self, update: Option<DisplayUpdate>) -> Option<Update> {
        match update {
            None => Some(Ok(None)),
            Some(DisplayUpdate::Bitmap(bitmap)) => {
                let painted = self.canvas.paint(&bitmap);
                if self.h264 {
                    self.dirty = true;
                    return None;
                }
                if self.suppressed() {
                    self.held = true;
                    return None;
                }
                // O IronRDP só compara com o quadro anterior depois de um bitmap da tela inteira, e só
                // quando o formato é o mesmo dele. Depois dele, cada monitor vai na área dele, recortada da
                // tela composta.
                let whole = !std::mem::replace(&mut self.classic_sent, true)
                    | std::mem::take(&mut self.held);
                let bitmap = match whole {
                    true => self.canvas.bitmap(),
                    false => painted.and_then(|area| self.canvas.region(area)),
                };
                bitmap.map(|bitmap| Ok(Some(DisplayUpdate::Bitmap(bitmap))))
            }
            Some(DisplayUpdate::Resize(size)) => {
                self.canvas = Canvas::new(size);
                if self.surface.is_none() {
                    self.activation = size;
                    return Some(Ok(Some(DisplayUpdate::Resize(size))));
                }
                // No canal gráfico o tamanho muda sem reativação: ResetGraphics e superfície nova.
                tracing::info!(
                    width = size.width,
                    height = size.height,
                    "canal gráfico redimensionado"
                );
                self.activate().map(|update| Ok(Some(update)))
            }
            Some(other) => Some(Ok(Some(other))),
        }
    }
}

#[async_trait]
impl RdpServerDisplayUpdates for Updates {
    async fn next_update(&mut self) -> anyhow::Result<Option<DisplayUpdate>> {
        loop {
            self.pump();
            if !self.asked {
                // Sob demanda, a tela de dentro entrega o quadro mais novo na hora do pedido: no caminho
                // clássico, na vez do IronRDP, como sem esta camada; em H.264 o pedido é contínuo.
                self.asked = self.requests.try_send(()).is_ok();
            }
            let encoding = self.encoding.is_some();
            let waiting = self.h264 && self.dirty && !encoding;
            let backpressured = waiting && self.backpressured();
            tokio::select! {
                update = self.updates.recv() => {
                    self.asked = false;
                    let Some(update) = update else {
                        return Ok(None);
                    };
                    if let Some(out) = self.take_inner(update?) {
                        return out;
                    }
                }
                Ok(()) = self.changes.changed() => {
                    self.changes.borrow_and_update();
                    if let Some(update) = self.activate() {
                        return Ok(Some(update));
                    }
                }
                Some(done) = OptionFuture::from(self.encoding.as_mut()), if encoding => {
                    self.encoding = None;
                    if let Some(update) = self.finish(done) {
                        return Ok(Some(update));
                    }
                }
                () = self.link.shared.progress.notified(), if backpressured => {}
                () = tokio::time::sleep_until(self.next_frame), if waiting && !backpressured => {}
                // Tela parada não traz bitmap novo para notar a volta do cliente.
                () = tokio::time::sleep(SUPPRESS_POLL), if self.held => {
                    if self.h264 {
                        // O H.264 assumiu a tela; o quadro dele já é a tela inteira.
                        self.held = false;
                    } else if !self.suppressed() {
                        self.held = false;
                        if let Some(bitmap) = self.canvas.bitmap() {
                            return Ok(Some(DisplayUpdate::Bitmap(bitmap)));
                        }
                    }
                }
            }
        }
    }
}

/// Tela inteira composta das atualizações. Quadro inteiro no formato nativo (o caso do portal) só
/// troca a referência; atualização parcial copia a tela uma vez e desenha por cima.
struct Canvas {
    width: u16,
    height: u16,
    /// BGRx ou BGRA, `stride` bytes por linha.
    pixels: Bytes,
    stride: usize,
    painted: bool,
}

/// Tela no instante da codificação.
struct Frame {
    pixels: Bytes,
    width: u16,
    height: u16,
    stride: usize,
}

impl Frame {
    fn as_bgrx(&self) -> Bgrx<'_> {
        Bgrx {
            data: &self.pixels,
            width: self.width,
            height: self.height,
            stride: self.stride,
        }
    }
}

impl Canvas {
    fn new(size: DesktopSize) -> Self {
        let stride = usize::from(size.width) * 4;
        Self {
            width: size.width,
            height: size.height,
            pixels: Bytes::from(vec![0; stride * usize::from(size.height)]),
            stride,
            painted: false,
        }
    }

    /// Devolve a área pintada: x, y, largura e altura.
    fn paint(&mut self, bitmap: &BitmapUpdate) -> Option<Area> {
        let native = matches!(bitmap.format, PixelFormat::BgrX32 | PixelFormat::BgrA32);
        let whole = bitmap.x == 0
            && bitmap.y == 0
            && (bitmap.width.get(), bitmap.height.get()) == (self.width, self.height);
        if native && whole && bitmap.data.len() >= bitmap.stride.get() * usize::from(self.height) {
            self.pixels = bitmap.data.clone();
            self.stride = bitmap.stride.get();
            self.painted = true;
            return Some((0, 0, self.width, self.height));
        }
        let (x, y) = (usize::from(bitmap.x), usize::from(bitmap.y));
        let (width, height) = (usize::from(self.width), usize::from(self.height));
        if x >= width || y >= height {
            return None;
        }
        // Bitmap de antes de um redimensionamento: desenha só o que cabe.
        let columns = usize::from(bitmap.width.get()).min(width - x);
        let rows = usize::from(bitmap.height.get()).min(height - y);
        // Com vários monitores, cada um pinta a parte dele: a tela só é copiada quando ainda está com
        // outro (o codificador, ou o quadro inteiro adotado acima).
        let mut pixels = match std::mem::take(&mut self.pixels).try_into_mut() {
            Ok(pixels) => pixels,
            Err(shared) => BytesMut::from(&shared[..]),
        };
        let [r, g, b, _] = bitmap.format.channel_offsets();
        for row in 0..rows {
            let start = row * bitmap.stride.get();
            let Some(source) = bitmap.data.get(start..start + columns * 4) else {
                break;
            };
            let target_start = (y + row) * self.stride + x * 4;
            let target = &mut pixels[target_start..target_start + columns * 4];
            if native {
                target.copy_from_slice(source);
            } else {
                for (out, pixel) in target
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(source.as_chunks::<4>().0)
                {
                    *out = [pixel[b], pixel[g], pixel[r], 0xFF];
                }
            }
        }
        self.pixels = pixels.freeze();
        self.painted = true;
        Some((
            bitmap.x,
            bitmap.y,
            u16::try_from(columns).ok()?,
            u16::try_from(rows).ok()?,
        ))
    }

    fn frame(&self) -> Frame {
        Frame {
            pixels: self.pixels.clone(),
            width: self.width,
            height: self.height,
            stride: self.stride,
        }
    }

    fn bitmap(&self) -> Option<BitmapUpdate> {
        self.region((0, 0, self.width, self.height))
    }

    /// Um pedaço da tela, sem cópia.
    fn region(&self, (x, y, width, height): Area) -> Option<BitmapUpdate> {
        if !self.painted {
            return None;
        }
        let (width, height) = (NonZeroU16::new(width)?, NonZeroU16::new(height)?);
        let start = usize::from(y) * self.stride + usize::from(x) * 4;
        let end =
            start + (usize::from(height.get()) - 1) * self.stride + usize::from(width.get()) * 4;
        if end > self.pixels.len() {
            return None;
        }
        Some(BitmapUpdate {
            x,
            y,
            width,
            height,
            format: PixelFormat::BgrX32,
            data: self.pixels.slice(start..end),
            stride: NonZeroUsize::new(self.stride)?,
        })
    }
}

/// x, y, largura e altura.
type Area = (u16, u16, u16, u16);

/// Alvo de fuzzing (T-195): bitmaps quaisquer compostos na tela, como os do portal. Devolve a tela que
/// vai ao RemoteFX.
#[cfg(fuzzing)]
pub fn compose(size: DesktopSize, bitmaps: &[BitmapUpdate]) -> Option<BitmapUpdate> {
    let mut canvas = Canvas::new(size);
    for bitmap in bitmaps {
        canvas.paint(bitmap);
    }
    canvas.bitmap()
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt as _;
    use ironrdp_egfx::pdu::Timestamp;
    use ironrdp_egfx::server::FrameTracker;

    use super::*;

    /// Tela de dentro que conta as leituras.
    struct Counting {
        reads: Arc<AtomicUsize>,
        frames: mpsc::UnboundedReceiver<DisplayUpdate>,
    }

    #[async_trait]
    impl RdpServerDisplayUpdates for Counting {
        async fn next_update(&mut self) -> anyhow::Result<Option<DisplayUpdate>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(self.frames.recv().await)
        }
    }

    /// Sem canal gráfico pronto, a tela inteira vai primeiro, e depois cada bitmap na área dele; a tela
    /// de dentro só é lida na vez do IronRDP: leitura adiantada mandaria quadro velho pelo RemoteFX.
    #[tokio::test]
    async fn classic_path_reads_the_inner_screen_on_demand() {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let (_factory, link) = channel(
                    OsString::from("libnaoexiste-everydesk.so.8"),
                    Arc::default(),
                );
                let reads = Arc::new(AtomicUsize::new(0));
                let (frames, received) = mpsc::unbounded_channel();
                for _ in 0..3 {
                    frames
                        .send(DisplayUpdate::Bitmap(bitmap(
                            1,
                            1,
                            2,
                            PixelFormat::BgrX32,
                            [7; 4],
                        )))
                        .unwrap();
                }
                let inner = Counting {
                    reads: Arc::clone(&reads),
                    frames: received,
                };
                let mut updates = Updates::new(Box::new(inner), link, SIZE);
                let first = updates.next_update().await.unwrap();
                assert!(
                    matches!(first, Some(DisplayUpdate::Bitmap(b)) if b.width.get() == SIZE.width),
                    "a tela inteira primeiro, para o IronRDP comparar os seguintes com ela"
                );
                for _ in 0..10 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(reads.load(Ordering::SeqCst), 1, "leitura adiantada");
                let Some(DisplayUpdate::Bitmap(area)) = updates.next_update().await.unwrap() else {
                    panic!("bitmap na área dele");
                };
                assert_eq!(
                    (area.x, area.y, area.width.get(), area.height.get()),
                    (1, 1, 2, 2)
                );
                // Recortada da tela, sem cópia: as linhas seguem o passo da tela inteira.
                assert_eq!(area.stride.get(), usize::from(SIZE.width) * 4);
                assert_eq!(area.data[..4], [7; 4]);
                assert_eq!(area.data[area.stride.get()..][..4], [7; 4]);
                assert!(updates.next_update().await.unwrap().is_some());
                drop(frames);
                assert!(updates.next_update().await.unwrap().is_none(), "fim junto");
            })
            .await;
    }

    fn bitmap(x: u16, y: u16, side: u16, format: PixelFormat, pixel: [u8; 4]) -> BitmapUpdate {
        BitmapUpdate {
            x,
            y,
            width: NonZeroU16::new(side).unwrap(),
            height: NonZeroU16::new(side).unwrap(),
            format,
            data: Bytes::from(pixel.repeat(usize::from(side) * usize::from(side))),
            stride: NonZeroUsize::new(usize::from(side) * 4).unwrap(),
        }
    }

    fn at(canvas: &Canvas, x: usize, y: usize) -> &[u8] {
        let start = y * canvas.stride + x * 4;
        &canvas.pixels[start..start + 4]
    }

    const SIZE: DesktopSize = DesktopSize {
        width: 8,
        height: 4,
    };

    /// Cliente minimizado no caminho clássico: os bitmaps param depois do primeiro e de 1 s seguido de
    /// marca, e na volta vai a tela inteira, mesmo com ela parada.
    #[tokio::test(start_paused = true)]
    async fn minimized_client_holds_classic_frames_and_resumes_with_the_whole_screen() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let flag = Arc::new(AtomicBool::new(false));
                let (frames, received) = mpsc::unbounded_channel();
                let inner = Counting {
                    reads: Arc::default(),
                    frames: received,
                };
                let mut updates = Updates::new(Box::new(inner), classic(Arc::clone(&flag)), SIZE);
                let send = |x| {
                    frames
                        .send(DisplayUpdate::Bitmap(bitmap(
                            x,
                            0,
                            1,
                            PixelFormat::BgrX32,
                            [9; 4],
                        )))
                        .unwrap();
                };
                send(0);
                let first = updates.next_update().await.unwrap();
                assert!(
                    matches!(first, Some(DisplayUpdate::Bitmap(b)) if b.width.get() == SIZE.width)
                );
                flag.store(true, Ordering::Relaxed);
                send(1);
                let unsteady = updates.next_update().await.unwrap();
                assert!(matches!(unsteady, Some(DisplayUpdate::Bitmap(b)) if b.x == 1));
                tokio::time::advance(SUPPRESS_DEBOUNCE).await;
                send(2);
                let held =
                    tokio::time::timeout(Duration::from_secs(5), updates.next_update()).await;
                assert!(held.is_err(), "bitmap retido com o cliente minimizado");
                flag.store(false, Ordering::Relaxed);
                let Some(DisplayUpdate::Bitmap(whole)) = updates.next_update().await.unwrap()
                else {
                    panic!("a volta repõe a tela");
                };
                assert_eq!(
                    (whole.x, whole.y, whole.width.get(), whole.height.get()),
                    (0, 0, SIZE.width, SIZE.height)
                );
                assert_eq!(whole.data[2 * 4..3 * 4], [9; 4], "com o bitmap retido");

                // De novo, agora com bitmap novo na volta: ele já sai como a tela inteira.
                flag.store(true, Ordering::Relaxed);
                send(3);
                assert!(updates.next_update().await.unwrap().is_some());
                tokio::time::advance(SUPPRESS_DEBOUNCE).await;
                send(4);
                let held =
                    tokio::time::timeout(Duration::from_secs(5), updates.next_update()).await;
                assert!(held.is_err());
                flag.store(false, Ordering::Relaxed);
                send(5);
                let back = updates.next_update().await.unwrap();
                assert!(
                    matches!(back, Some(DisplayUpdate::Bitmap(b)) if b.width.get() == SIZE.width)
                );
            })
            .await;
    }

    /// Com o canal pronto, nenhum bitmap sai pelo caminho clássico, nem à espera do primeiro quadro
    /// H.264. Se o codificador não abre, a tela inteira volta por ele, e o caminho clássico segue.
    #[tokio::test]
    async fn ready_channel_withholds_classic_frames_until_the_encoder_gives_up() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (_factory, link) = channel(
                    OsString::from("libnaoexiste-everydesk.so.8"),
                    Arc::default(),
                );
                let (frames, received) = mpsc::unbounded_channel();
                let inner = Counting {
                    reads: Arc::default(),
                    frames: received,
                };
                let mut updates = Updates::new(Box::new(inner), link, SIZE);
                updates.h264 = true;
                frames
                    .send(DisplayUpdate::Bitmap(bitmap(
                        1,
                        1,
                        2,
                        PixelFormat::BgrX32,
                        [7; 4],
                    )))
                    .unwrap();
                let Some(DisplayUpdate::Bitmap(whole)) = updates.next_update().await.unwrap()
                else {
                    panic!("a desistência repõe a tela");
                };
                assert_eq!(
                    (whole.x, whole.y, whole.width.get(), whole.height.get()),
                    (0, 0, SIZE.width, SIZE.height),
                    "o bitmap parcial não saiu sozinho"
                );
                assert_eq!(whole.data[usize::from(SIZE.width) * 4 + 4..][..4], [7; 4]);
                assert!(!updates.h264);
                frames
                    .send(DisplayUpdate::Bitmap(bitmap(
                        3,
                        0,
                        1,
                        PixelFormat::BgrX32,
                        [5; 4],
                    )))
                    .unwrap();
                let next = updates.next_update().await.unwrap();
                assert!(matches!(next, Some(DisplayUpdate::Bitmap(b)) if b.x == 3));
            })
            .await;
    }

    /// A fila de escrita do canal segura a codificação, também com os acks suspensos (sem contrapressão
    /// pelas confirmações); a escrita concluída solta e acorda o laço.
    #[tokio::test]
    async fn write_backlog_holds_the_encoder_until_the_writes_drain() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (_factory, link) = channel(
                    OsString::from("libnaoexiste-everydesk.so.8"),
                    Arc::default(),
                );
                let written = link.written();
                let (_frames, received) = mpsc::unbounded_channel();
                let inner = Counting {
                    reads: Arc::default(),
                    frames: received,
                };
                let updates = Updates::new(Box::new(inner), link.clone(), SIZE);
                assert!(!updates.backpressured());
                link.shared.queued.store(WRITE_BACKLOG, Ordering::Relaxed);
                assert!(updates.backpressured());
                written(1);
                assert!(!updates.backpressured());
                // O aviso fica guardado se o laço ainda não esperava.
                assert!(link.shared.progress.notified().now_or_never().is_some());
                written(5);
                assert_eq!(
                    link.shared.queued.load(Ordering::Relaxed),
                    0,
                    "sem dar a volta"
                );
            })
            .await;
    }

    /// O quadro que esperou a contrapressão a vez de um quadro inteira baixa a taxa dele.
    #[tokio::test(start_paused = true)]
    async fn frame_held_by_backpressure_lowers_the_rate() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (_factory, link) = channel(
                    OsString::from("libnaoexiste-everydesk.so.8"),
                    Arc::default(),
                );
                let (_frames, received) = mpsc::unbounded_channel();
                let inner = Counting {
                    reads: Arc::default(),
                    frames: received,
                };
                let mut updates = Updates::new(Box::new(inner), link.clone(), SIZE);
                updates.h264 = true;
                updates.dirty = true;
                tokio::time::advance(RATE_STEP).await;
                link.shared.queued.store(WRITE_BACKLOG, Ordering::Relaxed);
                updates.pump();
                assert!(updates.encoding.is_none(), "esperando a escrita");
                tokio::time::advance(RATE_HOLD).await;
                link.shared.queued.store(0, Ordering::Relaxed);
                updates.pump();
                assert!(updates.encoding.is_some());
                assert_eq!(updates.rate.share, 0.75);
            })
            .await;
    }

    /// A espera que acaba com o cliente minimizado não baixa a taxa na volta dele.
    #[tokio::test(start_paused = true)]
    async fn wait_that_ends_in_suppression_keeps_the_rate() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let flag = Arc::new(AtomicBool::new(true));
                let (_factory, link) = channel(
                    OsString::from("libnaoexiste-everydesk.so.8"),
                    Arc::clone(&flag),
                );
                let (_frames, received) = mpsc::unbounded_channel();
                let inner = Counting {
                    reads: Arc::default(),
                    frames: received,
                };
                let mut updates = Updates::new(Box::new(inner), link.clone(), SIZE);
                updates.h264 = true;
                updates.dirty = true;
                updates.classic_sent = true;
                assert!(!updates.suppressed(), "a marca ainda conta o segundo");
                link.shared.queued.store(WRITE_BACKLOG, Ordering::Relaxed);
                updates.pump();
                tokio::time::advance(SUPPRESS_DEBOUNCE).await;
                link.shared.queued.store(0, Ordering::Relaxed);
                updates.pump();
                assert!(updates.encoding.is_none(), "minimizado");
                flag.store(false, Ordering::Relaxed);
                tokio::time::advance(SUPPRESS_POLL).await;
                updates.pump();
                assert!(updates.encoding.is_some());
                assert_eq!(updates.rate.share, 1.0);
            })
            .await;
    }

    #[test]
    fn rate_falls_while_frames_wait_and_climbs_back_with_them_flowing() {
        let start = Instant::now();
        let mut rate = Rate::new(start);
        // Espera menor que a vez de um quadro não conta.
        rate.held(start + RATE_STEP);
        rate.started(start + RATE_STEP + RATE_HOLD / 2);
        assert_eq!(rate.share, 1.0);

        // Cada espera da vez inteira tira um quarto, no máximo uma vez por `RATE_STEP`.
        let mut now = start + RATE_STEP * 2;
        rate.held(now);
        now += RATE_HOLD;
        rate.started(now);
        assert_eq!(rate.share, 0.75);
        rate.held(now);
        rate.started(now + RATE_HOLD);
        assert_eq!(rate.share, 0.75, "antes do degrau seguinte");
        for _ in 0..20 {
            now += RATE_STEP;
            rate.held(now - RATE_HOLD);
            rate.started(now);
        }
        assert_eq!(rate.share, RATE_MIN_SHARE);
        assert_eq!(
            rate.bitrate(1280, 800),
            everydesk_h264::max_bitrate(1280, 800) / 8
        );

        // Com os quadros saindo na vez, sobe um degrau por `RATE_RECOVERY`.
        rate.started(now + RATE_RECOVERY / 2);
        assert_eq!(rate.share, RATE_MIN_SHARE);
        now += RATE_RECOVERY;
        rate.started(now);
        assert_eq!(rate.share, 0.25);
        for _ in 0..10 {
            now += RATE_RECOVERY;
            rate.started(now);
        }
        assert_eq!(rate.share, 1.0);

        // A espera do cliente minimizado não conta.
        rate.held(now);
        rate.idle();
        rate.started(now + RATE_RECOVERY);
        assert_eq!(rate.share, 1.0);
    }

    /// Com os acks suspensos (MS-RDPEGFX) nenhum quadro fica na tabela de confirmações, que cresceria um
    /// item por quadro enquanto a suspensão durasse.
    #[test]
    fn suspended_acks_keep_no_frame_in_flight() {
        let mut tracker = FrameTracker::new();
        let at = Timestamp {
            milliseconds: 0,
            seconds: 0,
            minutes: 0,
            hours: 0,
        };
        let first = tracker.begin_frame(at);
        let second = tracker.begin_frame(at);
        assert_eq!(tracker.in_flight(), 2);
        tracker.acknowledge(first, 0xFFFF_FFFF);
        assert_eq!(
            tracker.in_flight(),
            0,
            "o quadro em voo também não terá ack"
        );
        for _ in 0..100 {
            tracker.begin_frame(at);
        }
        assert_eq!(tracker.in_flight(), 0);
        assert!(!tracker.should_backpressure());
        tracker.acknowledge(second, 1);
        let third = tracker.begin_frame(at);
        assert_eq!(tracker.in_flight(), 1, "acks de volta, contagem de volta");
        tracker.acknowledge(third, 1);
        assert_eq!(tracker.in_flight(), 0);
    }

    #[test]
    fn minimized_client_stops_frames_only_after_the_first_and_a_steady_second() {
        let flag = Arc::new(AtomicBool::new(true));
        let mut suppression = Suppression {
            flag: Arc::clone(&flag),
            since: None,
            engaged: false,
        };
        let start = Instant::now();
        assert!(!suppression.engaged(false, start + SUPPRESS_DEBOUNCE * 5));
        assert!(!suppression.engaged(true, start));
        assert!(!suppression.engaged(true, start + SUPPRESS_DEBOUNCE / 2));
        assert!(suppression.engaged(true, start + SUPPRESS_DEBOUNCE));
        flag.store(false, Ordering::Relaxed);
        assert!(!suppression.engaged(true, start + SUPPRESS_DEBOUNCE * 2));
        // Marca que volta conta do zero.
        flag.store(true, Ordering::Relaxed);
        assert!(!suppression.engaged(true, start + SUPPRESS_DEBOUNCE * 3));
        assert!(suppression.engaged(true, start + SUPPRESS_DEBOUNCE * 4));
    }

    #[test]
    fn partial_updates_are_composed_in_bgrx() {
        let mut canvas = Canvas::new(SIZE);
        assert!(canvas.bitmap().is_none(), "nada desenhado ainda");
        canvas.paint(&bitmap(1, 1, 2, PixelFormat::BgrA32, [1, 2, 3, 4]));
        // RGBX: o vermelho vem primeiro e vai para o terceiro byte.
        canvas.paint(&bitmap(6, 2, 2, PixelFormat::RgbX32, [30, 20, 10, 0]));
        assert_eq!(at(&canvas, 1, 1), [1, 2, 3, 4]);
        assert_eq!(at(&canvas, 2, 2), [1, 2, 3, 4]);
        assert_eq!(at(&canvas, 0, 0), [0, 0, 0, 0]);
        assert_eq!(at(&canvas, 7, 3), [10, 20, 30, 0xFF]);
        assert!(canvas.bitmap().is_some());
    }

    #[test]
    fn bitmaps_beyond_the_edge_are_clipped() {
        let mut canvas = Canvas::new(SIZE);
        canvas.paint(&bitmap(7, 3, 4, PixelFormat::BgrX32, [5, 5, 5, 0]));
        canvas.paint(&bitmap(20, 20, 2, PixelFormat::BgrX32, [9, 9, 9, 0]));
        assert_eq!(at(&canvas, 7, 3), [5, 5, 5, 0]);
        assert_eq!(canvas.pixels.len(), 8 * 4 * 4);
    }

    #[test]
    fn monitors_paint_in_place_unless_the_encoder_holds_the_screen() {
        let mut canvas = Canvas::new(SIZE);
        canvas.paint(&bitmap(0, 0, 2, PixelFormat::BgrX32, [1; 4]));
        let before = canvas.pixels.as_ptr();
        assert_eq!(
            canvas.paint(&bitmap(4, 0, 2, PixelFormat::BgrX32, [2; 4])),
            Some((4, 0, 2, 2))
        );
        assert_eq!(canvas.pixels.as_ptr(), before, "sem cópia da tela");
        let encoding = canvas.frame();
        canvas.paint(&bitmap(4, 2, 2, PixelFormat::BgrX32, [3; 4]));
        assert_ne!(canvas.pixels.as_ptr(), encoding.pixels.as_ptr());
        assert_eq!(
            encoding.pixels[(2 * 8 + 4) * 4..][..4],
            [0; 4],
            "a codificação em curso não muda"
        );
        assert_eq!(at(&canvas, 4, 2), [3; 4]);
        assert_eq!(at(&canvas, 0, 0), [1; 4]);
        assert_eq!(
            canvas.paint(&bitmap(9, 0, 2, PixelFormat::BgrX32, [4; 4])),
            None
        );
    }

    #[test]
    fn a_whole_native_frame_is_taken_without_copy() {
        let mut canvas = Canvas::new(SIZE);
        let stride = 8 * 4 + 16; // linha com sobra, como o PipeWire entrega
        let data = Bytes::from(vec![7; stride * 4]);
        canvas.paint(&BitmapUpdate {
            x: 0,
            y: 0,
            width: NonZeroU16::new(8).unwrap(),
            height: NonZeroU16::new(4).unwrap(),
            format: PixelFormat::BgrX32,
            data: data.clone(),
            stride: NonZeroUsize::new(stride).unwrap(),
        });
        assert_eq!(canvas.pixels.as_ptr(), data.as_ptr());
        assert_eq!(canvas.stride, stride);
        let frame = canvas.frame();
        assert_eq!(frame.as_bgrx().stride, stride);
        // Parcial depois do inteiro: copia uma vez, mantendo a sobra das linhas.
        canvas.paint(&bitmap(0, 0, 1, PixelFormat::BgrX32, [1, 1, 1, 1]));
        assert_ne!(canvas.pixels.as_ptr(), data.as_ptr());
        assert_eq!(at(&canvas, 0, 0), [1, 1, 1, 1]);
        assert_eq!(at(&canvas, 1, 0), [7, 7, 7, 7]);
        assert_eq!(
            frame.pixels.as_ptr(),
            data.as_ptr(),
            "a codificação em curso não muda"
        );
    }
}
