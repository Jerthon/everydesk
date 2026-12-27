//! Câmera de quem acessa pelo MS-RDPECAM (SPEC §6.18, T-243). Depois da cortina, o servidor abre o canal
//! de enumeração; cada câmera anunciada ganha um canal, é lida (streams e tipos de mídia), desativada e
//! vira uma câmera virtual na sessão (PipeWire). A câmera do cliente só liga enquanto algum programa usa
//! a virtual: o protocolo não tem pausa, então o programa que para leva ao fim do stream e à desativação.

mod convert;
#[cfg(feature = "capture")]
mod node;

use std::collections::HashMap;
use std::ffi::OsString;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use everydesk_rdpecam::{self as cam, Format, MediaType, Message, Pdu, media_flags};
use ironrdp_dvc::{DvcEncode, DvcMessage, DvcProcessor, DvcServerProcessor, encode_dvc_messages};
use ironrdp_pdu::PduResult;
use ironrdp_pdu::ironrdp_core::{Encode, EncodeResult, WriteCursor};
use ironrdp_server::{DvcCommand, ServerEvent};
use ironrdp_svc::ChannelFlags;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use convert::Converter;

/// Câmeras por conexão; anúncio além disso é ignorado.
const MAX_DEVICES: usize = 4;
/// Nome de câmera ou de canal maior que isto é recusado.
const MAX_NAME: usize = 128;
/// Pedidos de amostra em aberto: um volta enquanto o outro está em trânsito.
const WINDOW: usize = 2;
/// Amostras pedidas ou esperando conversão; no teto, o servidor para de pedir até a conversão andar,
/// em vez de descartar (no H.264, amostra perdida estraga os quadros seguintes).
const MAX_IN_FLIGHT: usize = 3;
/// Teto do tamanho: memória e CPU da conversão, e a rede do cliente.
pub const MAX_WIDTH: u32 = 1920;
pub const MAX_HEIGHT: u32 = 1080;
/// Taxa preferida quando a câmera oferece várias no mesmo tamanho.
const PREFERRED_FPS: u32 = 30;
/// Tamanhos que a câmera virtual oferece aos programas.
const MAX_SIZES: usize = 12;
/// Espera antes de pedir de novo depois de uma amostra com erro.
const RETRY_AFTER: Duration = Duration::from_millis(200);
/// Nomes dos outros canais dinâmicos do servidor, que uma câmera não pode pedir.
const RESERVED: [&str; 4] = [
    cam::ENUMERATOR_CHANNEL,
    "AUDIO_INPUT",
    "Microsoft::Windows::RDS::Graphics",
    "Microsoft::Windows::RDS::DisplayControl",
];

/// Mensagem do MS-RDPECAM já codificada, como o canal dinâmico pede.
struct Encoded(Vec<u8>);

impl Encode for Encoded {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ironrdp_pdu::ironrdp_core::ensure_size!(in: dst, size: self.0.len());
        dst.write_slice(&self.0);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "RDPECAM"
    }

    fn size(&self) -> usize {
        self.0.len()
    }
}

impl DvcEncode for Encoded {}

fn message(version: u8, message: Message<'_>) -> DvcMessage {
    Box::new(Encoded(Pdu::new(version, message).encode()))
}

/// O que os canais e as câmeras virtuais contam à tarefa que coordena a câmera da conexão.
#[derive(Debug)]
enum Event {
    Added {
        name: String,
        channel: String,
        version: u8,
    },
    Removed {
        channel: String,
    },
    EnumeratorClosed,
    /// O cliente aceitou o canal da câmera, que ganhou este número.
    Opened {
        channel: String,
        id: u32,
    },
    /// Streams e tipos lidos; a câmera do cliente já foi desativada.
    Probed {
        channel: String,
        types: Vec<MediaType>,
    },
    /// Canal da câmera fechado pelo cliente.
    Closed {
        channel: String,
    },
    /// Amostra com erro: pedir de novo depois de um tempo.
    Retry {
        channel_id: u32,
    },
    /// Algum programa passou a usar a câmera virtual neste tamanho, ou parou (`None`).
    Demand {
        channel: String,
        size: Option<(u32, u32)>,
    },
}

/// O canal de enumeração: versão e anúncio das câmeras.
struct Enumerator {
    version: u8,
    events: mpsc::UnboundedSender<Event>,
}

ironrdp_pdu::ironrdp_core::impl_as_any!(Enumerator);

impl DvcProcessor for Enumerator {
    fn channel_name(&self) -> &str {
        cam::ENUMERATOR_CHANNEL
    }

    fn start(&mut self, _channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        // Quem fala primeiro é o cliente, com a versão dele.
        Ok(Vec::new())
    }

    fn process(&mut self, _channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        let pdu = match Pdu::decode(payload) {
            Ok(pdu) => pdu,
            Err(e) => {
                tracing::warn!(error = %e, "enumeração de câmeras ilegível");
                return Ok(Vec::new());
            }
        };
        match pdu.message {
            Message::SelectVersionRequest => {
                // A menor das duas: versão acima da do cliente o deixa calado (FreeRDP).
                self.version = pdu.version.clamp(1, cam::MAX_VERSION);
                return Ok(vec![message(self.version, Message::SelectVersionResponse)]);
            }
            Message::DeviceAdded { name, channel } => {
                if !valid_channel(&channel) || name.chars().count() > MAX_NAME {
                    tracing::warn!("câmera anunciada com nome fora do formato; ignorada");
                } else {
                    let _ = self.events.send(Event::Added {
                        name,
                        channel,
                        version: self.version,
                    });
                }
            }
            Message::DeviceRemoved { channel } => {
                let _ = self.events.send(Event::Removed { channel });
            }
            other => tracing::debug!(
                message = kind(&other),
                "mensagem inesperada na enumeração de câmeras"
            ),
        }
        Ok(Vec::new())
    }

    fn close(&mut self, _channel_id: u32) {
        let _ = self.events.send(Event::EnumeratorClosed);
    }
}

impl DvcServerProcessor for Enumerator {}

fn valid_channel(channel: &str) -> bool {
    (1..=MAX_NAME).contains(&channel.len())
        && channel.bytes().all(|b| b.is_ascii_graphic())
        && !RESERVED.contains(&channel)
}

/// Nome da mensagem para o log, sem o conteúdo (a amostra é a imagem da câmera).
fn kind(message: &Message<'_>) -> &'static str {
    match message {
        Message::Success => "Success",
        Message::Error(_) => "Error",
        Message::Sample { .. } => "Sample",
        Message::SampleError { .. } => "SampleError",
        Message::StreamList(_) => "StreamList",
        Message::MediaTypeList(_) => "MediaTypeList",
        Message::CurrentMediaType(_) => "CurrentMediaType",
        Message::PropertyList(_) => "PropertyList",
        Message::PropertyValue { .. } => "PropertyValue",
        Message::DeviceAdded { .. } => "DeviceAdded",
        Message::DeviceRemoved { .. } => "DeviceRemoved",
        _ => "request",
    }
}

/// Fila entre o canal e a conversão: quantas amostras ainda faltam converter, e o aviso de que o canal
/// parou de pedir porque ela encheu.
pub struct Flow {
    queued: AtomicUsize,
    starved: AtomicBool,
    resume: Box<dyn Fn() + Send + Sync>,
}

impl Flow {
    fn new(resume: impl Fn() + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            queued: AtomicUsize::new(0),
            starved: AtomicBool::new(false),
            resume: Box::new(resume),
        })
    }

    /// Chamado por quem converte, a cada amostra tirada da fila.
    pub fn done(&self) {
        self.queued.fetch_sub(1, Ordering::SeqCst);
        if self.starved.swap(false, Ordering::SeqCst) {
            (self.resume)();
        }
    }
}

/// Uma amostra a converter, com o tipo do stream e a geração dele (stream novo zera o decodificador).
pub struct Sample {
    pub media: MediaType,
    pub generation: u64,
    pub data: Vec<u8>,
    pub flow: Arc<Flow>,
}

/// Para onde vão as amostras de um stream: a câmera virtual ou o conferente do modo de teste.
#[derive(Clone)]
pub struct SampleSink {
    deliver: Arc<dyn Fn(Sample) -> bool + Send + Sync>,
}

impl SampleSink {
    pub fn new(deliver: impl Fn(Sample) -> bool + Send + Sync + 'static) -> Self {
        Self {
            deliver: Arc::new(deliver),
        }
    }
}

/// Etapas do canal de uma câmera.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    ProbeActivate,
    ProbeStreams,
    ProbeTypes,
    /// Desativando: depois da leitura ou de parar.
    Deactivating,
    Idle,
    Activating,
    Starting,
    Streaming,
    Stopping,
    /// A câmera não serve (erro na leitura ou sem tipo utilizável): o canal fica calado.
    Failed,
}

/// O stream que a tarefa da câmera quer no ar.
#[derive(Clone)]
struct Target {
    media: MediaType,
    sink: SampleSink,
}

struct Active {
    target: Target,
    flow: Arc<Flow>,
    generation: u64,
    outstanding: usize,
}

/// O canal de uma câmera do cliente.
struct DeviceChannel {
    name: String,
    version: u8,
    id: u32,
    step: Step,
    stream: u8,
    target: Option<Target>,
    /// O tipo do último `StartStreams`: o programa pode trocar de tipo antes da resposta do cliente.
    started: Option<MediaType>,
    active: Option<Active>,
    generation: u64,
    events: mpsc::UnboundedSender<Event>,
    server: mpsc::UnboundedSender<ServerEvent>,
}

ironrdp_pdu::ironrdp_core::impl_as_any!(DeviceChannel);

impl DeviceChannel {
    fn new(
        name: String,
        version: u8,
        events: mpsc::UnboundedSender<Event>,
        server: mpsc::UnboundedSender<ServerEvent>,
    ) -> Self {
        Self {
            name,
            version,
            id: 0,
            step: Step::ProbeActivate,
            stream: 0,
            target: None,
            started: None,
            active: None,
            generation: 0,
            events,
            server,
        }
    }

    fn send(&self, message_: Message<'_>) -> DvcMessage {
        message(self.version, message_)
    }

    /// Pedido da tarefa da câmera: stream neste tipo e para este destino, ou nenhum.
    fn want(&mut self, target: Option<Target>) -> Vec<DvcMessage> {
        let changed = match (&self.target, &target) {
            (Some(old), Some(new)) => old.media != new.media,
            (None, None) => false,
            _ => true,
        };
        self.target = target;
        if !changed {
            return Vec::new();
        }
        match self.step {
            Step::Idle => self.advance(),
            // Tipo trocado ou fim: o stream para, e o resto segue das respostas.
            Step::Streaming => {
                self.step = Step::Stopping;
                self.active = None;
                vec![self.send(Message::StopStreams)]
            }
            _ => Vec::new(),
        }
    }

    /// Próximo passo depois de uma etapa concluída.
    fn advance(&mut self) -> Vec<DvcMessage> {
        match (self.step, &self.target) {
            (Step::Idle, Some(_)) => {
                self.step = Step::Activating;
                vec![self.send(Message::ActivateDevice)]
            }
            (Step::Activating, Some(target)) => {
                self.step = Step::Starting;
                self.started = Some(target.media);
                let start = vec![(self.stream, target.media)];
                vec![self.send(Message::StartStreams(start))]
            }
            // Desistiu antes de começar: a câmera ativada volta a desativar.
            (Step::Activating, None) => {
                self.step = Step::Deactivating;
                vec![self.send(Message::DeactivateDevice)]
            }
            // O stream começou no tipo antigo: as amostras seriam lidas como do novo.
            (Step::Starting, Some(target)) if self.started != Some(target.media) => {
                self.step = Step::Stopping;
                vec![self.send(Message::StopStreams)]
            }
            (Step::Starting, Some(target)) => {
                self.step = Step::Streaming;
                self.generation += 1;
                let flow = Flow::new(resume_event(self.server.clone(), self.id));
                self.active = Some(Active {
                    target: target.clone(),
                    flow,
                    generation: self.generation,
                    outstanding: 0,
                });
                tracing::info!(
                    format = target.media.format.0,
                    width = target.media.width,
                    height = target.media.height,
                    fps = target.media.fps(),
                    "câmera do cliente transmitindo"
                );
                self.refill()
            }
            (Step::Starting, None) => {
                self.step = Step::Stopping;
                vec![self.send(Message::StopStreams)]
            }
            (Step::Stopping, _) => {
                self.step = Step::Deactivating;
                vec![self.send(Message::DeactivateDevice)]
            }
            (Step::Deactivating, _) => {
                self.step = Step::Idle;
                if self.target.is_some() {
                    self.advance()
                } else {
                    tracing::info!("câmera do cliente desativada");
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }

    /// Pedidos de amostra até a janela, sem passar do teto de amostras em trânsito e na fila.
    fn refill(&mut self) -> Vec<DvcMessage> {
        let Some(active) = self.active.as_mut() else {
            return Vec::new();
        };
        let mut requests = Vec::new();
        while active.outstanding < WINDOW {
            let in_flight = || active.flow.queued.load(Ordering::SeqCst) + active.outstanding;
            if in_flight() >= MAX_IN_FLIGHT {
                active.flow.starved.store(true, Ordering::SeqCst);
                // A conversão pode ter andado entre a conta e a marca, sem ver a marca.
                if in_flight() >= MAX_IN_FLIGHT {
                    break;
                }
                active.flow.starved.store(false, Ordering::SeqCst);
            }
            active.outstanding += 1;
            requests.push(message(
                self.version,
                Message::SampleRequest {
                    stream: self.stream,
                },
            ));
        }
        requests
    }

    fn on_sample(&mut self, stream: u8, data: &[u8]) -> Vec<DvcMessage> {
        let Some(active) = self.active.as_mut() else {
            // Resto de um stream que parou.
            return Vec::new();
        };
        // Sem pedido em aberto, a amostra não foi pedida: contada, a fila da conversão passaria do teto
        // e cresceria com o cliente que manda sem parar.
        if stream != self.stream || active.outstanding == 0 {
            return Vec::new();
        }
        active.outstanding -= 1;
        active.flow.queued.fetch_add(1, Ordering::SeqCst);
        let sample = Sample {
            media: active.target.media,
            generation: active.generation,
            data: data.to_vec(),
            flow: Arc::clone(&active.flow),
        };
        if !(active.target.sink.deliver)(sample) {
            active.flow.queued.fetch_sub(1, Ordering::SeqCst);
        }
        self.refill()
    }

    fn fail(&mut self, why: &str) -> Vec<DvcMessage> {
        tracing::warn!(why, "câmera do cliente sem uso");
        let active = matches!(self.step, Step::ProbeStreams | Step::ProbeTypes);
        self.step = Step::Failed;
        if active {
            vec![self.send(Message::DeactivateDevice)]
        } else {
            Vec::new()
        }
    }
}

impl DvcProcessor for DeviceChannel {
    fn channel_name(&self) -> &str {
        &self.name
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        self.id = channel_id;
        let _ = self.events.send(Event::Opened {
            channel: self.name.clone(),
            id: channel_id,
        });
        Ok(vec![self.send(Message::ActivateDevice)])
    }

    fn process(&mut self, _channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        let pdu = match Pdu::decode(payload) {
            Ok(pdu) => pdu,
            Err(e) => {
                tracing::warn!(error = %e, "mensagem da câmera ilegível");
                return Ok(Vec::new());
            }
        };
        let replies = match (self.step, pdu.message) {
            (_, Message::Sample { stream, data }) => self.on_sample(stream, data),
            (_, Message::SampleError { code, .. }) => {
                tracing::debug!(code, "amostra da câmera com erro");
                // Cada nova tentativa é uma tarefa: só o erro de um pedido em aberto ganha uma.
                if let Some(active) = self.active.as_mut().filter(|active| active.outstanding > 0) {
                    active.outstanding -= 1;
                    let _ = self.events.send(Event::Retry {
                        channel_id: self.id,
                    });
                }
                Vec::new()
            }
            (Step::ProbeActivate, Message::Success) => {
                self.step = Step::ProbeStreams;
                vec![self.send(Message::StreamListRequest)]
            }
            (Step::ProbeStreams, Message::StreamList(streams)) => {
                // O primeiro stream de cor para captura; sem marca, o primeiro.
                let color = streams.iter().position(|s| {
                    s.frame_source_types & cam::SOURCE_COLOR != 0
                        && s.category == cam::CATEGORY_CAPTURE
                });
                match color.or((!streams.is_empty()).then_some(0)) {
                    Some(index) => {
                        self.stream = index as u8;
                        self.step = Step::ProbeTypes;
                        vec![self.send(Message::MediaTypeListRequest {
                            stream: self.stream,
                        })]
                    }
                    None => self.fail("câmera sem stream"),
                }
            }
            (Step::ProbeTypes, Message::MediaTypeList(types)) => {
                self.step = Step::Deactivating;
                let _ = self.events.send(Event::Probed {
                    channel: self.name.clone(),
                    types,
                });
                vec![self.send(Message::DeactivateDevice)]
            }
            (
                Step::Activating | Step::Starting | Step::Stopping | Step::Deactivating,
                Message::Success,
            ) => self.advance(),
            (Step::ProbeActivate | Step::ProbeStreams | Step::ProbeTypes, Message::Error(code)) => {
                tracing::warn!(code, "a câmera do cliente recusou a leitura");
                self.fail("leitura recusada")
            }
            (Step::Activating | Step::Starting, Message::Error(code)) => {
                // Sem nova tentativa sozinha: o programa precisa pedir de novo.
                tracing::warn!(code, "a câmera do cliente não começou");
                let was_starting = self.step == Step::Starting;
                self.target = None;
                if was_starting {
                    self.step = Step::Deactivating;
                    vec![self.send(Message::DeactivateDevice)]
                } else {
                    self.step = Step::Idle;
                    Vec::new()
                }
            }
            (Step::Stopping | Step::Deactivating, Message::Error(code)) => {
                // Parar não tem volta: segue como se tivesse dado certo.
                tracing::debug!(code, "erro ao parar a câmera do cliente");
                self.advance()
            }
            (step, other) => {
                tracing::debug!(
                    ?step,
                    message = kind(&other),
                    "mensagem fora de hora no canal da câmera"
                );
                Vec::new()
            }
        };
        Ok(replies)
    }

    fn close(&mut self, _channel_id: u32) {
        self.active = None;
        let _ = self.events.send(Event::Closed {
            channel: self.name.clone(),
        });
    }
}

impl DvcServerProcessor for DeviceChannel {}

/// Comando que roda no canal da câmera dentro do laço da conexão.
fn on_device(
    id: u32,
    command: impl FnOnce(&mut DeviceChannel) -> Vec<DvcMessage> + Send + 'static,
) -> ServerEvent {
    ServerEvent::Dvc(DvcCommand(Box::new(move |drdynvc| {
        let Some(mut channel) = drdynvc.dvc_by_id_mut::<DeviceChannel>(id) else {
            // Canal já fechado.
            return Ok(Vec::new());
        };
        let messages = command(channel.processor_mut());
        encode_dvc_messages(id, messages, ChannelFlags::SHOW_PROTOCOL)
            .map_err(|e| ironrdp_pdu::encode_err!(e))
    })))
}

fn resume_event(server: mpsc::UnboundedSender<ServerEvent>, id: u32) -> impl Fn() + Send + Sync {
    move || {
        let _ = server.send(on_device(id, DeviceChannel::refill));
    }
}

fn close_event(id: u32) -> ServerEvent {
    ServerEvent::Dvc(DvcCommand(Box::new(move |drdynvc| {
        Ok(drdynvc.close_channel(id).into_iter().collect())
    })))
}

/// Ordem dos formatos: o comprimido primeiro, que poupa a rede. RGB não entra (raro em câmera e
/// pesado na rede).
fn rank(format: Format, h264: bool) -> Option<u8> {
    match format {
        Format::H264 if h264 => Some(0),
        Format::MJPG => Some(1),
        Format::NV12 => Some(2),
        Format::I420 => Some(3),
        Format::YUY2 => Some(4),
        _ => None,
    }
}

fn usable(media: &MediaType) -> bool {
    (16..=MAX_WIDTH).contains(&media.width)
        && (16..=MAX_HEIGHT).contains(&media.height)
        // O I420 sem folga entre as linhas só bate com o layout padrão do GStreamer e do WebRTC quando
        // a linha do croma tem múltiplo de 4 bytes.
        && media.width.is_multiple_of(8)
        && media.height.is_multiple_of(2)
        && media.fps() >= 1
        && media.pixel_aspect_numerator != 0
        && media.pixel_aspect_denominator != 0
        && media.flags & media_flags::BOTTOM_UP == 0
}

/// Taxa até 30 primeiro, a maior delas; acima de 30, a menor.
fn fps_key(fps: u32) -> (bool, i64) {
    if fps <= PREFERRED_FPS {
        (true, i64::from(fps))
    } else {
        (false, -i64::from(fps))
    }
}

/// O melhor tipo de cada tamanho, do maior para o menor: o formato que poupa a rede e, nele, a taxa.
fn choose(types: &[MediaType], h264: bool) -> Vec<MediaType> {
    let mut best: HashMap<(u32, u32), (u8, MediaType)> = HashMap::new();
    for media in types.iter().take(512).filter(|m| usable(m)) {
        let Some(rank) = rank(media.format, h264) else {
            continue;
        };
        let better = match best.get(&(media.width, media.height)) {
            None => true,
            Some((kept_rank, kept)) => {
                rank < *kept_rank
                    || (rank == *kept_rank && fps_key(media.fps()) > fps_key(kept.fps()))
            }
        };
        if better {
            best.insert((media.width, media.height), (rank, *media));
        }
    }
    let mut chosen: Vec<MediaType> = best.into_values().map(|(_, media)| media).collect();
    chosen.sort_by_key(|m| {
        (
            std::cmp::Reverse(u64::from(m.width) * u64::from(m.height)),
            m.width,
        )
    });
    chosen.truncate(MAX_SIZES);
    chosen
}

/// Quem usa a câmera virtual.
#[derive(Debug, Clone, Copy)]
pub enum Listener {
    /// O modo de teste (`--display pattern`): confere o padrão da câmera do cliente de teste.
    Test,
    /// Os programas da sessão, pela câmera virtual do PipeWire.
    #[cfg(feature = "capture")]
    Session,
}

/// Uma câmera do cliente do lado de cá: o canal e quem consome.
struct Device {
    #[cfg_attr(not(feature = "capture"), allow(dead_code))]
    name: String,
    channel_id: Option<u32>,
    types: Vec<MediaType>,
    consumer: Option<Consumer>,
}

enum Consumer {
    Test(TestApp),
    #[cfg(feature = "capture")]
    Node(node::VirtualCamera),
}

impl Consumer {
    fn sink(&self) -> SampleSink {
        match self {
            Self::Test(app) => app.sink(),
            #[cfg(feature = "capture")]
            Self::Node(camera) => camera.sink(),
        }
    }
}

/// Câmera de uma conexão autenticada; para quando é descartada, e as câmeras virtuais saem junto.
pub struct Camera {
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Camera {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Camera {
    pub fn start(
        listener: Listener,
        released: watch::Receiver<bool>,
        server: mpsc::UnboundedSender<ServerEvent>,
        libraries: Vec<OsString>,
    ) -> Self {
        let task = tokio::task::spawn_local(control(listener, released, server, libraries));
        Self { tasks: vec![task] }
    }
}

/// Algum decodificador H.264 abre? Sem ele, o cliente não recebe pedido de H.264.
async fn h264_available(libraries: Vec<OsString>) -> bool {
    tokio::task::spawn_blocking(move || {
        libraries
            .iter()
            .any(|library| everydesk_h264::CameraDecoder::open(library).is_ok())
    })
    .await
    .unwrap_or(false)
}

async fn control(
    listener: Listener,
    mut released: watch::Receiver<bool>,
    server: mpsc::UnboundedSender<ServerEvent>,
    libraries: Vec<OsString>,
) {
    // Como o som e o microfone, só depois da cortina.
    if released.wait_for(|released| *released).await.is_err() {
        return;
    }
    let h264 = h264_available(libraries.clone()).await;
    let (events, mut inbox) = mpsc::unbounded_channel();
    let enumerator = Enumerator {
        version: cam::MAX_VERSION,
        events: events.clone(),
    };
    let opened = server.send(ServerEvent::Dvc(DvcCommand(Box::new(move |drdynvc| {
        Ok(vec![drdynvc.create_channel(enumerator)?])
    }))));
    if opened.is_err() {
        return;
    }
    tracing::info!(h264, "canal de enumeração de câmeras pedido");
    let mut devices: HashMap<String, Device> = HashMap::new();
    #[cfg(feature = "capture")]
    let mut nodes = 0;
    while let Some(event) = inbox.recv().await {
        match event {
            Event::Added {
                name,
                channel,
                version,
            } => {
                if devices.len() >= MAX_DEVICES || devices.contains_key(&channel) {
                    tracing::warn!("câmera anunciada além do limite ou repetida; ignorada");
                    continue;
                }
                let processor =
                    DeviceChannel::new(channel.clone(), version, events.clone(), server.clone());
                let sent = server.send(ServerEvent::Dvc(DvcCommand(Box::new(move |drdynvc| {
                    Ok(vec![drdynvc.create_channel(processor)?])
                }))));
                if sent.is_err() {
                    return;
                }
                devices.insert(
                    channel.clone(),
                    Device {
                        name,
                        channel_id: None,
                        types: Vec::new(),
                        consumer: None,
                    },
                );
                tracing::info!(cameras = devices.len(), "câmera do cliente anunciada");
            }
            Event::Opened { channel, id } => match devices.get_mut(&channel) {
                Some(device) => device.channel_id = Some(id),
                // Retirada antes do aceite.
                None => {
                    let _ = server.send(close_event(id));
                }
            },
            Event::Probed { channel, types } => {
                let Some(device) = devices.get_mut(&channel) else {
                    continue;
                };
                let chosen = choose(&types, h264);
                if chosen.is_empty() {
                    let formats: Vec<u8> = types.iter().map(|t| t.format.0).collect();
                    tracing::warn!(
                        ?formats,
                        "câmera do cliente sem formato e tamanho utilizáveis"
                    );
                    continue;
                }
                device.types = chosen;
                let consumer = match listener {
                    Listener::Test => Some(Consumer::Test(TestApp::start(
                        channel.clone(),
                        device.types[0],
                        events.clone(),
                        libraries.clone(),
                    ))),
                    #[cfg(feature = "capture")]
                    Listener::Session => {
                        nodes += 1;
                        let created = node::VirtualCamera::create(
                            nodes,
                            &device.name,
                            device.types.clone(),
                            channel.clone(),
                            events.clone(),
                            libraries.clone(),
                        )
                        .await;
                        match created {
                            Ok(camera) => Some(Consumer::Node(camera)),
                            Err(e) => {
                                tracing::warn!(
                                    error = format!("{e:#}"),
                                    "sem a câmera virtual; a conexão segue sem ela"
                                );
                                None
                            }
                        }
                    }
                };
                device.consumer = consumer;
                let sizes: Vec<(u32, u32)> =
                    device.types.iter().map(|t| (t.width, t.height)).collect();
                tracing::info!(?sizes, "câmera do cliente pronta na sessão");
            }
            Event::Demand { channel, size } => {
                let Some(device) = devices.get(&channel) else {
                    continue;
                };
                let (Some(id), Some(consumer)) = (device.channel_id, device.consumer.as_ref())
                else {
                    continue;
                };
                let target = match size {
                    Some((width, height)) => {
                        let Some(media) = device
                            .types
                            .iter()
                            .find(|t| (t.width, t.height) == (width, height))
                        else {
                            tracing::warn!(
                                width,
                                height,
                                "tamanho pedido pela sessão fora dos da câmera"
                            );
                            continue;
                        };
                        Some(Target {
                            media: *media,
                            sink: consumer.sink(),
                        })
                    }
                    None => None,
                };
                if server
                    .send(on_device(id, move |channel| channel.want(target)))
                    .is_err()
                {
                    return;
                }
            }
            Event::Retry { channel_id } => {
                let server = server.clone();
                tokio::task::spawn_local(async move {
                    tokio::time::sleep(RETRY_AFTER).await;
                    let _ = server.send(on_device(channel_id, DeviceChannel::refill));
                });
            }
            Event::Removed { channel } => {
                if let Some(device) = devices.remove(&channel) {
                    if let Some(id) = device.channel_id {
                        let _ = server.send(close_event(id));
                    }
                    tracing::info!(cameras = devices.len(), "câmera do cliente retirada");
                }
            }
            Event::Closed { channel } => {
                if devices.remove(&channel).is_some() {
                    tracing::info!(
                        cameras = devices.len(),
                        "canal da câmera fechado pelo cliente"
                    );
                }
            }
            Event::EnumeratorClosed => {
                for device in devices.values() {
                    if let Some(id) = device.channel_id {
                        let _ = server.send(close_event(id));
                    }
                }
                devices.clear();
                tracing::info!("enumeração de câmeras fechada");
            }
        }
    }
}

/// Modo de teste: um programa que usa a câmera assim que ela aparece, confere o padrão da câmera do
/// cliente de teste, para, usa de novo e confere outra vez, o que desliga e religa a câmera do cliente.
struct TestApp {
    samples: std::sync::mpsc::Sender<Sample>,
    task: JoinHandle<()>,
}

impl Drop for TestApp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Médias de Y, U e V das metades esquerda e direita de um quadro I420.
type Halves = [[u32; 3]; 2];

impl TestApp {
    fn start(
        channel: String,
        media: MediaType,
        events: mpsc::UnboundedSender<Event>,
        libraries: Vec<OsString>,
    ) -> Self {
        let (samples, received) = std::sync::mpsc::channel::<Sample>();
        let (frames_tx, frames) = mpsc::unbounded_channel();
        let spawned = std::thread::Builder::new()
            .name("camera-teste".into())
            .spawn(move || check(&received, &frames_tx, libraries));
        if let Err(e) = spawned {
            tracing::warn!(error = %e, "thread da câmera de teste");
        }
        let task = tokio::task::spawn_local(exercise(channel, media, events, frames));
        Self { samples, task }
    }

    fn sink(&self) -> SampleSink {
        let samples = self.samples.clone();
        SampleSink::new(move |sample| samples.send(sample).is_ok())
    }
}

fn check(
    samples: &std::sync::mpsc::Receiver<Sample>,
    frames: &mpsc::UnboundedSender<Halves>,
    libraries: Vec<OsString>,
) {
    let mut converter = Converter::new(libraries);
    let (mut generation, mut out) = (0, Vec::new());
    while let Ok(sample) = samples.recv() {
        if sample.generation != generation {
            converter.reset();
            generation = sample.generation;
        }
        let converted = converter.convert(&sample.media, &sample.data, &mut out);
        sample.flow.done();
        match converted {
            Ok(true) => {
                let size = (sample.media.width as usize, sample.media.height as usize);
                if frames.send(halves(&out, size.0, size.1)).is_err() {
                    return;
                }
            }
            Ok(false) => {}
            Err(e) => tracing::warn!(error = format!("{e:#}"), "amostra da câmera sem conversão"),
        }
    }
}

fn halves(frame: &[u8], width: usize, height: usize) -> Halves {
    let luma = width * height;
    let (y, chroma) = frame.split_at(luma);
    let (u, v) = chroma.split_at(luma / 4);
    let mean = |plane: &[u8], w: usize, right: bool| -> u32 {
        let (sum, count) = plane
            .chunks(w)
            .flat_map(|row| if right { &row[w / 2..] } else { &row[..w / 2] })
            .fold((0u64, 0u64), |(s, c), &v| (s + u64::from(v), c + 1));
        sum.checked_div(count).unwrap_or(0) as u32
    };
    [false, true].map(|right| {
        [
            mean(y, width, right),
            mean(u, width / 2, right),
            mean(v, width / 2, right),
        ]
    })
}

fn is_test_pattern(seen: Halves) -> bool {
    let expected = [cam::test_pattern::LEFT, cam::test_pattern::RIGHT];
    seen.iter().zip(expected).all(|(side, want)| {
        side.iter()
            .zip(want)
            .all(|(a, e)| a.abs_diff(u32::from(e)) <= 4)
    })
}

async fn exercise(
    channel: String,
    media: MediaType,
    events: mpsc::UnboundedSender<Event>,
    mut frames: mpsc::UnboundedReceiver<Halves>,
) {
    for round in 1..=2 {
        let demand = |size| Event::Demand {
            channel: channel.clone(),
            size,
        };
        if events
            .send(demand(Some((media.width, media.height))))
            .is_err()
        {
            return;
        }
        let seen = tokio::time::timeout(Duration::from_secs(10), async {
            let mut good = 0;
            while let Some(seen) = frames.recv().await {
                if !is_test_pattern(seen) {
                    return Some(seen);
                }
                good += 1;
                if good == 3 {
                    return Some(seen);
                }
            }
            None
        })
        .await;
        match seen {
            Ok(Some(seen)) if is_test_pattern(seen) => {
                tracing::info!(round, ?seen, "quadro da câmera recebido");
            }
            seen => {
                tracing::warn!(round, ?seen, "câmera do cliente sem o quadro esperado");
                return;
            }
        }
        if events.send(demand(None)).is_err() {
            return;
        }
        // O fim do stream vai, e o resto desta rodada não conta na próxima.
        tokio::time::sleep(Duration::from_millis(300)).await;
        while frames.try_recv().is_ok() {}
    }
}

#[cfg(test)]
mod tests {
    use everydesk_rdpecam::{StreamDescription, error_code};
    use ironrdp_dvc::DrdynvcServer;
    use ironrdp_dvc::pdu::{
        CapabilitiesResponsePdu, CapsVersion, ClosePdu, CreateResponsePdu, CreationStatus, DataPdu,
        DrdynvcClientPdu, DrdynvcDataPdu, DrdynvcServerPdu,
    };
    use ironrdp_pdu::ironrdp_core::{decode, encode_vec};
    use ironrdp_svc::{SvcMessage, SvcProcessor as _};

    use super::*;

    const DEVICE: &str = "RDCamera_Device_0";

    /// DRDYNVC do servidor com as capacidades já trocadas, como numa conexão.
    fn drdynvc() -> DrdynvcServer {
        let mut server = DrdynvcServer::new();
        server.start().expect("capacidades");
        let caps = CapabilitiesResponsePdu::new(CapsVersion::V2);
        assert!(send(&mut server, DrdynvcClientPdu::Capabilities(caps)).is_empty());
        server
    }

    fn decoded(messages: Vec<SvcMessage>) -> Vec<DrdynvcServerPdu> {
        messages
            .iter()
            .map(|m| decode(&m.encode_unframed_pdu().expect("codifica")).expect("decodifica"))
            .collect()
    }

    /// O que o cliente manda, e o que o servidor responde; um erro aqui derrubaria a conexão.
    fn send(server: &mut DrdynvcServer, pdu: DrdynvcClientPdu) -> Vec<DrdynvcServerPdu> {
        let payload = encode_vec(&pdu).expect("codifica");
        decoded(server.process(&payload).expect("o servidor aceita"))
    }

    fn say(
        server: &mut DrdynvcServer,
        id: u32,
        version: u8,
        message: Message<'_>,
    ) -> Vec<DrdynvcServerPdu> {
        raw(server, id, Pdu::new(version, message).encode())
    }

    fn raw(server: &mut DrdynvcServer, id: u32, payload: Vec<u8>) -> Vec<DrdynvcServerPdu> {
        send(
            server,
            DrdynvcClientPdu::Data(DrdynvcDataPdu::Data(DataPdu::new(id, payload))),
        )
    }

    /// O laço da conexão rodando o comando do evento.
    fn run(server: &mut DrdynvcServer, event: ServerEvent) -> Vec<DrdynvcServerPdu> {
        let ServerEvent::Dvc(DvcCommand(command)) = event else {
            panic!("evento inesperado: {event:?}");
        };
        decoded(command(server).expect("comando"))
    }

    fn open(
        server: &mut DrdynvcServer,
        processor: impl DvcServerProcessor + 'static,
        name: &str,
    ) -> u32 {
        let pdus = decoded(vec![server.create_channel(processor).expect("canal")]);
        let [DrdynvcServerPdu::Create(create)] = pdus.as_slice() else {
            panic!("esperava a criação do canal: {pdus:?}");
        };
        assert_eq!(create.channel_name(), name);
        create.channel_id()
    }

    fn accept(server: &mut DrdynvcServer, id: u32) -> Vec<DrdynvcServerPdu> {
        let accepted = CreateResponsePdu::new(id, CreationStatus::OK);
        send(server, DrdynvcClientPdu::Create(accepted))
    }

    fn pdus(out: &[DrdynvcServerPdu]) -> Vec<Pdu<'_>> {
        out.iter()
            .map(|pdu| {
                let DrdynvcServerPdu::Data(DrdynvcDataPdu::Data(data)) = pdu else {
                    panic!("esperava dado do canal: {pdu:?}");
                };
                Pdu::decode(data.data()).expect("mensagem do MS-RDPECAM")
            })
            .collect()
    }

    fn messages(out: &[DrdynvcServerPdu]) -> Vec<Message<'_>> {
        pdus(out).into_iter().map(|pdu| pdu.message).collect()
    }

    struct Camera {
        server: DrdynvcServer,
        id: u32,
        inbox: mpsc::UnboundedReceiver<Event>,
        resumes: mpsc::UnboundedReceiver<ServerEvent>,
    }

    impl Camera {
        /// Canal da câmera aceito pelo cliente, que recebe o pedido de ativação da leitura.
        fn open() -> Self {
            let mut server = drdynvc();
            let (events, mut inbox) = mpsc::unbounded_channel();
            let (server_events, resumes) = mpsc::unbounded_channel();
            let processor = DeviceChannel::new(DEVICE.to_owned(), 2, events, server_events);
            let id = open(&mut server, processor, DEVICE);
            assert_eq!(
                messages(&accept(&mut server, id)),
                [Message::ActivateDevice]
            );
            assert!(
                matches!(inbox.try_recv(), Ok(Event::Opened { id: opened, .. }) if opened == id)
            );
            Self {
                server,
                id,
                inbox,
                resumes,
            }
        }

        fn say(&mut self, message: Message<'_>) -> Vec<DrdynvcServerPdu> {
            say(&mut self.server, self.id, 2, message)
        }

        fn command(
            &mut self,
            command: impl FnOnce(&mut DeviceChannel) -> Vec<DvcMessage> + Send + 'static,
        ) -> Vec<DrdynvcServerPdu> {
            run(&mut self.server, on_device(self.id, command))
        }

        /// Leitura completa: o stream de cor é o segundo, e a câmera volta desativada.
        fn probe(&mut self, types: Vec<MediaType>) {
            assert_eq!(
                messages(&self.say(Message::Success)),
                [Message::StreamListRequest]
            );
            let stream = |frame_source_types| StreamDescription {
                frame_source_types,
                category: cam::CATEGORY_CAPTURE,
                selected: true,
                can_be_shared: true,
            };
            // Infravermelho antes da cor.
            let streams = vec![stream(0x0002), stream(cam::SOURCE_COLOR)];
            let out = self.say(Message::StreamList(streams));
            assert_eq!(
                messages(&out),
                [Message::MediaTypeListRequest { stream: 1 }]
            );
            let out = self.say(Message::MediaTypeList(types.clone()));
            assert_eq!(messages(&out), [Message::DeactivateDevice]);
            assert!(
                matches!(self.inbox.try_recv(), Ok(Event::Probed { types: probed, .. }) if probed == types)
            );
            assert!(self.say(Message::Success).is_empty());
        }

        /// Um programa abre a câmera virtual: ativar, começar e os primeiros pedidos de amostra.
        fn start(&mut self, media: MediaType, sink: SampleSink) {
            let out = self.command(move |c| c.want(Some(Target { media, sink })));
            assert_eq!(messages(&out), [Message::ActivateDevice]);
            assert_eq!(
                messages(&self.say(Message::Success)),
                [Message::StartStreams(vec![(1, media)])]
            );
            assert_eq!(messages(&self.say(Message::Success)), [REQUEST, REQUEST]);
        }
    }

    const REQUEST: Message<'static> = Message::SampleRequest { stream: 1 };

    fn collector() -> (SampleSink, std::sync::mpsc::Receiver<Sample>) {
        let (samples, received) = std::sync::mpsc::channel();
        (
            SampleSink::new(move |sample| samples.send(sample).is_ok()),
            received,
        )
    }

    #[test]
    fn the_enumerator_settles_the_version_and_filters_the_announced_cameras() {
        let mut server = drdynvc();
        let (events, mut inbox) = mpsc::unbounded_channel();
        let enumerator = Enumerator {
            version: cam::MAX_VERSION,
            events,
        };
        let id = open(&mut server, enumerator, cam::ENUMERATOR_CHANNEL);
        // Quem fala primeiro é o cliente.
        assert!(accept(&mut server, id).is_empty());
        let out = say(&mut server, id, 1, Message::SelectVersionRequest);
        assert_eq!(pdus(&out), [Pdu::new(1, Message::SelectVersionResponse)]);

        let long = "x".repeat(MAX_NAME + 1);
        for channel in [
            DEVICE,
            "AUDIO_INPUT",
            cam::ENUMERATOR_CHANNEL,
            "com espaço",
            "",
            &long,
        ] {
            let added = Message::DeviceAdded {
                name: "Webcam".to_owned(),
                channel: channel.to_owned(),
            };
            assert!(say(&mut server, id, 1, added).is_empty());
        }
        let added = Message::DeviceAdded {
            name: long.clone(),
            channel: "RDCamera_Device_1".to_owned(),
        };
        assert!(say(&mut server, id, 1, added).is_empty());
        assert!(matches!(
            inbox.try_recv(),
            Ok(Event::Added { name, channel, version: 1 }) if name == "Webcam" && channel == DEVICE
        ));
        assert!(inbox.try_recv().is_err());

        // Lixo não derruba a conexão.
        assert!(raw(&mut server, id, vec![0xFF]).is_empty());
        let removed = Message::DeviceRemoved {
            channel: DEVICE.to_owned(),
        };
        assert!(say(&mut server, id, 1, removed).is_empty());
        assert!(matches!(inbox.try_recv(), Ok(Event::Removed { channel }) if channel == DEVICE));

        assert!(send(&mut server, DrdynvcClientPdu::Close(ClosePdu::new(id))).is_empty());
        assert!(matches!(inbox.try_recv(), Ok(Event::EnumeratorClosed)));
    }

    #[test]
    fn the_client_camera_streams_only_while_a_program_uses_it() {
        let mut camera = Camera::open();
        let mjpg = MediaType::new(Format::MJPG, 640, 480, 30);
        camera.probe(vec![mjpg]);
        let (sink, samples) = collector();
        camera.start(mjpg, sink);

        // A conversão atrasa: com três amostras em trânsito ou na fila, o servidor espera.
        assert_eq!(
            messages(&camera.say(Message::Sample {
                stream: 1,
                data: b"um"
            })),
            [REQUEST]
        );
        assert!(
            camera
                .say(Message::Sample {
                    stream: 1,
                    data: b"dois"
                })
                .is_empty()
        );
        let first = samples.try_recv().expect("primeira amostra");
        assert_eq!(
            (first.data.as_slice(), first.media, first.generation),
            (&b"um"[..], mjpg, 1)
        );
        first.flow.done();
        // A conversão andou: o pedido volta pelo laço da conexão.
        let resume = camera.resumes.try_recv().expect("retomada");
        assert_eq!(messages(&run(&mut camera.server, resume)), [REQUEST]);

        // Amostra com erro: outro pedido depois de um tempo, que a tarefa da câmera conta.
        let failed = Message::SampleError {
            stream: 1,
            code: error_code::UNEXPECTED,
        };
        assert!(camera.say(failed).is_empty());
        let id = camera.id;
        assert!(
            matches!(camera.inbox.try_recv(), Ok(Event::Retry { channel_id }) if channel_id == id)
        );
        assert_eq!(messages(&camera.command(DeviceChannel::refill)), [REQUEST]);

        // O programa fecha: o stream para, a amostra ainda a caminho some e a câmera do cliente desliga.
        assert_eq!(
            messages(&camera.command(|c| c.want(None))),
            [Message::StopStreams]
        );
        assert!(
            camera
                .say(Message::Sample {
                    stream: 1,
                    data: b"tres"
                })
                .is_empty()
        );
        assert_eq!(
            messages(&camera.say(Message::Success)),
            [Message::DeactivateDevice]
        );
        assert!(camera.say(Message::Success).is_empty());
        assert_eq!(samples.try_recv().expect("segunda amostra").data, b"dois");
        assert!(samples.try_recv().is_err());
        // Pedido repetido não reabre nada.
        assert!(camera.command(|c| c.want(None)).is_empty());
    }

    #[test]
    fn another_size_restarts_the_stream_with_a_fresh_decoder() {
        let mut camera = Camera::open();
        let (big, small) = (
            MediaType::new(Format::MJPG, 1280, 720, 30),
            MediaType::new(Format::YUY2, 640, 480, 15),
        );
        camera.probe(vec![big, small]);
        // Consumidor que já saiu: a amostra não fica contada na fila.
        let gone = SampleSink::new(|_| false);
        camera.start(big, gone);
        for _ in 0..4 {
            assert_eq!(
                messages(&camera.say(Message::Sample {
                    stream: 1,
                    data: b"x"
                })),
                [REQUEST]
            );
        }

        let (sink, samples) = collector();
        let target = Target { media: small, sink };
        assert_eq!(
            messages(&camera.command(move |c| c.want(Some(target)))),
            [Message::StopStreams]
        );
        assert_eq!(
            messages(&camera.say(Message::Success)),
            [Message::DeactivateDevice]
        );
        assert_eq!(
            messages(&camera.say(Message::Success)),
            [Message::ActivateDevice]
        );
        let out = camera.say(Message::Success);
        assert_eq!(messages(&out), [Message::StartStreams(vec![(1, small)])]);
        assert_eq!(messages(&camera.say(Message::Success)), [REQUEST, REQUEST]);
        camera.say(Message::Sample {
            stream: 1,
            data: b"y",
        });
        let sample = samples.try_recv().expect("amostra");
        assert_eq!((sample.media, sample.generation), (small, 2));
    }

    /// O programa troca de tamanho enquanto a câmera do cliente começa: o stream que começou no tipo
    /// antigo para e recomeça no novo, em vez de as amostras serem lidas como do tipo novo.
    #[test]
    fn another_size_while_starting_restarts_in_the_new_one() {
        let mut camera = Camera::open();
        let (big, small) = (
            MediaType::new(Format::MJPG, 1280, 720, 30),
            MediaType::new(Format::YUY2, 640, 480, 15),
        );
        camera.probe(vec![big, small]);
        let (sink, samples) = collector();
        let first = Target {
            media: big,
            sink: sink.clone(),
        };
        assert_eq!(
            messages(&camera.command(move |c| c.want(Some(first)))),
            [Message::ActivateDevice]
        );
        assert_eq!(
            messages(&camera.say(Message::Success)),
            [Message::StartStreams(vec![(1, big)])]
        );
        let second = Target { media: small, sink };
        assert!(camera.command(move |c| c.want(Some(second))).is_empty());
        assert_eq!(
            messages(&camera.say(Message::Success)),
            [Message::StopStreams]
        );
        assert_eq!(
            messages(&camera.say(Message::Success)),
            [Message::DeactivateDevice]
        );
        assert_eq!(
            messages(&camera.say(Message::Success)),
            [Message::ActivateDevice]
        );
        assert_eq!(
            messages(&camera.say(Message::Success)),
            [Message::StartStreams(vec![(1, small)])]
        );
        assert_eq!(messages(&camera.say(Message::Success)), [REQUEST, REQUEST]);
        camera.say(Message::Sample {
            stream: 1,
            data: b"y",
        });
        assert_eq!(samples.try_recv().expect("amostra").media, small);
    }

    /// Amostra que o servidor não pediu não entra na fila da conversão, que só cresceria com um
    /// cliente que manda sem parar; o erro de amostra sem pedido não vira nova tentativa.
    #[test]
    fn samples_nobody_asked_for_stay_out_of_the_queue() {
        let mut camera = Camera::open();
        let mjpg = MediaType::new(Format::MJPG, 640, 480, 30);
        camera.probe(vec![mjpg]);
        let (sink, samples) = collector();
        camera.start(mjpg, sink);
        // Conversão parada: as duas pedidas e a do pedido seguinte chegam ao teto.
        let sample = Message::Sample {
            stream: 1,
            data: b"x",
        };
        assert_eq!(messages(&camera.say(sample.clone())), [REQUEST]);
        for _ in 0..50 {
            assert!(camera.say(sample.clone()).is_empty());
        }
        assert_eq!(samples.try_iter().count(), MAX_IN_FLIGHT);
        let failed = Message::SampleError {
            stream: 1,
            code: error_code::UNEXPECTED,
        };
        assert!(camera.say(failed).is_empty());
        assert!(
            camera.inbox.try_recv().is_err(),
            "nova tentativa sem pedido"
        );
    }

    #[test]
    fn a_camera_that_cannot_start_waits_for_the_next_program() {
        let mut camera = Camera::open();
        let mjpg = MediaType::new(Format::MJPG, 640, 480, 30);
        camera.probe(vec![mjpg]);
        let (sink, _samples) = collector();
        let target = Target { media: mjpg, sink };
        assert_eq!(
            messages(&camera.command(move |c| c.want(Some(target)))),
            [Message::ActivateDevice]
        );
        assert_eq!(
            messages(&camera.say(Message::Success)),
            [Message::StartStreams(vec![(1, mjpg)])]
        );
        // Câmera ocupada no cliente: desativa e espera outro pedido.
        let out = camera.say(Message::Error(error_code::OPERATION_NOT_SUPPORTED));
        assert_eq!(messages(&out), [Message::DeactivateDevice]);
        assert!(camera.say(Message::Success).is_empty());
        let (sink, _samples) = collector();
        camera.start(mjpg, sink);
    }

    #[test]
    fn a_camera_that_cannot_be_read_stays_quiet() {
        // Recusa já na ativação: nada a desativar.
        let mut camera = Camera::open();
        assert!(
            camera
                .say(Message::Error(error_code::UNEXPECTED))
                .is_empty()
        );
        let (sink, _samples) = collector();
        let media = MediaType::new(Format::MJPG, 640, 480, 30);
        assert!(
            camera
                .command(move |c| c.want(Some(Target { media, sink })))
                .is_empty()
        );

        // Sem stream: a câmera ativada volta a desativar.
        let mut camera = Camera::open();
        assert_eq!(
            messages(&camera.say(Message::Success)),
            [Message::StreamListRequest]
        );
        assert_eq!(
            messages(&camera.say(Message::StreamList(Vec::new()))),
            [Message::DeactivateDevice]
        );
        assert!(camera.say(Message::Success).is_empty());
        assert!(camera.inbox.try_recv().is_err());
    }

    #[test]
    fn the_best_type_of_each_size_is_chosen_largest_first() {
        let mjpg = |w, h, fps| MediaType::new(Format::MJPG, w, h, fps);
        let mut bottom_up = MediaType::new(Format::YUY2, 320, 240, 30);
        bottom_up.flags |= media_flags::BOTTOM_UP;
        let types = [
            MediaType::new(Format::YUY2, 1280, 720, 10),
            mjpg(1280, 720, 30),
            mjpg(640, 480, 60),
            mjpg(640, 480, 30),
            mjpg(640, 480, 15),
            MediaType::new(Format::H264, 1920, 1080, 30),
            // Linha do croma fora do múltiplo de 4, grande demais, RGB e de baixo para cima.
            mjpg(1366, 768, 30),
            mjpg(3840, 2160, 30),
            MediaType::new(Format::RGB24, 800, 600, 30),
            bottom_up,
            // Acima de 30 só quando não há outra taxa.
            mjpg(320, 240, 60),
        ];
        assert_eq!(
            choose(&types, false),
            [mjpg(1280, 720, 30), mjpg(640, 480, 30), mjpg(320, 240, 60)]
        );
        let h264 = choose(&types, true);
        assert_eq!(h264[0], MediaType::new(Format::H264, 1920, 1080, 30));
        assert_eq!(h264.len(), 4);

        let many: Vec<MediaType> = (1..=40)
            .map(|i| MediaType::new(Format::NV12, 16 * i, 16 * i, 30))
            .collect();
        let chosen = choose(&many, false);
        assert_eq!(chosen.len(), MAX_SIZES);
        assert_eq!(
            (chosen[0].width, chosen[MAX_SIZES - 1].width),
            (16 * 40, 16 * 29)
        );
    }
}
