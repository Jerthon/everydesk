//! Câmera deste computador como câmera do host, pelo MS-RDPECAM (T-243), do lado do cliente: o
//! anúncio no canal de enumeração e as respostas no canal da câmera, independentes do motor. O motor
//! só liga os canais (`freerdp::camera`). Uma câmera por conexão, a do perfil; ela só fica aberta
//! entre o início e o fim do stream que o servidor pede, e cada quadro sai só a pedido dele.
// Só o motor FreeRDP leva a câmera por enquanto; nos outros o protocolo fica sem uso, mas testado.
#![cfg_attr(not(feature = "freerdp"), allow(dead_code))]

mod pattern;
#[cfg(feature = "freerdp")]
mod v4l;

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use everydesk_rdpecam::{
    CATEGORY_CAPTURE, MAX_VERSION, MediaType, Message, Pdu, SOURCE_COLOR, StreamDescription,
    error_code,
};
use serde::Serialize;

/// Canal da única câmera anunciada.
pub(crate) const DEVICE_CHANNEL: &str = "RDCamera_Device_0";
/// Pedidos de amostra guardados sem quadro; servidor que pede além disso não ganha memória nem
/// resposta a mais.
const MAX_PENDING: u32 = 8;
/// Espera por quadro antes de conferir o pedido de parada.
const POLL: Duration = Duration::from_millis(250);

/// Câmera que o perfil pode escolher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CameraInfo {
    /// Estável entre conexões (`/dev/v4l/by-id/...` quando existe).
    pub id: String,
    pub name: String,
}

/// Câmeras deste computador que o motor sabe levar; vazio no motor sem câmera.
pub fn list() -> Vec<CameraInfo> {
    #[cfg(feature = "freerdp")]
    {
        v4l::list()
    }
    #[cfg(not(feature = "freerdp"))]
    {
        Vec::new()
    }
}

/// A câmera da conexão: a do perfil, a primeira que servir ou, no build de teste, o padrão sintético
/// (teste nunca abre câmera da máquina). `None` sem câmera utilizável.
pub(crate) fn open(choice: Option<&str>) -> Option<Box<dyn Source>> {
    if cfg!(feature = "testing") {
        return Some(Box::new(pattern::Pattern));
    }
    #[cfg(feature = "freerdp")]
    {
        v4l::open(choice)
    }
    #[cfg(not(feature = "freerdp"))]
    {
        let _ = choice;
        None
    }
}

/// Uma câmera local.
pub(crate) trait Source: Send {
    /// Vai ao servidor no anúncio e vira o nome da câmera virtual do host.
    fn name(&self) -> String;
    /// Tipos oferecidos ao servidor, já dentro do que a rede aguenta.
    fn media_types(&mut self) -> Vec<MediaType>;
    /// Liga a câmera num dos tipos oferecidos.
    fn start(&mut self, media: &MediaType) -> io::Result<Box<dyn Capture>>;
}

/// Câmera ligada; desliga quando descartada.
pub(crate) trait Capture: Send {
    /// Próximo quadro em `frame`, esperando até `wait`; `Ok(false)` quando o tempo acaba sem quadro.
    fn next(&mut self, frame: &mut Vec<u8>, wait: Duration) -> io::Result<bool>;
}

/// Para onde vão as mensagens de um canal; `false` depois que ele fechou.
pub(crate) trait Wire: Send + Sync {
    fn send(&self, bytes: &[u8]) -> bool;
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn send(wire: &dyn Wire, version: u8, message: Message<'_>) {
    wire.send(&Pdu::new(version, message).encode());
}

/// Lado do cliente no canal de enumeração.
#[derive(Debug, Default)]
pub(crate) struct Enumerator {
    version: Option<u8>,
}

impl Enumerator {
    /// Quem abre a conversa é o cliente, com a maior versão que conhece.
    pub fn hello(wire: &dyn Wire) {
        send(wire, MAX_VERSION, Message::SelectVersionRequest);
    }

    /// A versão escolhida pelo servidor, na primeira resposta; o resto do canal é ignorado.
    pub fn on_data(&mut self, payload: &[u8]) -> Option<u8> {
        let pdu = Pdu::decode(payload).ok()?;
        if self.version.is_some() || pdu.message != Message::SelectVersionResponse {
            return None;
        }
        let version = pdu.version.clamp(1, MAX_VERSION);
        self.version = Some(version);
        Some(version)
    }

    pub fn announce(wire: &dyn Wire, version: u8, name: &str) {
        let added = Message::DeviceAdded {
            name: name.to_owned(),
            channel: DEVICE_CHANNEL.to_owned(),
        };
        send(wire, version, added);
    }
}

/// Lado do cliente no canal da câmera.
pub(crate) struct Device {
    version: u8,
    source: Box<dyn Source>,
    wire: Arc<dyn Wire>,
    types: Option<Vec<MediaType>>,
    stream: Option<Stream>,
}

impl Device {
    pub fn new(version: u8, source: Box<dyn Source>, wire: Arc<dyn Wire>) -> Self {
        Self {
            version,
            source,
            wire,
            types: None,
            stream: None,
        }
    }

    fn reply(&self, message: Message<'_>) {
        send(self.wire.as_ref(), self.version, message);
    }

    fn types(&mut self) -> &[MediaType] {
        let source = &mut self.source;
        self.types.get_or_insert_with(|| source.media_types())
    }

    /// Mensagem do servidor, que é a outra ponta da rede: tudo que ela pede é conferido antes.
    pub fn on_data(&mut self, payload: &[u8]) {
        let Ok(pdu) = Pdu::decode(payload) else {
            self.reply(Message::Error(error_code::INVALID_MESSAGE));
            return;
        };
        match pdu.message {
            Message::ActivateDevice => self.reply(Message::Success),
            Message::DeactivateDevice => {
                self.stop();
                self.reply(Message::Success);
            }
            Message::StreamListRequest => {
                let color = StreamDescription {
                    frame_source_types: SOURCE_COLOR,
                    category: CATEGORY_CAPTURE,
                    selected: true,
                    can_be_shared: true,
                };
                self.reply(Message::StreamList(vec![color]));
            }
            Message::MediaTypeListRequest { stream: 0 } => {
                let types = self.types().to_vec();
                self.reply(Message::MediaTypeList(types));
            }
            Message::CurrentMediaTypeRequest { stream: 0 } => {
                let current = match &self.stream {
                    Some(stream) => Some(stream.media),
                    None => self.types().first().copied(),
                };
                match current {
                    Some(media) => self.reply(Message::CurrentMediaType(media)),
                    None => self.reply(Message::Error(error_code::ITEM_NOT_FOUND)),
                }
            }
            Message::MediaTypeListRequest { .. } | Message::CurrentMediaTypeRequest { .. } => {
                self.reply(Message::Error(error_code::INVALID_STREAM_NUMBER));
            }
            Message::StartStreams(streams) => {
                let reply = self.start(&streams);
                self.reply(reply);
            }
            Message::StopStreams => {
                self.stop();
                self.reply(Message::Success);
            }
            Message::SampleRequest { stream: 0 } => match &self.stream {
                Some(stream) => stream.shared.request(),
                None => self.reply(Message::SampleError {
                    stream: 0,
                    code: error_code::NOT_INITIALIZED,
                }),
            },
            Message::SampleRequest { stream } => self.reply(Message::SampleError {
                stream,
                code: error_code::INVALID_STREAM_NUMBER,
            }),
            Message::PropertyListRequest => self.reply(Message::PropertyList(Vec::new())),
            Message::PropertyValueRequest { .. } | Message::SetPropertyValue { .. } => {
                self.reply(Message::Error(error_code::ITEM_NOT_FOUND));
            }
            _ => self.reply(Message::Error(error_code::INVALID_REQUEST)),
        }
    }

    /// Só um stream, e só num tipo oferecido: tamanho e formato fora disso não chegam ao V4L2.
    fn start(&mut self, streams: &[(u8, MediaType)]) -> Message<'static> {
        let [(0, media)] = streams else {
            return Message::Error(error_code::INVALID_STREAM_NUMBER);
        };
        if !self.types().contains(media) {
            return Message::Error(error_code::INVALID_MEDIA_TYPE);
        }
        self.stop();
        match self.source.start(media) {
            Ok(capture) => {
                tracing::info!(
                    format = media.format.0,
                    width = media.width,
                    height = media.height,
                    fps = media.fps(),
                    "câmera ligada para o host"
                );
                match Stream::spawn(*media, capture, Arc::clone(&self.wire), self.version) {
                    Ok(stream) => {
                        self.stream = Some(stream);
                        Message::Success
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "thread da câmera");
                        Message::Error(error_code::OUT_OF_MEMORY)
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "a câmera não ligou");
                Message::Error(error_code::UNEXPECTED)
            }
        }
    }

    /// Desliga a câmera antes de voltar: o canal pode fechar logo depois.
    pub fn stop(&mut self) {
        if let Some(stream) = self.stream.take() {
            stream.stop();
            tracing::info!("câmera desligada");
        }
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.stop();
    }
}

/// O stream no ar: a thread que lê a câmera e os pedidos de amostra.
struct Stream {
    media: MediaType,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

struct Shared {
    stop: AtomicBool,
    version: u8,
    wire: Arc<dyn Wire>,
    slot: Mutex<Slot>,
}

/// Pedidos sem quadro e o quadro sem pedido; os buffers são reaproveitados de um quadro para o outro.
#[derive(Default)]
struct Slot {
    pending: u32,
    frame: Vec<u8>,
    fresh: bool,
    failed: bool,
    encoded: Vec<u8>,
}

impl Stream {
    fn spawn(
        media: MediaType,
        capture: Box<dyn Capture>,
        wire: Arc<dyn Wire>,
        version: u8,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            version,
            wire,
            slot: Mutex::new(Slot::default()),
        });
        let thread = std::thread::Builder::new()
            .name("everydesk-camera".to_owned())
            .spawn({
                let shared = Arc::clone(&shared);
                move || shared.run(capture)
            })?;
        Ok(Self {
            media,
            shared,
            thread: Some(thread),
        })
    }

    fn stop(mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            // O FreeRDP fecha o canal de dentro do `Write` que falha, e aí a parada vem da própria
            // thread da câmera, que sai sozinha ao ver o pedido.
            if thread.thread().id() != std::thread::current().id() {
                let _ = thread.join();
            }
        }
    }
}

impl Shared {
    fn run(&self, mut capture: Box<dyn Capture>) {
        let mut frame = Vec::new();
        while !self.stop.load(Ordering::Relaxed) {
            match capture.next(&mut frame, POLL) {
                Ok(true) => self.offer(&mut frame),
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "a câmera parou de entregar quadros");
                    self.fail();
                    return;
                }
            }
        }
    }

    /// Quadro novo: vai já se o servidor está esperando; senão fica no lugar do anterior.
    fn offer(&self, frame: &mut Vec<u8>) {
        let mut slot = lock(&self.slot);
        if slot.pending > 0 {
            slot.pending -= 1;
            self.sample(&mut slot.encoded, frame);
        } else {
            std::mem::swap(&mut slot.frame, frame);
            slot.fresh = true;
        }
    }

    fn request(&self) {
        let mut slot = lock(&self.slot);
        let slot = &mut *slot;
        if slot.failed {
            self.error();
        } else if slot.fresh {
            slot.fresh = false;
            self.sample(&mut slot.encoded, &slot.frame);
        } else {
            slot.pending = (slot.pending + 1).min(MAX_PENDING);
        }
    }

    fn fail(&self) {
        let mut slot = lock(&self.slot);
        slot.failed = true;
        for _ in 0..std::mem::take(&mut slot.pending) {
            self.error();
        }
    }

    fn sample(&self, encoded: &mut Vec<u8>, frame: &[u8]) {
        encoded.clear();
        Pdu::new(
            self.version,
            Message::Sample {
                stream: 0,
                data: frame,
            },
        )
        .encode_into(encoded);
        self.wire.send(encoded);
    }

    fn error(&self) {
        let failed = Message::SampleError {
            stream: 0,
            code: error_code::UNEXPECTED,
        };
        send(self.wire.as_ref(), self.version, failed);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use everydesk_rdpecam::{Format, test_pattern};

    use super::*;

    /// Canal que guarda o que o cliente mandou.
    #[derive(Default)]
    struct Recorder(Mutex<Vec<Vec<u8>>>);

    impl Wire for Recorder {
        fn send(&self, bytes: &[u8]) -> bool {
            lock(&self.0).push(bytes.to_vec());
            true
        }
    }

    impl Recorder {
        fn take(&self) -> Vec<Vec<u8>> {
            std::mem::take(&mut *lock(&self.0))
        }

        fn messages(&self) -> Vec<Message<'static>> {
            self.take()
                .into_iter()
                .map(|bytes| {
                    let pdu = Pdu::decode(&bytes).expect("mensagem do cliente");
                    assert_eq!(pdu.version, 2);
                    match pdu.message {
                        Message::Sample { stream, data } => Message::SampleError {
                            stream,
                            code: u32::try_from(data.len()).expect("tamanho"),
                        },
                        other => owned(other),
                    }
                })
                .collect()
        }

        /// Espera a thread da câmera mandar `count` mensagens.
        fn wait(&self, count: usize) {
            for _ in 0..200 {
                if lock(&self.0).len() >= count {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            panic!("a câmera não respondeu");
        }
    }

    /// As mensagens que o cliente manda não emprestam nada além da amostra.
    fn owned(message: Message<'_>) -> Message<'static> {
        match message {
            Message::Success => Message::Success,
            Message::Error(code) => Message::Error(code),
            Message::StreamList(s) => Message::StreamList(s),
            Message::MediaTypeList(t) => Message::MediaTypeList(t),
            Message::CurrentMediaType(t) => Message::CurrentMediaType(t),
            Message::SampleError { stream, code } => Message::SampleError { stream, code },
            Message::PropertyList(p) => Message::PropertyList(p),
            other => panic!("mensagem inesperada do cliente: {other:?}"),
        }
    }

    type Frame = io::Result<Vec<u8>>;
    /// Tipos com que a câmera de mentira foi ligada.
    type Started = Arc<Mutex<Vec<MediaType>>>;

    /// Câmera de mentira: quadros entregues pelo teste, um por vez.
    struct Fake {
        types: Vec<MediaType>,
        frames: Mutex<Option<mpsc::Receiver<Frame>>>,
        started: Started,
    }

    struct FakeCapture(mpsc::Receiver<Frame>);

    impl Source for Fake {
        fn name(&self) -> String {
            "Webcam".to_owned()
        }

        fn media_types(&mut self) -> Vec<MediaType> {
            self.types.clone()
        }

        fn start(&mut self, media: &MediaType) -> io::Result<Box<dyn Capture>> {
            lock(&self.started).push(*media);
            let frames = lock(&self.frames).take().ok_or(io::ErrorKind::Other)?;
            Ok(Box::new(FakeCapture(frames)))
        }
    }

    impl Capture for FakeCapture {
        fn next(&mut self, frame: &mut Vec<u8>, wait: Duration) -> io::Result<bool> {
            match self.0.recv_timeout(wait) {
                Ok(Ok(data)) => {
                    *frame = data;
                    Ok(true)
                }
                Ok(Err(e)) => Err(e),
                Err(mpsc::RecvTimeoutError::Timeout) => Ok(false),
                Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::ErrorKind::BrokenPipe.into()),
            }
        }
    }

    const MJPG: MediaType = MediaType {
        format: Format::MJPG,
        width: 640,
        height: 480,
        frame_rate_numerator: 30,
        frame_rate_denominator: 1,
        pixel_aspect_numerator: 1,
        pixel_aspect_denominator: 1,
        flags: everydesk_rdpecam::media_flags::DECODING_REQUIRED,
    };

    fn device() -> (Device, Arc<Recorder>, mpsc::Sender<Frame>, Started) {
        let wire = Arc::new(Recorder::default());
        let (frames, received) = mpsc::channel();
        let started = Arc::new(Mutex::new(Vec::new()));
        let source = Fake {
            types: vec![MJPG],
            frames: Mutex::new(Some(received)),
            started: Arc::clone(&started),
        };
        let device = Device::new(2, Box::new(source), Arc::clone(&wire) as Arc<dyn Wire>);
        (device, wire, frames, started)
    }

    fn say(device: &mut Device, message: Message<'_>) {
        device.on_data(&Pdu::new(2, message).encode());
    }

    #[test]
    fn the_enumerator_takes_the_server_version_once() {
        let wire = Recorder::default();
        Enumerator::hello(&wire);
        assert_eq!(
            wire.take(),
            [Pdu::new(2, Message::SelectVersionRequest).encode()]
        );
        let mut enumerator = Enumerator::default();
        assert_eq!(enumerator.on_data(&[0xFF]), None);
        let response = Pdu::new(1, Message::SelectVersionResponse).encode();
        assert_eq!(enumerator.on_data(&response), Some(1));
        assert_eq!(enumerator.on_data(&response), None);
        Enumerator::announce(&wire, 1, "Webcam");
        let added = Message::DeviceAdded {
            name: "Webcam".to_owned(),
            channel: DEVICE_CHANNEL.to_owned(),
        };
        assert_eq!(wire.take(), [Pdu::new(1, added).encode()]);
    }

    #[test]
    fn frames_go_only_when_the_server_asks() {
        let (mut device, wire, frames, started) = device();
        say(&mut device, Message::ActivateDevice);
        say(&mut device, Message::StreamListRequest);
        say(&mut device, Message::MediaTypeListRequest { stream: 0 });
        let color = StreamDescription {
            frame_source_types: SOURCE_COLOR,
            category: CATEGORY_CAPTURE,
            selected: true,
            can_be_shared: true,
        };
        assert_eq!(
            wire.messages(),
            [
                Message::Success,
                Message::StreamList(vec![color]),
                Message::MediaTypeList(vec![MJPG])
            ]
        );

        say(&mut device, Message::StartStreams(vec![(0, MJPG)]));
        assert_eq!(wire.messages(), [Message::Success]);
        assert_eq!(*lock(&started), [MJPG]);

        // Quadro sem pedido fica guardado; o mais novo substitui o anterior.
        frames.send(Ok(vec![1; 10])).expect("quadro");
        frames.send(Ok(vec![2; 20])).expect("quadro");
        std::thread::sleep(Duration::from_millis(50));
        assert!(wire.take().is_empty());
        say(&mut device, Message::SampleRequest { stream: 0 });
        // A amostra aparece como o tamanho dela (ver `Recorder::messages`).
        assert_eq!(
            wire.messages(),
            [Message::SampleError {
                stream: 0,
                code: 20
            }]
        );

        // Pedido sem quadro espera o próximo.
        say(&mut device, Message::SampleRequest { stream: 0 });
        assert!(wire.take().is_empty());
        frames.send(Ok(vec![3; 30])).expect("quadro");
        wire.wait(1);
        assert_eq!(
            wire.messages(),
            [Message::SampleError {
                stream: 0,
                code: 30
            }]
        );

        say(&mut device, Message::StopStreams);
        assert_eq!(wire.messages(), [Message::Success]);
        say(&mut device, Message::SampleRequest { stream: 0 });
        assert_eq!(
            wire.messages(),
            [Message::SampleError {
                stream: 0,
                code: error_code::NOT_INITIALIZED
            }]
        );
    }

    #[test]
    fn the_server_cannot_pick_what_was_not_offered() {
        let (mut device, wire, _frames, started) = device();
        let mut big = MJPG;
        big.width = 7680;
        say(&mut device, Message::StartStreams(vec![(0, big)]));
        say(&mut device, Message::StartStreams(vec![(1, MJPG)]));
        say(
            &mut device,
            Message::StartStreams(vec![(0, MJPG), (0, MJPG)]),
        );
        say(&mut device, Message::MediaTypeListRequest { stream: 3 });
        say(
            &mut device,
            Message::SetPropertyValue {
                set: 1,
                id: 1,
                mode: 1,
                value: 1,
            },
        );
        device.on_data(&[2]);
        assert_eq!(
            wire.messages(),
            [
                Message::Error(error_code::INVALID_MEDIA_TYPE),
                Message::Error(error_code::INVALID_STREAM_NUMBER),
                Message::Error(error_code::INVALID_STREAM_NUMBER),
                Message::Error(error_code::INVALID_STREAM_NUMBER),
                Message::Error(error_code::ITEM_NOT_FOUND),
                Message::Error(error_code::INVALID_MESSAGE),
            ]
        );
        assert!(lock(&started).is_empty());
    }

    #[test]
    fn a_camera_that_stops_answers_errors_instead_of_silence() {
        let (mut device, wire, frames, _started) = device();
        say(&mut device, Message::StartStreams(vec![(0, MJPG)]));
        say(&mut device, Message::SampleRequest { stream: 0 });
        say(&mut device, Message::SampleRequest { stream: 0 });
        assert_eq!(wire.messages(), [Message::Success]);
        frames
            .send(Err(io::ErrorKind::NotConnected.into()))
            .expect("erro");
        wire.wait(2);
        say(&mut device, Message::SampleRequest { stream: 0 });
        let failed = Message::SampleError {
            stream: 0,
            code: error_code::UNEXPECTED,
        };
        assert_eq!(wire.messages(), [failed.clone(), failed.clone(), failed]);
    }

    #[test]
    fn pending_requests_are_capped() {
        let (mut device, wire, frames, _started) = device();
        say(&mut device, Message::StartStreams(vec![(0, MJPG)]));
        for _ in 0..100 {
            say(&mut device, Message::SampleRequest { stream: 0 });
        }
        for _ in 0..20 {
            frames.send(Ok(vec![7; 4])).expect("quadro");
        }
        wire.wait(1 + MAX_PENDING as usize);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(wire.take().len(), 1 + MAX_PENDING as usize);
    }

    /// Canal que o FreeRDP fecha de dentro do envio de um quadro, na thread da câmera.
    #[derive(Default)]
    struct ClosesOnSend {
        device: Mutex<Option<Device>>,
        survived: AtomicBool,
    }

    impl Wire for ClosesOnSend {
        fn send(&self, _bytes: &[u8]) -> bool {
            let device = lock(&self.device).take();
            if let Some(device) = device {
                // Pânico ao desfazer a câmera (esperar a própria thread) não chega à linha seguinte.
                drop(device);
                self.survived.store(true, Ordering::SeqCst);
            }
            false
        }
    }

    #[test]
    fn a_camera_closed_from_its_own_thread_ends_without_waiting_for_itself() {
        let wire = Arc::new(ClosesOnSend::default());
        let (frames, received) = mpsc::channel();
        let source = Fake {
            types: vec![MJPG],
            frames: Mutex::new(Some(received)),
            started: Arc::default(),
        };
        let mut device = Device::new(2, Box::new(source), Arc::clone(&wire) as Arc<dyn Wire>);
        say(&mut device, Message::StartStreams(vec![(0, MJPG)]));
        say(&mut device, Message::SampleRequest { stream: 0 });
        *lock(&wire.device) = Some(device);
        frames.send(Ok(vec![1; 10])).expect("quadro");
        // A thread acaba e larga a câmera: o próximo quadro não tem mais quem o receba.
        for _ in 0..200 {
            if frames.send(Ok(vec![2; 10])).is_err() {
                assert!(
                    wire.survived.load(Ordering::SeqCst),
                    "a parada não pode esperar a própria thread"
                );
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("a thread da câmera não terminou");
    }

    #[test]
    fn the_test_pattern_camera_paces_its_frames() {
        let mut source = pattern::Pattern;
        let [media] = source.media_types()[..] else {
            panic!("um tipo só");
        };
        assert_eq!(
            (media.format, media.width, media.height, media.fps()),
            (
                Format::YUY2,
                test_pattern::WIDTH,
                test_pattern::HEIGHT,
                test_pattern::FPS
            )
        );
        let mut capture = source.start(&media).expect("padrão");
        let mut frame = Vec::new();
        let started = std::time::Instant::now();
        for _ in 0..3 {
            while !capture.next(&mut frame, POLL).expect("quadro") {}
        }
        assert_eq!(frame, test_pattern::yuy2());
        assert!(
            started.elapsed() >= Duration::from_millis(2 * 1000 / u64::from(test_pattern::FPS))
        );
    }
}
