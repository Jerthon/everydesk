//! Microfone de quem acessa pelo AUDIO_INPUT (SPEC §6.18, T-188). O canal abre só enquanto algum
//! aplicativo grava da fonte virtual, depois do sinal da cortina, e fecha quando o último para: o
//! MS-RDPEAI não tem PDU de parar.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ironrdp_dvc::pdu::{ClosePdu, DrdynvcServerPdu};
use ironrdp_dvc::{DvcMessage, DvcProcessor, DvcServerProcessor};
use ironrdp_pdu::PduResult;
use ironrdp_rdpeai::AudioFormat;
use ironrdp_rdpeai::pdu::pcm_format;
use ironrdp_rdpeai::server::{RdpeaiServer, RdpeaiServerBackend};
use ironrdp_server::{DvcCommand, ServerEvent};
use ironrdp_svc::{ChannelFlags, SvcMessage};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

#[cfg(feature = "capture")]
use crate::sink::VirtualSource;

/// Taxa do canal e da fonte virtual: 44,1 kHz é o formato que o xrdp usa com o mstsc.
pub const RATE: u32 = 44_100;
/// Pacotes de 20 ms.
const FRAMES_PER_PACKET: u32 = RATE / 50;
/// Com mais que isto na fila, o mais antigo sai: a deriva entre os relógios não vira atraso.
const QUEUE_MAX: usize = RATE as usize / 10;
/// Depois de esvaziar, a fonte junta isto antes de voltar a entregar, em vez de picotar.
#[cfg(feature = "capture")]
const QUEUE_START: usize = RATE as usize / 25;
/// O tom do build de teste do cliente: 1 kHz em meia escala.
const TEST_TONE_HZ: std::ops::RangeInclusive<u32> = 900..=1100;
const TEST_TONE_PEAK: i16 = 8000;

/// Som do microfone, mono, entre o canal e quem grava.
#[derive(Default)]
pub struct Queue(Mutex<Samples>);

#[derive(Default)]
struct Samples {
    queued: VecDeque<i16>,
    /// Esvaziou: a fonte entrega silêncio até juntar `QUEUE_START`.
    #[cfg(feature = "capture")]
    waiting: bool,
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, Samples> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn push(&self, samples: impl IntoIterator<Item = i16>) {
        let mut queue = self.lock();
        queue.queued.extend(samples);
        let excess = queue.queued.len().saturating_sub(QUEUE_MAX);
        queue.queued.drain(..excess);
    }

    /// Enche `out` de PCM de 16 bits, com silêncio no que faltar.
    #[cfg(feature = "capture")]
    pub fn take(&self, out: &mut [u8]) {
        let mut queue = self.lock();
        let wanted = out.len() / 2;
        if queue.waiting && queue.queued.len() < QUEUE_START {
            out.fill(0);
            return;
        }
        let taken = wanted.min(queue.queued.len());
        for (bytes, sample) in out
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(queue.queued.drain(..taken))
        {
            *bytes = sample.to_le_bytes();
        }
        out[taken * 2..].fill(0);
        queue.waiting = taken < wanted;
    }

    pub fn clear(&self) {
        self.lock().queued.clear();
    }

    fn drain(&self) -> Vec<i16> {
        self.lock().queued.drain(..).collect()
    }
}

/// PCM de 16 bits do cliente em mono: o estéreo vira a média dos lados.
fn mono<'a>(format: &AudioFormat, pcm: &'a [u8]) -> impl Iterator<Item = i16> + 'a {
    let channels = usize::from(format.n_channels);
    pcm.chunks_exact(2 * channels).map(move |frame| {
        let sum: i32 = frame
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&sample| i32::from(i16::from_le_bytes(sample)))
            .sum();
        (sum / channels as i32) as i16
    })
}

/// Mono se o cliente aceitar: metade da rede.
fn choose(negotiated: &[AudioFormat]) -> Option<(u32, AudioFormat)> {
    let index = negotiated
        .iter()
        .position(|format| format.n_channels == 1)
        .unwrap_or(0);
    negotiated
        .get(index)
        .map(|format| (index as u32, format.clone()))
}

struct Backend {
    formats: Vec<AudioFormat>,
    queue: Arc<Queue>,
}

impl RdpeaiServerBackend for Backend {
    fn supported_formats(&self) -> &[AudioFormat] {
        &self.formats
    }

    fn on_open_reply(&mut self, result: i32) {
        if result < 0 {
            tracing::warn!(result, "o cliente não abriu o microfone");
        } else {
            tracing::info!("microfone do cliente aberto");
        }
    }

    fn on_audio_data(&mut self, format: &AudioFormat, data: &[u8]) {
        self.queue.push(mono(format, data));
    }
}

#[derive(Debug, Clone, Copy)]
enum State {
    Requested,
    Open(u32),
    Closing,
    Closed,
}

/// Um pedido de microfone, entre a conexão, que pede abrir e fechar, e o canal que o IronRDP cria.
struct Link {
    state: Mutex<State>,
    events: mpsc::UnboundedSender<ServerEvent>,
}

impl Link {
    fn new(events: mpsc::UnboundedSender<ServerEvent>) -> Self {
        Self {
            state: Mutex::new(State::Requested),
            events,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn close(&self) {
        let mut state = self.lock();
        match *state {
            State::Open(id) => {
                *state = State::Closing;
                let _ = self.events.send(close_event(id));
            }
            // Fecha quando o cliente aceitar o canal: antes disso o canal ainda não tem número.
            State::Requested => *state = State::Closing,
            State::Closing | State::Closed => {}
        }
    }

    /// `false`: o fechamento foi pedido antes do aceite e já vai.
    fn accepted(&self, id: u32) -> bool {
        let mut state = self.lock();
        if let State::Requested = *state {
            *state = State::Open(id);
            return true;
        }
        *state = State::Closing;
        let _ = self.events.send(close_event(id));
        false
    }

    fn closing(&self) -> bool {
        matches!(*self.lock(), State::Closing | State::Closed)
    }

    fn closed(&self) {
        let previous = std::mem::replace(&mut *self.lock(), State::Closed);
        if let State::Open(_) = previous {
            tracing::info!("canal do microfone fechado sem pedido do servidor");
        }
    }
}

fn open_event(link: Arc<Link>, queue: Arc<Queue>) -> ServerEvent {
    ServerEvent::Dvc(DvcCommand(Box::new(move |drdynvc| {
        Ok(vec![drdynvc.create_channel(Channel::new(link, queue))?])
    })))
}

/// O `DYNVC_CLOSE` vai à mão: o `close_channel` do IronRDP esquece o canal na hora. Assim o canal só sai
/// quando o cliente responde com o dele, e o que ainda vinha em trânsito chega ao canal.
fn close_event(id: u32) -> ServerEvent {
    let close = SvcMessage::from(DrdynvcServerPdu::Close(ClosePdu::new(id)))
        .with_flags(ChannelFlags::SHOW_PROTOCOL);
    ServerEvent::Dvc(DvcCommand(Box::new(move |_| Ok(vec![close]))))
}

/// O canal AUDIO_INPUT de um pedido: abre o microfone assim que os formatos estão combinados.
struct Channel {
    protocol: RdpeaiServer,
    link: Arc<Link>,
    opened: bool,
}

ironrdp_pdu::ironrdp_core::impl_as_any!(Channel);

impl Channel {
    fn new(link: Arc<Link>, queue: Arc<Queue>) -> Self {
        let backend = Backend {
            formats: vec![pcm_format(1, RATE, 16), pcm_format(2, RATE, 16)],
            queue,
        };
        Self {
            protocol: RdpeaiServer::new(Box::new(backend)),
            link,
            opened: false,
        }
    }
}

impl DvcProcessor for Channel {
    fn channel_name(&self) -> &str {
        ironrdp_rdpeai::CHANNEL_NAME
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        if !self.link.accepted(channel_id) {
            return Ok(Vec::new());
        }
        self.protocol.start(channel_id)
    }

    fn process(&mut self, channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        // Fechando: o que o cliente ainda manda morre aqui.
        if self.link.closing() {
            return Ok(Vec::new());
        }
        let mut messages = self.protocol.process(channel_id, payload)?;
        if !self.opened
            && let Some((index, format)) = choose(self.protocol.negotiated_formats())
        {
            self.opened = true;
            messages.extend(self.protocol.open(FRAMES_PER_PACKET, index, format)?);
        }
        Ok(messages)
    }

    fn close(&mut self, channel_id: u32) {
        self.protocol.close(channel_id);
        self.link.closed();
    }
}

impl DvcServerProcessor for Channel {}

/// Quem grava do microfone.
#[derive(Debug, Clone, Copy)]
pub enum Listener {
    /// O próprio servidor, no modo de teste (`--display pattern`): confere o tom do cliente de teste.
    Test,
    /// Os aplicativos da sessão, pela fonte virtual.
    #[cfg(feature = "capture")]
    Session,
}

/// Microfone de uma conexão autenticada; para quando é descartado.
pub struct Microphone {
    #[cfg(feature = "capture")]
    _source: Option<VirtualSource>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Microphone {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Microphone {
    /// Chamar depois do PAM e antes de avisar o agente: no modo privado, a fonte virtual precisa existir
    /// quando ele aplicar a política de áudio da sessão (§6.11).
    pub async fn start(
        listener: Listener,
        released: watch::Receiver<bool>,
        events: mpsc::UnboundedSender<ServerEvent>,
    ) -> Self {
        let queue = Arc::new(Queue::default());
        let (recording_sender, recording) = watch::channel(false);
        let mut tasks = Vec::new();
        #[cfg(feature = "capture")]
        let mut source = None;
        match listener {
            Listener::Test => tasks.push(tokio::task::spawn_local(exercise(
                Arc::clone(&queue),
                recording_sender,
                released.clone(),
            ))),
            #[cfg(feature = "capture")]
            Listener::Session => {
                match VirtualSource::create(Arc::clone(&queue), recording_sender).await {
                    Ok(created) => source = Some(created),
                    Err(e) => tracing::warn!(
                        error = format!("{e:#}"),
                        "sem a fonte virtual; a conexão segue sem microfone"
                    ),
                }
            }
        }
        tasks.push(tokio::task::spawn_local(control(
            recording, released, queue, events,
        )));
        Self {
            #[cfg(feature = "capture")]
            _source: source,
            tasks,
        }
    }
}

async fn control(
    mut recording: watch::Receiver<bool>,
    mut released: watch::Receiver<bool>,
    queue: Arc<Queue>,
    events: mpsc::UnboundedSender<ServerEvent>,
) {
    // Como o som, só depois da cortina.
    if released.wait_for(|released| *released).await.is_err() {
        return;
    }
    loop {
        if recording.wait_for(|recording| *recording).await.is_err() {
            return;
        }
        let link = Arc::new(Link::new(events.clone()));
        if events
            .send(open_event(Arc::clone(&link), Arc::clone(&queue)))
            .is_err()
        {
            return;
        }
        tracing::info!("gravação na fonte virtual: canal do microfone pedido");
        let ended = recording.wait_for(|recording| !*recording).await.is_err();
        link.close();
        tracing::info!("gravação parou: canal do microfone fechando");
        if ended {
            return;
        }
    }
}

/// Modo de teste: grava desde o começo, como um aplicativo que já gravava na sessão, e confere o tom do
/// cliente quando a cortina libera; para, grava de novo e confere outra vez, o que fecha e reabre o canal.
async fn exercise(
    queue: Arc<Queue>,
    recording: watch::Sender<bool>,
    mut released: watch::Receiver<bool>,
) {
    recording.send_replace(true);
    if released.wait_for(|released| *released).await.is_err() {
        return;
    }
    for round in 1..=2 {
        recording.send_replace(true);
        match listen(&queue).await {
            Some((peak, hz)) if peak > TEST_TONE_PEAK && TEST_TONE_HZ.contains(&hz) => {
                tracing::info!(round, peak, hz, "tom do microfone recebido");
            }
            heard => {
                tracing::warn!(round, ?heard, "microfone do cliente sem o tom");
                return;
            }
        }
        recording.send_replace(false);
        // O fechamento vai, e o resto desta rodada não conta na próxima.
        tokio::time::sleep(Duration::from_millis(200)).await;
        queue.clear();
    }
}

/// Junta meio segundo de som e mede; desiste em 5 s.
async fn listen(queue: &Queue) -> Option<(i16, u32)> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut ticks = tokio::time::interval(Duration::from_millis(20));
    let mut heard = Vec::new();
    while tokio::time::Instant::now() < deadline {
        ticks.tick().await;
        heard.extend(queue.drain());
        if heard.len() >= RATE as usize / 2 {
            return tone(&heard, RATE);
        }
    }
    None
}

/// Pico e frequência, pelos cruzamentos de zero na subida.
pub(crate) fn tone(samples: &[i16], rate: u32) -> Option<(i16, u32)> {
    let peak = samples.iter().map(|sample| sample.saturating_abs()).max()?;
    let rises = samples.windows(2).filter(|w| w[0] < 0 && w[1] >= 0).count() as u64;
    Some((
        peak,
        (rises * u64::from(rate) / samples.len() as u64) as u32,
    ))
}

#[cfg(test)]
mod tests {
    use std::f32::consts::TAU;

    use ironrdp_dvc::DrdynvcServer;
    use ironrdp_dvc::pdu::{
        CapabilitiesResponsePdu, CapsVersion, CreateResponsePdu, CreationStatus, DataFirstPdu,
        DataPdu, DrdynvcClientPdu, DrdynvcDataPdu,
    };
    use ironrdp_pdu::ironrdp_core::{decode, encode_vec};
    use ironrdp_rdpeai::pdu::{
        DataPdu as SoundPdu, FormatChangePdu, FormatsPdu, OpenReplyPdu, RdpeaiPdu, Version,
        VersionPdu,
    };
    use ironrdp_svc::SvcProcessor as _;

    use super::*;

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

    /// O laço da conexão rodando o comando do evento.
    fn run(server: &mut DrdynvcServer, event: ServerEvent) -> Vec<DrdynvcServerPdu> {
        let ServerEvent::Dvc(DvcCommand(command)) = event else {
            panic!("evento inesperado: {event:?}");
        };
        decoded(command(server).expect("comando"))
    }

    fn sound(channel_id: u32, pdu: RdpeaiPdu) -> DrdynvcClientPdu {
        let payload = encode_vec(&pdu).expect("codifica");
        DrdynvcClientPdu::Data(DrdynvcDataPdu::Data(DataPdu::new(channel_id, payload)))
    }

    fn sound_of(pdu: &DrdynvcServerPdu) -> RdpeaiPdu {
        let DrdynvcServerPdu::Data(DrdynvcDataPdu::Data(data)) = pdu else {
            panic!("esperava dado do canal: {pdu:?}");
        };
        decode(data.data()).expect("PDU do AUDIO_INPUT")
    }

    fn created(pdus: &[DrdynvcServerPdu]) -> u32 {
        let [DrdynvcServerPdu::Create(create)] = pdus else {
            panic!("esperava a criação do canal: {pdus:?}");
        };
        assert_eq!(create.channel_name(), "AUDIO_INPUT");
        create.channel_id()
    }

    fn closed(pdus: &[DrdynvcServerPdu]) -> u32 {
        let [DrdynvcServerPdu::Close(close)] = pdus else {
            panic!("esperava o fechamento do canal: {pdus:?}");
        };
        close.channel_id()
    }

    fn accept(server: &mut DrdynvcServer, id: u32) -> Vec<DrdynvcServerPdu> {
        let accepted = CreateResponsePdu::new(id, CreationStatus::OK);
        send(server, DrdynvcClientPdu::Create(accepted))
    }

    fn pcm(samples: &[i16]) -> Vec<u8> {
        samples.iter().flat_map(|s| s.to_le_bytes()).collect()
    }

    fn data_first(
        server: &mut DrdynvcServer,
        id: u32,
        total: u32,
    ) -> ironrdp_pdu::PduResult<Vec<SvcMessage>> {
        let first = DataFirstPdu::new(id, total, vec![0; 1600]);
        let pdu = DrdynvcClientPdu::Data(DrdynvcDataPdu::DataFirst(first));
        server.process(&encode_vec(&pdu).expect("codifica"))
    }

    /// A remontagem do DRDYNVC (ironrdp-dvc vendorizado) guardava o que o cliente mandasse até o tamanho
    /// declarado, de até 4 GiB por canal; acima do teto a conexão cai, e a amostra YUY2 1920×1080 da
    /// câmera, a maior mensagem legítima, ainda passa.
    #[test]
    fn a_fragmented_message_above_the_limit_drops_the_connection() {
        let mut server = drdynvc();
        let (events, _sent) = mpsc::unbounded_channel();
        let link = Arc::new(Link::new(events));
        let id = created(&run(
            &mut server,
            open_event(link, Arc::new(Queue::default())),
        ));
        accept(&mut server, id);
        let yuy2_1080p = 1920 * 1080 * 2;
        assert!(
            data_first(&mut server, id, yuy2_1080p)
                .expect("cabe no teto")
                .is_empty()
        );
        assert!(data_first(&mut server, id, u32::MAX).is_err());
    }

    #[test]
    fn the_channel_opens_the_microphone_and_closes_without_dropping_the_connection() {
        let mut server = drdynvc();
        let (events, mut sent) = mpsc::unbounded_channel();
        let queue = Arc::new(Queue::default());
        let link = Arc::new(Link::new(events));
        let id = created(&run(
            &mut server,
            open_event(Arc::clone(&link), Arc::clone(&queue)),
        ));

        let replies = accept(&mut server, id);
        assert!(matches!(sound_of(&replies[0]), RdpeaiPdu::Version(_)));
        let version = RdpeaiPdu::Version(VersionPdu::new(Version::V2));
        let replies = send(&mut server, sound(id, version));
        let RdpeaiPdu::Formats(offered) = sound_of(&replies[0]) else {
            panic!("esperava os formatos: {replies:?}");
        };
        assert_eq!(
            offered.formats,
            [pcm_format(1, RATE, 16), pcm_format(2, RATE, 16)]
        );

        // Estéreo primeiro na resposta do cliente: o servidor abre em mono mesmo assim.
        let accepted = vec![pcm_format(2, RATE, 16), pcm_format(1, RATE, 16)];
        let formats = RdpeaiPdu::Formats(FormatsPdu::client(accepted));
        let replies = send(&mut server, sound(id, formats));
        let RdpeaiPdu::Open(open) = sound_of(&replies[0]) else {
            panic!("esperava a abertura: {replies:?}");
        };
        assert_eq!((open.frames_per_packet, open.initial_format), (882, 1));
        assert_eq!(open.capture_format, pcm_format(1, RATE, 16));
        let confirm = RdpeaiPdu::FormatChange(FormatChangePdu::new(1));
        assert!(send(&mut server, sound(id, confirm)).is_empty());
        let opened = RdpeaiPdu::OpenReply(OpenReplyPdu::ok());
        assert!(send(&mut server, sound(id, opened)).is_empty());
        let data = RdpeaiPdu::Data(SoundPdu::new(pcm(&[100, -200, 300])));
        assert!(send(&mut server, sound(id, data.clone())).is_empty());
        assert_eq!(queue.drain(), [100, -200, 300]);

        // Parou de gravar: o DYNVC_CLOSE vai, e o pacote ainda em trânsito morre no canal, sem erro.
        link.close();
        let close = sent.try_recv().expect("evento do fechamento");
        assert_eq!(closed(&run(&mut server, close)), id);
        assert!(send(&mut server, sound(id, data.clone())).is_empty());
        assert!(queue.drain().is_empty());
        // A resposta do cliente tira o canal.
        assert!(send(&mut server, DrdynvcClientPdu::Close(ClosePdu::new(id))).is_empty());
        assert!(matches!(*link.lock(), State::Closed));
        // O FreeRDP responde antes de parar a captura, e o que ainda vem é descartado.
        assert!(send(&mut server, sound(id, data)).is_empty());
    }

    #[test]
    fn closing_before_the_client_accepts_waits_for_the_accept() {
        let mut server = drdynvc();
        let (events, mut sent) = mpsc::unbounded_channel();
        let link = Arc::new(Link::new(events));
        let id = created(&run(
            &mut server,
            open_event(Arc::clone(&link), Arc::default()),
        ));
        link.close();
        assert!(
            sent.try_recv().is_err(),
            "sem aceite, o canal não tem o que fechar"
        );
        assert!(
            accept(&mut server, id).is_empty(),
            "o aceite não começa o protocolo"
        );
        let close = sent.try_recv().expect("evento do fechamento");
        assert_eq!(closed(&run(&mut server, close)), id);
    }

    #[test]
    fn client_without_microphone_declines_quietly() {
        let mut server = drdynvc();
        let (events, mut sent) = mpsc::unbounded_channel();
        let link = Arc::new(Link::new(events));
        let id = created(&run(
            &mut server,
            open_event(Arc::clone(&link), Arc::default()),
        ));
        let declined = CreateResponsePdu::new(id, CreationStatus::NO_LISTENER);
        assert!(send(&mut server, DrdynvcClientPdu::Create(declined)).is_empty());
        link.close();
        assert!(sent.try_recv().is_err());
    }

    #[test]
    fn stereo_is_mixed_to_mono() {
        let stereo = pcm(&[1000, 3000, -2, -4, i16::MIN, i16::MIN]);
        let mixed: Vec<i16> = mono(&pcm_format(2, RATE, 16), &stereo).collect();
        assert_eq!(mixed, [2000, -3, i16::MIN]);
        let samples: Vec<i16> = mono(&pcm_format(1, RATE, 16), &pcm(&[5, -6])).collect();
        assert_eq!(samples, [5, -6]);
    }

    #[test]
    fn mono_is_chosen_whenever_the_client_accepts_it() {
        let (stereo, single) = (pcm_format(2, RATE, 16), pcm_format(1, RATE, 16));
        assert_eq!(choose(&[stereo.clone(), single.clone()]), Some((1, single)));
        assert_eq!(choose(std::slice::from_ref(&stereo)), Some((0, stereo)));
        assert_eq!(choose(&[]), None);
    }

    #[test]
    fn the_queue_keeps_only_the_newest_100_ms() {
        let queue = Queue::default();
        queue.push((0..5000).map(|i| i as i16));
        let kept = queue.drain();
        assert_eq!(kept.len(), QUEUE_MAX);
        assert_eq!(kept.last(), Some(&4999));
    }

    #[cfg(feature = "capture")]
    #[test]
    fn the_source_waits_to_refill_instead_of_stuttering() {
        let queue = Queue::default();
        queue.push([1, 2, 3]);
        let mut out = [0xff; 8];
        queue.take(&mut out);
        assert_eq!(out, [1, 0, 2, 0, 3, 0, 0, 0]);
        queue.push(std::iter::repeat_n(7, QUEUE_START - 1));
        let mut out = [0xff; 4];
        queue.take(&mut out);
        assert_eq!(out, [0; 4], "ainda juntando");
        queue.push([7]);
        queue.take(&mut out);
        assert_eq!(out, [7, 0, 7, 0]);
    }

    #[test]
    fn tone_is_measured_by_peak_and_zero_crossings() {
        let step = TAU * 1000.0 / RATE as f32;
        let samples: Vec<i16> = (0..RATE / 2)
            .map(|i| ((i as f32 * step).sin() * 16384.0) as i16)
            .collect();
        let (peak, hz) = tone(&samples, RATE).expect("tom");
        assert!(peak > 16_000, "pico {peak}");
        assert!(TEST_TONE_HZ.contains(&hz), "{hz} Hz");
        assert_eq!(tone(&[0; 100], RATE), Some((0, 0)));
    }

    #[tokio::test(start_paused = true)]
    async fn the_channel_is_requested_after_the_screen_and_once_per_recording() {
        let (released_tx, released) = watch::channel(false);
        let (recording_tx, recording) = watch::channel(true);
        let (events, mut sent) = mpsc::unbounded_channel();
        let task = tokio::spawn(control(recording, released, Arc::default(), events));
        let pause = || tokio::time::sleep(Duration::from_millis(10));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(sent.try_recv().is_err(), "microfone antes da tela");
        released_tx.send_replace(true);
        pause().await;
        assert!(matches!(sent.try_recv(), Ok(ServerEvent::Dvc(_))));
        assert!(sent.try_recv().is_err());
        recording_tx.send_replace(false);
        pause().await;
        assert!(
            sent.try_recv().is_err(),
            "fechar antes do aceite não manda nada"
        );
        recording_tx.send_replace(true);
        pause().await;
        assert!(
            matches!(sent.try_recv(), Ok(ServerEvent::Dvc(_))),
            "gravação nova, canal novo"
        );
        task.abort();
    }
}
