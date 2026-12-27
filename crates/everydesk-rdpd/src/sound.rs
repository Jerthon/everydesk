//! Som da sessão pelo RDPSND (SPEC §6.18, T-188), em PCM de 16 bits estéreo. Sai junto com a tela:
//! depois do PAM no modo compartilhado, depois da cortina no privado.

use std::f32::consts::TAU;
use std::time::Duration;

use ironrdp_rdpsnd::pdu::{AudioFormat, WaveFormat};
use ironrdp_rdpsnd::server::{NegotiatedFormat, RdpsndError};
use ironrdp_server::{
    RdpsndServerHandler, RdpsndServerMessage, ServerEvent, ServerEventSender, SoundServerFactory,
};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

#[cfg(feature = "capture")]
use crate::config::Mode;
#[cfg(feature = "capture")]
use crate::sink::{Recorder, VirtualSink};

/// Em ordem de preferência: 48 kHz é a taxa do PipeWire, sem reamostragem; 44,1 kHz fica para o
/// cliente que não aceita a outra.
const RATES: [u32; 2] = [48_000, 44_100];
const CHANNELS: u16 = 2;
/// Estéreo de 16 bits.
const FRAME_BYTES: u16 = 4;
/// O IronRDP só despacha as 4 ondas mais novas de cada rodada do laço da conexão: ondas menores se
/// perderiam numa pausa curta dele.
pub const WAVE_MS: u32 = 20;
const TONE_HZ: f32 = 440.0;
/// -20 dBFS.
const TONE_AMPLITUDE: f32 = 3277.0;

/// Taxa negociada com o cliente; `None` até o canal ficar pronto.
pub type Rate = watch::Receiver<Option<u32>>;

pub fn negotiation() -> (Factory, Rate) {
    let (sender, rate) = watch::channel(None);
    (Factory(sender), rate)
}

pub struct Factory(watch::Sender<Option<u32>>);

impl ServerEventSender for Factory {
    /// As ondas vão pelo `event_sender()` do servidor, que é este mesmo canal.
    fn set_sender(&mut self, _: mpsc::UnboundedSender<ServerEvent>) {}
}

impl SoundServerFactory for Factory {
    fn build_backend(&self) -> Box<dyn RdpsndServerHandler> {
        Box::new(Handler {
            formats: RATES.map(pcm).into(),
            rate: self.0.clone(),
        })
    }
}

fn pcm(rate: u32) -> AudioFormat {
    AudioFormat {
        format: WaveFormat::PCM,
        n_channels: CHANNELS,
        n_samples_per_sec: rate,
        n_avg_bytes_per_sec: rate * u32::from(FRAME_BYTES),
        n_block_align: FRAME_BYTES,
        bits_per_sample: 16,
        data: None,
    }
}

/// Chamado pelo IronRDP com a trava do servidor: só publica a taxa.
#[derive(Debug)]
struct Handler {
    formats: Vec<AudioFormat>,
    rate: watch::Sender<Option<u32>>,
}

impl RdpsndServerHandler for Handler {
    fn get_formats(&self) -> &[AudioFormat] {
        &self.formats
    }

    fn choose_format<'a>(
        &mut self,
        common: &'a [NegotiatedFormat],
    ) -> Option<&'a NegotiatedFormat> {
        common.first()
    }

    fn start(&mut self, format: &NegotiatedFormat) -> Result<(), Box<dyn RdpsndError>> {
        self.rate
            .send_replace(Some(format.format().n_samples_per_sec));
        Ok(())
    }

    fn stop(&mut self) {
        self.rate.send_replace(None);
    }
}

/// Corta o PCM em ondas de `WAVE_MS` e manda ao servidor as que não são silêncio digital: sessão
/// quieta não gasta rede.
pub struct Waves {
    rate: u32,
    wave_bytes: usize,
    pending: Vec<u8>,
    /// Quadros de som desde o começo, enviados ou não: dão o carimbo de tempo de cada onda.
    frames: u64,
    events: mpsc::UnboundedSender<ServerEvent>,
}

impl Waves {
    pub fn new(rate: u32, events: mpsc::UnboundedSender<ServerEvent>) -> Self {
        let wave_bytes = (rate * WAVE_MS / 1000) as usize * usize::from(FRAME_BYTES);
        Self {
            rate,
            wave_bytes,
            pending: Vec::with_capacity(wave_bytes * 2),
            frames: 0,
            events,
        }
    }

    /// `false` com a conexão encerrada.
    pub fn push(&mut self, pcm: &[u8]) -> bool {
        self.pending.extend_from_slice(pcm);
        let mut start = 0;
        while self.pending.len() - start >= self.wave_bytes {
            let wave = &self.pending[start..start + self.wave_bytes];
            start += self.wave_bytes;
            // O carimbo do RDPSND tem 32 bits e dá a volta.
            let timestamp = (self.frames * 1000 / u64::from(self.rate)) as u32;
            self.frames += (self.wave_bytes / usize::from(FRAME_BYTES)) as u64;
            if wave.iter().all(|&byte| byte == 0) {
                continue;
            }
            let wave = RdpsndServerMessage::Wave(wave.to_vec(), timestamp);
            if self.events.send(ServerEvent::Rdpsnd(wave)).is_err() {
                return false;
            }
        }
        self.pending.drain(..start);
        true
    }
}

/// De onde vem o som das conexões.
#[derive(Debug, Clone, Copy)]
pub enum Source {
    /// Tom de teste no lugar da sessão (`--display pattern`).
    Tone,
    /// O que a sessão toca, pelo PipeWire.
    #[cfg(feature = "capture")]
    Session(Mode),
}

/// O que uma conexão grava, já resolvido.
enum Feed {
    Tone,
    /// `Some`: o sink virtual do modo privado; `None`: o sink padrão da sessão.
    #[cfg(feature = "capture")]
    Session(Option<u32>),
}

/// Som de uma conexão autenticada; para quando é descartado.
pub struct Speaker {
    #[cfg(feature = "capture")]
    _sink: Option<VirtualSink>,
    task: Option<JoinHandle<()>>,
}

impl Drop for Speaker {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl Speaker {
    /// Chamar depois do PAM e antes de avisar o agente: no modo privado, o sink virtual precisa existir
    /// quando ele aplicar a política de áudio da sessão (§6.11).
    pub async fn start(
        source: Source,
        released: watch::Receiver<bool>,
        rate: Rate,
        events: mpsc::UnboundedSender<ServerEvent>,
    ) -> Self {
        #[cfg(feature = "capture")]
        let mut sink = None;
        let feed = match source {
            Source::Tone => Some(Feed::Tone),
            #[cfg(feature = "capture")]
            Source::Session(Mode::Shared) => Some(Feed::Session(None)),
            #[cfg(feature = "capture")]
            Source::Session(Mode::Private) => match VirtualSink::create().await {
                Ok(created) => {
                    let id = created.id();
                    sink = Some(created);
                    Some(Feed::Session(Some(id)))
                }
                Err(e) => {
                    tracing::warn!(
                        error = format!("{e:#}"),
                        "sem o sink virtual; a conexão segue sem som"
                    );
                    None
                }
            },
        };
        Self {
            #[cfg(feature = "capture")]
            _sink: sink,
            task: feed.map(|feed| tokio::task::spawn_local(play(feed, released, rate, events))),
        }
    }
}

async fn play(
    feed: Feed,
    mut released: watch::Receiver<bool>,
    mut rate: Rate,
    events: mpsc::UnboundedSender<ServerEvent>,
) {
    // O IronRDP só negocia o canal depois de liberar a tela, mas isto não conta com essa ordem.
    if released.wait_for(|released| *released).await.is_err() {
        return;
    }
    let Ok(Some(rate)) = rate.wait_for(Option::is_some).await.map(|rate| *rate) else {
        return;
    };
    let waves = Waves::new(rate, events);
    match feed {
        Feed::Tone => {
            tracing::info!(rate, "tom de teste no canal de som");
            tone(waves, rate).await;
        }
        #[cfg(feature = "capture")]
        Feed::Session(target) => match Recorder::start(target, rate, waves).await {
            Ok(recorder) => {
                tracing::info!(
                    rate,
                    private = target.is_some(),
                    "som da sessão no canal de som"
                );
                // A gravação dura até a conexão descartar esta tarefa.
                std::future::pending::<()>().await;
                drop(recorder);
            }
            Err(e) => {
                tracing::warn!(
                    error = format!("{e:#}"),
                    "sem gravação do som da sessão; a conexão segue sem som"
                );
            }
        },
    }
}

/// No ritmo do relógio, como o som de uma sessão.
async fn tone(mut waves: Waves, rate: u32) {
    let mut ticks = tokio::time::interval(Duration::from_millis(u64::from(WAVE_MS)));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let frames = rate * WAVE_MS / 1000;
    let step = TAU * TONE_HZ / rate as f32;
    let mut phase = 0.0_f32;
    let mut pcm = Vec::with_capacity(frames as usize * usize::from(FRAME_BYTES));
    loop {
        ticks.tick().await;
        pcm.clear();
        for _ in 0..frames {
            let sample = (phase.sin() * TONE_AMPLITUDE) as i16;
            phase = (phase + step) % TAU;
            for _ in 0..CHANNELS {
                pcm.extend_from_slice(&sample.to_le_bytes());
            }
        }
        if !waves.push(&pcm) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waves(rate: u32) -> (Waves, mpsc::UnboundedReceiver<ServerEvent>) {
        let (events, received) = mpsc::unbounded_channel();
        (Waves::new(rate, events), received)
    }

    fn sent(received: &mut mpsc::UnboundedReceiver<ServerEvent>) -> Vec<(usize, u32)> {
        let mut out = Vec::new();
        while let Ok(event) = received.try_recv() {
            match event {
                ServerEvent::Rdpsnd(RdpsndServerMessage::Wave(data, timestamp)) => {
                    out.push((data.len(), timestamp));
                }
                other => panic!("evento inesperado: {other:?}"),
            }
        }
        out
    }

    #[test]
    fn pcm_is_cut_in_20_ms_waves_whatever_the_buffer_size() {
        let (mut waves, mut received) = waves(48_000);
        // 1024 quadros por vez, o quantum mais comum do PipeWire.
        for _ in 0..3 {
            assert!(waves.push(&[1; 1024 * 4]));
        }
        assert_eq!(sent(&mut received), [(3840, 0), (3840, 20), (3840, 40)]);
        // Sobram 192 quadros, que completam a próxima onda.
        assert!(waves.push(&[1; 768 * 4]));
        assert_eq!(sent(&mut received), [(3840, 60)]);
    }

    #[test]
    fn digital_silence_is_not_sent_but_keeps_the_clock() {
        let (mut waves, mut received) = waves(44_100);
        assert!(waves.push(&[0; 882 * 4 * 2]));
        assert!(sent(&mut received).is_empty());
        let mut quiet = vec![0; 882 * 4];
        quiet[100] = 1;
        assert!(waves.push(&quiet));
        assert_eq!(sent(&mut received), [(3528, 40)]);
    }

    #[test]
    fn closed_connection_stops_the_waves() {
        let (mut waves, received) = waves(48_000);
        drop(received);
        assert!(!waves.push(&[1; 3840]));
    }

    #[test]
    fn formats_are_pcm_stereo_in_order_of_preference() {
        let formats = RATES.map(pcm);
        assert_eq!(formats[0].n_samples_per_sec, 48_000);
        assert_eq!(formats[1].n_samples_per_sec, 44_100);
        for format in &formats {
            assert_eq!(format.format, WaveFormat::PCM);
            assert_eq!((format.n_channels, format.bits_per_sample), (2, 16));
            assert_eq!(
                format.n_avg_bytes_per_sec,
                format.n_samples_per_sec * u32::from(format.n_block_align)
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_plays_before_the_screen_is_released() {
        let (released_tx, released) = watch::channel(false);
        let (rate_tx, rate) = watch::channel(None);
        let (events, mut received) = mpsc::unbounded_channel();
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async move {
                let speaker = Speaker::start(Source::Tone, released, rate, events).await;
                rate_tx.send_replace(Some(48_000));
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert!(sent(&mut received).is_empty(), "som antes da tela");
                released_tx.send_replace(true);
                tokio::time::sleep(Duration::from_millis(100)).await;
                let waves = sent(&mut received);
                assert!(!waves.is_empty());
                assert!(waves.iter().all(|&(len, _)| len == 3840));
                drop(speaker);
                tokio::time::sleep(Duration::from_millis(100)).await;
                sent(&mut received);
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert!(sent(&mut received).is_empty(), "som depois do fim");
            })
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_plays_before_the_format_is_negotiated() {
        let (_released_tx, released) = watch::channel(true);
        let (_rate_tx, rate) = watch::channel(None);
        let (events, mut received) = mpsc::unbounded_channel();
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async move {
                let _speaker = Speaker::start(Source::Tone, released, rate, events).await;
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert!(sent(&mut received).is_empty());
            })
            .await;
    }
}
