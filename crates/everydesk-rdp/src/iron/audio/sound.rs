//! Som do host neste aparelho. As ondas chegam em rajadas, pela mesma conexão da tela; uma thread as entrega
//! ao alto-falante no ritmo dele, com uma folga que cobre a oscilação da rede.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ironrdp_rdpsnd::client::RdpsndClientHandler;
use ironrdp_rdpsnd::pdu::{AudioFormat, PitchPdu, VolumePdu};
use ironrdp_rdpsnd::playout::{Period, PlayoutController, stretch};

use super::{Pcm, RETRY, device, supported};
use crate::{ChannelId, ChannelState, EngineCallbacks};

/// Som guardado à frente do alto-falante.
const TARGET: Duration = Duration::from_millis(120);
/// Com mais que isto na fila, o mais antigo sai: o que juntou com o aparelho abrindo ou com a rede parada não
/// vira atraso pelo resto da sessão.
const QUEUE_MAX: Duration = Duration::from_millis(400);
/// O host não manda silêncio: sem ondas por este tempo, o alto-falante fecha e o foco do áudio volta para os
/// outros aplicativos.
const IDLE: Duration = Duration::from_secs(3);
/// O que vai de cada vez ao alto-falante.
const PERIOD: Duration = Duration::from_millis(20);

pub(super) struct Sound {
    shared: Arc<Shared>,
    cb: Arc<dyn EngineCallbacks>,
}

#[derive(Default)]
struct Shared {
    queue: Mutex<Queue>,
    changed: Condvar,
}

#[derive(Default)]
struct Queue {
    /// `None` até o host mandar a primeira onda e depois de ele fechar o canal.
    format: Option<Pcm>,
    samples: VecDeque<i16>,
    ended: bool,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, format: Pcm, pcm: &[u8]) {
        let mut queue = self.lock();
        if queue.format != Some(format) {
            queue.format = Some(format);
            queue.samples.clear();
        }
        let samples = pcm.as_chunks::<2>().0;
        let whole_frames = samples.len() - samples.len() % format.channels();
        queue.samples.extend(
            samples[..whole_frames]
                .iter()
                .map(|&sample| i16::from_le_bytes(sample)),
        );
        let excess = queue
            .samples
            .len()
            .saturating_sub(format.samples_in(QUEUE_MAX));
        queue.samples.drain(..excess);
        self.changed.notify_one();
    }

    /// Espera haver som; `None` com a sessão encerrada.
    fn wait_for_sound(&self) -> Option<Pcm> {
        let queue = self
            .changed
            .wait_while(self.lock(), |queue| {
                !queue.ended && queue.samples.is_empty()
            })
            .unwrap_or_else(PoisonError::into_inner);
        if queue.ended { None } else { queue.format }
    }

    fn is_quiet(&self) -> bool {
        self.lock().samples.is_empty()
    }
}

impl fmt::Debug for Sound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sound").finish_non_exhaustive()
    }
}

impl Sound {
    pub(super) fn new(cb: Arc<dyn EngineCallbacks>, volume: Arc<AtomicU8>) -> Self {
        let shared = Arc::new(Shared::default());
        let thread = std::thread::Builder::new()
            .name("everydesk-som".to_owned())
            .spawn({
                let shared = Arc::clone(&shared);
                let cb = Arc::clone(&cb);
                move || run(&shared, cb.as_ref(), &volume)
            });
        if let Err(error) = thread {
            tracing::warn!(%error, "sem thread para o som do host");
        }
        Self { shared, cb }
    }
}

impl Drop for Sound {
    fn drop(&mut self) {
        self.shared.lock().ended = true;
        self.shared.changed.notify_one();
    }
}

impl RdpsndClientHandler for Sound {
    /// A escolha é sobre a lista do host, em `choose_formats`.
    fn get_formats(&self) -> &[AudioFormat] {
        &[]
    }

    fn choose_formats(&self, offered: &[AudioFormat]) -> Vec<AudioFormat> {
        let formats = supported(offered);
        let state = if formats.is_empty() {
            ChannelState::Failed {
                detail: "o host não oferece som em PCM de 16 bits".to_owned(),
            }
        } else {
            ChannelState::Negotiated
        };
        self.cb.on_channel_state(ChannelId::Rdpsnd, state);
        formats
    }

    fn wave(&mut self, format: &AudioFormat, _timestamp: u32, data: Cow<'_, [u8]>) {
        // O host só usa os formatos devolvidos por `choose_formats`.
        if let Some(format) = Pcm::from_format(format) {
            self.shared.push(format, &data);
        }
    }

    fn playback_latency(&self) -> Duration {
        let queue = self.shared.lock();
        let Some(format) = queue.format else {
            return Duration::ZERO;
        };
        let frames = queue.samples.len() / format.channels();
        Duration::from_secs_f64(frames as f64 / f64::from(format.rate))
    }

    /// O volume do host já vem aplicado nas ondas: este motor não anuncia o controle remoto dele.
    fn set_volume(&mut self, _volume: VolumePdu) {}

    fn set_pitch(&mut self, _pitch: PitchPdu) {}

    fn close(&mut self) {
        let mut queue = self.shared.lock();
        queue.format = None;
        queue.samples.clear();
    }
}

fn run(shared: &Shared, cb: &dyn EngineCallbacks, volume: &AtomicU8) {
    let mut playing = false;
    let mut failed = false;
    loop {
        if playing && shared.is_quiet() {
            playing = false;
            cb.on_sound(false);
        }
        let Some(format) = shared.wait_for_sound() else {
            return;
        };
        if !playing {
            playing = true;
            cb.on_sound(true);
        }
        match device::Output::open(format) {
            Ok(mut output) => {
                tracing::debug!(?format, "alto-falante aberto");
                if std::mem::take(&mut failed) {
                    cb.on_channel_state(ChannelId::Rdpsnd, ChannelState::Negotiated);
                }
                let opened = Instant::now();
                // Fone desligado, por exemplo: o aparelho perdido fecha com o `play`, e a volta do laço abre o que
                // ficou.
                if let Err(error) = play(shared, format, volume, move |pcm| output.write(pcm)) {
                    tracing::warn!(error, "alto-falante perdido");
                    // O que abre e falha em seguida não vira um abre e fecha sem parar.
                    if opened.elapsed() < RETRY {
                        std::thread::sleep(RETRY);
                    }
                }
            }
            Err(detail) => {
                tracing::warn!(detail, "sem alto-falante");
                if !std::mem::replace(&mut failed, true) {
                    cb.on_channel_state(ChannelId::Rdpsnd, ChannelState::Failed { detail });
                }
                std::thread::sleep(RETRY);
            }
        }
    }
}

/// Toca até o som acabar, o formato mudar ou a sessão encerrar.
fn play(
    shared: &Shared,
    format: Pcm,
    volume: &AtomicU8,
    mut write: impl FnMut(&[i16]) -> Result<(), String>,
) -> Result<(), String> {
    let channels = format.channels();
    let mut control = PlayoutController::new(format.rate, TARGET);
    let mut pcm = vec![0; format.samples_in(PERIOD)];
    let frames = pcm.len() / channels;
    let mut taken = Vec::with_capacity(pcm.len() * 2);
    let mut quiet = Duration::ZERO;
    while quiet < IDLE {
        let period = {
            let mut queue = shared.lock();
            if queue.ended || queue.format != Some(format) {
                return Ok(());
            }
            quiet = if queue.samples.is_empty() {
                quiet + PERIOD
            } else {
                Duration::ZERO
            };
            let period = control.next_period(queue.samples.len() / channels, frames);
            let (skip, consume) = match period {
                Period::Silence => (0, 0),
                Period::Play { skip, consume } => (skip, consume),
                Period::Underrun { consume } => (0, consume),
            };
            queue.samples.drain(..skip * channels);
            taken.clear();
            taken.extend(queue.samples.drain(..consume * channels));
            period
        };
        if let Period::Underrun { .. } = period {
            // O resto do som, sem esticar, e silêncio até a fila encher de novo.
            pcm[..taken.len()].copy_from_slice(&taken);
            pcm[taken.len()..].fill(0);
        } else {
            stretch(&taken, channels, &mut pcm);
        }
        let percent = i32::from(volume.load(Ordering::Acquire));
        if percent < 100 {
            for sample in &mut pcm {
                *sample = (i32::from(*sample) * percent / 100) as i16;
            }
        }
        write(&pcm)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const STEREO: Pcm = Pcm {
        rate: 48_000,
        channels: 2,
    };

    /// Onda de 20 ms, como a do servidor próprio, toda no valor `level`.
    fn wave(level: i16) -> Vec<u8> {
        level.to_le_bytes().repeat(STEREO.samples_in(PERIOD))
    }

    #[test]
    fn a_stalled_network_leaves_only_the_newest_sound() {
        let shared = Shared::default();
        for level in 0..30 {
            shared.push(STEREO, &wave(level));
        }
        let queue = shared.lock();
        assert_eq!(queue.samples.len(), STEREO.samples_in(QUEUE_MAX));
        assert_eq!(
            (queue.samples.front(), queue.samples.back()),
            (Some(&10), Some(&29))
        );
    }

    /// Rajadas de 100 ms saem inteiras e sem falha no meio, no volume pedido; depois do fim, o alto-falante
    /// espera um pouco em silêncio e fecha.
    #[test]
    fn bursts_play_without_gaps_and_the_speaker_closes_when_idle() {
        let shared = Shared::default();
        let burst = || (0..5).for_each(|_| shared.push(STEREO, &wave(1000)));
        burst();
        let mut bursts = 1;
        let mut heard = Vec::new();
        play(&shared, STEREO, &AtomicU8::new(20), |pcm| {
            heard.extend_from_slice(pcm);
            if bursts < 20 && heard.len() % STEREO.samples_in(5 * PERIOD) == 0 {
                burst();
                bursts += 1;
            }
            Ok(())
        })
        .unwrap();

        let first = heard.iter().position(|&sample| sample != 0).unwrap();
        let last = heard.iter().rposition(|&sample| sample != 0).unwrap();
        assert!(
            heard[first..=last].iter().all(|&sample| sample == 200),
            "falha no meio do som"
        );
        assert!(first >= STEREO.samples_in(TARGET - 2 * PERIOD), "{first}");
        let sent = STEREO.samples_in(20 * 5 * PERIOD);
        assert!((last - first).abs_diff(sent) < sent / 50, "{first}..{last}");
        assert!(heard.len() - last >= STEREO.samples_in(IDLE));
    }

    #[test]
    fn a_new_format_or_the_end_of_the_session_stops_the_speaker() {
        let mono = Pcm {
            rate: 44_100,
            channels: 1,
        };
        let shared = Shared::default();
        shared.push(STEREO, &wave(1));
        let mut periods = 0;
        play(&shared, STEREO, &AtomicU8::new(100), |_| {
            periods += 1;
            shared.push(mono, &[7, 0]);
            Ok(())
        })
        .unwrap();
        assert_eq!(periods, 1);
        assert_eq!(shared.wait_for_sound(), Some(mono));
        assert_eq!(shared.lock().samples, [7], "sobrou som do formato anterior");
        shared.lock().ended = true;
        assert_eq!(shared.wait_for_sound(), None);
    }

    #[test]
    fn a_lost_speaker_is_reported_to_open_another() {
        let shared = Shared::default();
        shared.push(STEREO, &wave(1));
        let lost = play(&shared, STEREO, &AtomicU8::new(100), |_| {
            Err("sumiu".to_owned())
        });
        assert_eq!(lost, Err("sumiu".to_owned()));
    }
}
