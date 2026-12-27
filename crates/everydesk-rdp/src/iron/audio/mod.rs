//! Som do host (RDPSND) e microfone deste aparelho (AUDIO_INPUT) no motor IronRDP (T-271). O protocolo é
//! das bibliotecas do IronRDP; aqui ficam a fila contra a oscilação da rede, o mudo e o aparelho, que por
//! ora só o Android tem.

#[cfg_attr(target_os = "android", path = "aaudio.rs")]
#[cfg_attr(
    all(not(target_os = "android"), feature = "testing"),
    path = "test_device.rs"
)]
#[cfg_attr(not(any(target_os = "android", feature = "testing")), path = "none.rs")]
mod device;
mod microphone;
mod sound;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

use ironrdp_rdpsnd::client::Rdpsnd;
use ironrdp_rdpsnd::pdu::{AudioFormat, WaveFormat};
use ironrdp_rdpsnd::playout::frames_in;

use crate::EngineCallbacks;

pub(super) use device::AVAILABLE;
pub(super) use microphone::{Packet, QUEUED_PACKETS, microphone};

/// Aparelho que não abriu (ocupado por uma ligação, por exemplo) é tentado de novo depois disto.
const RETRY: Duration = Duration::from_secs(1);

/// O que a sessão muda no som e no microfone enquanto eles correm nas threads deles.
#[derive(Debug, Clone)]
pub(super) struct Controls {
    mic_enabled: Arc<AtomicBool>,
    volume: Arc<AtomicU8>,
}

impl Default for Controls {
    fn default() -> Self {
        Self {
            mic_enabled: Arc::new(AtomicBool::new(true)),
            volume: Arc::new(AtomicU8::new(100)),
        }
    }
}

impl Controls {
    pub(super) fn set_mic_enabled(&self, enabled: bool) {
        self.mic_enabled.store(enabled, Ordering::Release);
    }

    pub(super) fn set_volume(&self, percent: u8) {
        self.volume.store(percent.min(100), Ordering::Release);
    }
}

pub(super) fn sound(cb: Arc<dyn EngineCallbacks>, controls: &Controls) -> Rdpsnd {
    Rdpsnd::new(Box::new(sound::Sound::new(
        cb,
        Arc::clone(&controls.volume),
    )))
}

/// PCM de 16 bits, o único formato que este motor toca e grava.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pcm {
    rate: u32,
    channels: u16,
}

impl Pcm {
    /// `None` para o que não é PCM de 16 bits ou passa do que todo aparelho aceita.
    fn from_format(format: &AudioFormat) -> Option<Self> {
        let supported = format.format == WaveFormat::PCM
            && format.bits_per_sample == 16
            && matches!(format.n_channels, 1 | 2)
            && (8_000..=48_000).contains(&format.n_samples_per_sec);
        supported.then_some(Self {
            rate: format.n_samples_per_sec,
            channels: format.n_channels,
        })
    }

    fn channels(self) -> usize {
        usize::from(self.channels)
    }

    /// Amostras de todos os canais em `duration`.
    fn samples_in(self, duration: Duration) -> usize {
        frames_in(duration, self.rate) * self.channels()
    }
}

/// Os formatos que o host ofereceu e este motor aceita, na ordem do host.
fn supported(offered: &[AudioFormat]) -> Vec<AudioFormat> {
    offered
        .iter()
        .filter(|format| Pcm::from_format(format).is_some())
        .cloned()
        .collect()
}
