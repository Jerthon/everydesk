//! Microfone deste aparelho no host. O host abre o canal só enquanto um programa dele grava, e o microfone só
//! fica aberto nesse meio-tempo; no mudo ele fecha e o host recebe silêncio, sem o programa perder o
//! dispositivo.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ironrdp_pdu::pdu_other_err;
use ironrdp_rdpeai::client::{AudioPacketSink, RdpeaiCaptureHandler, RdpeaiClient};
use ironrdp_rdpeai::pdu::{MAX_DATA_PACKET_SIZE, OpenReplyPdu};
use ironrdp_rdpsnd::pdu::AudioFormat;
use ironrdp_svc::SvcMessage;
use tokio::sync::mpsc;

use super::{Controls, Pcm, RETRY, device, supported};
use crate::{ChannelId, ChannelState, EngineCallbacks};

/// Mensagens do microfone e o canal dinâmico de onde saíram.
pub(in crate::iron) type Packet = (u32, Vec<SvcMessage>);

/// 200 ms nos pacotes de 20 ms do servidor próprio: com a rede parada, o som novo cai em vez de chegar atrasado.
pub(in crate::iron) const QUEUED_PACKETS: usize = 10;

pub(in crate::iron) fn microphone(
    cb: Arc<dyn EngineCallbacks>,
    controls: &Controls,
    packets: mpsc::Sender<Packet>,
) -> RdpeaiClient {
    let handler = Microphone {
        cb,
        enabled: Arc::clone(&controls.mic_enabled),
        capture: None,
    };
    let uplink = move |channel_id, messages| {
        packets
            .try_send((channel_id, messages))
            .map_err(|_| pdu_other_err!("fila do microfone cheia"))
    };
    RdpeaiClient::new(Box::new(handler), Box::new(uplink))
}

struct Microphone {
    cb: Arc<dyn EngineCallbacks>,
    enabled: Arc<AtomicBool>,
    capture: Option<Capture>,
}

/// Uma gravação em curso; para quando é descartada.
struct Capture {
    format: AudioFormat,
    stopped: Arc<AtomicBool>,
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
    }
}

impl RdpeaiCaptureHandler for Microphone {
    /// A escolha é sobre a lista do host, em `choose_formats`.
    fn supported_formats(&self) -> &[AudioFormat] {
        &[]
    }

    fn choose_formats(&self, offered: &[AudioFormat]) -> Vec<AudioFormat> {
        supported(offered)
    }

    /// O microfone abre na thread dele, para não parar a tela; se falhar, o estado do canal conta, e o host
    /// recebe silêncio até uma nova tentativa dar certo.
    fn open(
        &mut self,
        _capture: &AudioFormat,
        encode: &AudioFormat,
        packet_size: usize,
        sink: AudioPacketSink,
    ) -> i32 {
        self.capture = None;
        let Some(pcm) = Pcm::from_format(encode) else {
            return OpenReplyPdu::E_FAIL;
        };
        let frames = packet_size / (2 * pcm.channels());
        if frames == 0 || packet_size > MAX_DATA_PACKET_SIZE {
            return OpenReplyPdu::E_FAIL;
        }
        let stopped = Arc::new(AtomicBool::new(false));
        let recording = Recording {
            pcm,
            frames,
            stopped: Arc::clone(&stopped),
            enabled: Arc::clone(&self.enabled),
            cb: Arc::clone(&self.cb),
        };
        let thread = std::thread::Builder::new()
            .name("everydesk-mic".to_owned())
            .spawn(move || recording.run(sink));
        if let Err(error) = thread {
            tracing::warn!(%error, "sem thread para o microfone");
            return OpenReplyPdu::E_FAIL;
        }
        self.capture = Some(Capture {
            format: encode.clone(),
            stopped,
        });
        OpenReplyPdu::S_OK
    }

    /// Só confirma o formato em que já grava: os hosts conhecidos abrem no formato que vão usar.
    fn set_format(&mut self, encode: &AudioFormat, _packet_size: usize) -> bool {
        self.capture
            .as_ref()
            .is_some_and(|capture| capture.format == *encode)
    }

    fn close(&mut self) {
        if self.capture.take().is_some() {
            self.cb
                .on_channel_state(ChannelId::Audin, ChannelState::Negotiating);
        }
    }
}

struct Recording {
    pcm: Pcm,
    frames: usize,
    stopped: Arc<AtomicBool>,
    enabled: Arc<AtomicBool>,
    cb: Arc<dyn EngineCallbacks>,
}

impl Recording {
    fn run(self, mut sink: AudioPacketSink) {
        let period = Duration::from_secs_f64(self.frames as f64 / f64::from(self.pcm.rate));
        let mut input: Option<device::Input> = None;
        let mut failure = None;
        let mut opened = Instant::now();
        let mut retry_at = opened;
        let mut reported = None;
        let mut mono = vec![0; self.frames];
        while !self.stopped.load(Ordering::Acquire) {
            if !self.enabled.load(Ordering::Acquire) {
                input = None;
                failure = None;
            } else if input.is_none() && Instant::now() >= retry_at {
                match device::Input::open(self.pcm.rate) {
                    Ok(device) => {
                        input = Some(device);
                        opened = Instant::now();
                        failure = None;
                    }
                    Err(detail) => {
                        tracing::warn!(detail, "sem microfone");
                        failure = Some(detail);
                        retry_at = Instant::now() + RETRY;
                    }
                }
            }
            // Abrir demora: se o host parou de gravar nesse meio-tempo, o estado já é outro.
            if self.stopped.load(Ordering::Acquire) {
                return;
            }
            let state = match &failure {
                Some(detail) => ChannelState::Failed {
                    detail: detail.clone(),
                },
                None => ChannelState::Negotiated,
            };
            if reported.as_ref() != Some(&state) {
                self.cb.on_channel_state(ChannelId::Audin, state.clone());
                reported = Some(state);
            }
            let heard = input.as_mut().is_some_and(|open| {
                open.read(&mut mono)
                    .inspect_err(|error| tracing::warn!(error, "microfone perdido"))
                    .is_ok()
            });
            if !heard {
                if input.take().is_some() {
                    // O que abre e falha em seguida não vira um abre e fecha sem parar.
                    retry_at = opened + RETRY;
                }
                mono.fill(0);
                std::thread::sleep(period);
            }
            sink(packet(&mono, self.pcm.channels()));
        }
    }
}

/// O microfone grava em mono; o host que pede estéreo recebe os dois lados iguais.
fn packet(mono: &[i16], channels: usize) -> Vec<u8> {
    mono.iter()
        .flat_map(|sample| std::iter::repeat_n(sample.to_le_bytes(), channels))
        .flatten()
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;
    use crate::{
        CertContext, CertVerdict, DisconnectReason, EngineMetrics, FrameUpdate, PeerCertificate,
    };

    #[derive(Default)]
    struct States(Mutex<Vec<ChannelState>>);

    #[async_trait]
    impl EngineCallbacks for States {
        async fn verify_certificate(&self, _: &PeerCertificate, _: &CertContext) -> CertVerdict {
            unreachable!("o microfone não abre conexão")
        }
        fn on_frame(&self, _: FrameUpdate) {}
        fn on_channel_state(&self, channel: ChannelId, state: ChannelState) {
            assert_eq!(channel, ChannelId::Audin);
            self.0.lock().unwrap().push(state);
        }
        fn on_metrics(&self, _: EngineMetrics) {}
        fn on_disconnect(&self, _: DisconnectReason) {}
    }

    const MONO: Pcm = Pcm {
        rate: 44_100,
        channels: 1,
    };

    fn format(pcm: Pcm) -> AudioFormat {
        let block = pcm.channels * 2;
        AudioFormat {
            format: ironrdp_rdpsnd::pdu::WaveFormat::PCM,
            n_channels: pcm.channels,
            n_samples_per_sec: pcm.rate,
            n_avg_bytes_per_sec: pcm.rate * u32::from(block),
            n_block_align: block,
            bits_per_sample: 16,
            data: None,
        }
    }

    /// No mudo o microfone para, mas os pacotes seguem, em silêncio e no mesmo ritmo: o programa do host não
    /// perde o dispositivo.
    #[test]
    fn mute_sends_silence_instead_of_stopping() {
        let states = Arc::new(States::default());
        let stopped = Arc::new(AtomicBool::new(false));
        let enabled = Arc::new(AtomicBool::new(true));
        let recording = Recording {
            pcm: MONO,
            frames: 882,
            stopped: Arc::clone(&stopped),
            enabled: Arc::clone(&enabled),
            cb: states.clone(),
        };
        let silent = Arc::new(Mutex::new(Vec::new()));
        recording.run(Box::new({
            let silent = Arc::clone(&silent);
            move |packet| {
                assert_eq!(packet.len(), 882 * 2);
                let mut silent = silent.lock().unwrap();
                silent.push(packet.iter().all(|&byte| byte == 0));
                enabled.store(!(3..6).contains(&silent.len()), Ordering::Release);
                stopped.store(silent.len() == 9, Ordering::Release);
            }
        }));
        assert_eq!(
            *silent.lock().unwrap(),
            [false, false, false, true, true, true, false, false, false]
        );
        assert_eq!(*states.0.lock().unwrap(), [ChannelState::Negotiated]);
    }

    /// O programa do host parou de gravar, ou a sessão acabou: o microfone fecha.
    #[test]
    fn nothing_is_recorded_after_the_host_closes_the_channel() {
        let states = Arc::new(States::default());
        let mut microphone = Microphone {
            cb: states.clone(),
            enabled: Arc::new(AtomicBool::new(true)),
            capture: None,
        };
        // O fim da thread, que é dona do microfone, derruba o `sent`.
        let (sent, received) = std::sync::mpsc::channel();
        let sink = move |packet: Vec<u8>| {
            let _ = sent.send(packet);
        };
        let mono = format(MONO);
        assert_eq!(
            microphone.open(&mono, &mono, 1764, Box::new(sink)),
            OpenReplyPdu::S_OK
        );
        received
            .recv_timeout(Duration::from_secs(5))
            .expect("som do microfone");
        microphone.close();
        let deadline = Instant::now() + Duration::from_secs(5);
        while received.recv_timeout(Duration::from_secs(1)).is_ok() {
            assert!(Instant::now() < deadline, "o microfone segue aberto");
        }
        assert_eq!(
            *states.0.lock().unwrap(),
            [ChannelState::Negotiated, ChannelState::Negotiating]
        );
    }

    /// O tamanho do pacote e o formato vêm do host.
    #[test]
    fn only_formats_and_packets_that_fit_are_opened() {
        let (packets, _received) = mpsc::channel(QUEUED_PACKETS);
        drop(microphone(
            Arc::new(States::default()),
            &Controls::default(),
            packets,
        ));
        let mut microphone = Microphone {
            cb: Arc::new(States::default()),
            enabled: Arc::new(AtomicBool::new(true)),
            capture: None,
        };
        let mut open = |format: &AudioFormat, packet_size| {
            microphone.open(format, format, packet_size, Box::new(|_| {}))
        };
        let mono = format(MONO);
        for refused in [0, 1, MAX_DATA_PACKET_SIZE + 1] {
            assert_eq!(open(&mono, refused), OpenReplyPdu::E_FAIL, "{refused}");
        }
        let eight_bits = AudioFormat {
            bits_per_sample: 8,
            ..mono.clone()
        };
        assert_eq!(open(&eight_bits, 1764), OpenReplyPdu::E_FAIL);
        assert_eq!(open(&mono, 1764), OpenReplyPdu::S_OK);
        assert!(microphone.set_format(&mono, 1764));
        assert!(!microphone.set_format(
            &format(Pcm {
                channels: 2,
                ..MONO
            }),
            1764
        ));
        microphone.close();
        assert!(!microphone.set_format(&mono, 1764));
    }

    #[test]
    fn a_stereo_host_gets_both_sides_equal() {
        assert_eq!(packet(&[1, -2], 1), [1, 0, 0xFE, 0xFF]);
        assert_eq!(packet(&[1, -2], 2), [1, 0, 1, 0, 0xFE, 0xFF, 0xFE, 0xFF]);
    }
}
