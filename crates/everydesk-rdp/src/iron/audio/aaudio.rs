//! Alto-falante e microfone do Android pelo AAudio, com leitura e escrita bloqueantes: o aparelho dá o ritmo
//! das threads do som.

// A leitura e a escrita do AAudio recebem ponteiros crus.
#![allow(unsafe_code)]

use ndk::audio::{
    AudioContentType, AudioDirection, AudioError, AudioFormat, AudioInputPreset, AudioStream,
    AudioStreamBuilder, AudioUsage,
};

use super::Pcm;

pub(in crate::iron) const AVAILABLE: bool = true;

/// Aparelho parado por este tempo sumiu sem avisar: quem chamou abre outro.
const STALLED_NS: i64 = 500_000_000;
/// Som já entregue ao aparelho (60 ms). É pouco porque a folga contra a rede fica na fila, que se ajusta.
const BUFFERS_PER_SECOND: u32 = 1000 / 60;

pub(super) struct Output {
    stream: AudioStream,
    channels: usize,
}

impl Output {
    pub(super) fn open(format: Pcm) -> Result<Self, String> {
        let buffer = frames(format.rate / BUFFERS_PER_SECOND);
        let stream = open(AudioDirection::Output, format, |builder| {
            builder
                .usage(AudioUsage::Media)
                .content_type(AudioContentType::Movie)
                .buffer_capacity_in_frames(buffer * 2)
        })?;
        // O aparelho pode arredondar; qualquer valor serve, só muda o atraso.
        let _ = stream.set_buffer_size_in_frames(buffer);
        Ok(Self {
            stream,
            channels: format.channels(),
        })
    }

    pub(super) fn write(&mut self, pcm: &[i16]) -> Result<(), String> {
        let mut rest = pcm;
        while !rest.is_empty() {
            // SAFETY: `rest` tem este número de quadros inteiros de 16 bits e vale durante a chamada.
            let written = unsafe {
                self.stream.write(
                    rest.as_ptr().cast(),
                    frames(rest.len() / self.channels),
                    STALLED_NS,
                )
            };
            rest = &rest[advanced(written)? * self.channels..];
        }
        Ok(())
    }
}

pub(super) struct Input(AudioStream);

impl Input {
    /// Em mono, com o cancelamento de eco que o aparelho tiver: o som do host sai aqui perto.
    pub(super) fn open(rate: u32) -> Result<Self, String> {
        let mono = Pcm { rate, channels: 1 };
        open(AudioDirection::Input, mono, |builder| {
            builder.input_preset(AudioInputPreset::VoiceCommunication)
        })
        .map(Self)
    }

    pub(super) fn read(&mut self, mono: &mut [i16]) -> Result<(), String> {
        let mut rest = mono;
        while !rest.is_empty() {
            // SAFETY: `rest` tem lugar para este número de quadros mono de 16 bits e vale durante a chamada.
            let read = unsafe {
                self.0
                    .read(rest.as_mut_ptr().cast(), frames(rest.len()), STALLED_NS)
            };
            rest = &mut rest[advanced(read)?..];
        }
        Ok(())
    }
}

fn open(
    direction: AudioDirection,
    format: Pcm,
    tune: impl FnOnce(AudioStreamBuilder) -> AudioStreamBuilder,
) -> Result<AudioStream, String> {
    raise_priority();
    let builder = AudioStreamBuilder::new()
        .map_err(detail)?
        .direction(direction)
        .format(AudioFormat::PCM_I16)
        .sample_rate(frames(format.rate))
        .channel_count(i32::from(format.channels));
    let stream = tune(builder).open_stream().map_err(detail)?;
    let opened = (
        stream.format(),
        stream.sample_rate(),
        stream.channel_count(),
    );
    let asked = (
        AudioFormat::PCM_I16,
        frames(format.rate),
        i32::from(format.channels),
    );
    if opened != asked {
        return Err(format!("o aparelho abriu em outro formato: {opened:?}"));
    }
    stream.request_start().map_err(detail)?;
    Ok(stream)
}

/// Decodificar a tela ocupa os processadores; sem isto, a thread do som espera a vez e o som pica.
fn raise_priority() {
    /// `THREAD_PRIORITY_AUDIO` do Android.
    const AUDIO: i32 = -16;
    // SAFETY: só muda a prioridade desta thread (0). Se o sistema recusar, ela segue na de antes.
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, 0, AUDIO);
    }
}

/// O `ndk` 0.9 entrega como erro também a contagem de quadros, que é positiva; os erros do AAudio são negativos.
fn advanced(result: Result<u32, AudioError>) -> Result<usize, String> {
    let count = match result {
        Ok(count) => count as usize,
        Err(error) => usize::try_from(i32::from(error)).map_err(|_| detail(error))?,
    };
    if count == 0 {
        return Err("o aparelho parou".to_owned());
    }
    Ok(count)
}

/// Quadros por segundo ou por período: cabem com folga em 31 bits.
fn frames(count: impl TryInto<i32>) -> i32 {
    count.try_into().unwrap_or(i32::MAX)
}

fn detail(error: AudioError) -> String {
    format!("AAudio: {error:?}")
}
