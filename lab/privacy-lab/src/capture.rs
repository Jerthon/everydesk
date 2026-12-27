use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use v4l::buffer::{Flags, Type};
use v4l::io::mmap::Stream;
use v4l::io::traits::CaptureStream;
use v4l::video::Capture;
use v4l::{Device, Format, FourCC};

use crate::classify::NO_SIGNAL_EXTENSION;
use crate::convert::{write_png_fast, yuyv_to_rgb};
use crate::unix_ms;

// Folga para absorver a latência de disco sem o driver descartar quadros.
const BUFFERS: u32 = 8;
// Valor de POLLIN no Linux; evita depender de libc por uma constante.
const POLLIN: i16 = 0x0001;

#[derive(Debug)]
pub struct CaptureOptions {
    pub device: PathBuf,
    pub output: PathBuf,
    pub fourcc: [u8; 4],
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub max_frames: Option<u64>,
    pub max_duration: Option<Duration>,
    pub timeout: Duration,
}

#[derive(Debug, Serialize)]
pub struct CaptureSummary {
    pub device: String,
    pub fourcc: String,
    pub width: u32,
    pub height: u32,
    pub frames_written: u64,
    pub no_signal_markers: u64,
    /// Quadro pulado na sequência do V4L2 é quadro que a bancada nunca classificou.
    pub dropped_by_sequence: u64,
    pub flagged_corrupted: u64,
    pub started_unix_ms: u64,
    pub finished_unix_ms: u64,
}

pub fn capture(opts: &CaptureOptions) -> Result<CaptureSummary> {
    fs::create_dir_all(&opts.output)
        .with_context(|| format!("criando {}", opts.output.display()))?;
    let device = Device::with_path(&opts.device)
        .with_context(|| format!("abrindo {}", opts.device.display()))?;
    let wanted = FourCC::new(&opts.fourcc);
    let mut requested = device.format().context("lendo formato do dispositivo")?;
    requested.fourcc = wanted;
    if let Some(width) = opts.width {
        requested.width = width;
    }
    if let Some(height) = opts.height {
        requested.height = height;
    }
    let format = device
        .set_format(&requested)
        .context("configurando formato")?;
    // O driver troca silenciosamente o que não suporta; gravar em outro formato
    // geraria arquivos que o classificador não sabe ler.
    if format.fourcc != wanted {
        bail!(
            "o dispositivo não aceitou {wanted}; ofereceu {}",
            format.fourcc
        );
    }
    let timeout_ms = i32::try_from(opts.timeout.as_millis()).context("timeout grande demais")?;

    let mut stream = Stream::with_buffers(&device, Type::VideoCapture, BUFFERS)
        .context("alocando buffers mmap")?;
    let handle = stream.handle();
    let started = Instant::now();
    let mut summary = CaptureSummary {
        device: opts.device.display().to_string(),
        fourcc: format.fourcc.to_string(),
        width: format.width,
        height: format.height,
        frames_written: 0,
        no_signal_markers: 0,
        dropped_by_sequence: 0,
        flagged_corrupted: 0,
        started_unix_ms: unix_ms(),
        finished_unix_ms: 0,
    };
    let mut last_sequence: Option<u32> = None;
    let mut index: u64 = 0;
    loop {
        let enough_frames = opts
            .max_frames
            .is_some_and(|max| summary.frames_written + summary.no_signal_markers >= max);
        if enough_frames
            || opts
                .max_duration
                .is_some_and(|max| started.elapsed() >= max)
        {
            break;
        }
        // poll próprio em vez do timeout do crate: depois de um timeout interno o
        // próximo `next()` re-enfileira um buffer já enfileirado (EINVAL) e o
        // primeiro frame após a volta do sinal, o mais crítico, se perderia.
        // O primeiro `next()` é quem liga o fluxo, então ele precisa bloquear.
        if last_sequence.is_some() {
            match handle.poll(POLLIN, timeout_ms) {
                Ok(0) => {
                    let marker = opts.output.join(format!(
                        "frame-{index:08}-{}.{NO_SIGNAL_EXTENSION}",
                        unix_ms()
                    ));
                    fs::File::create(&marker)
                        .with_context(|| format!("criando {}", marker.display()))?;
                    summary.no_signal_markers += 1;
                    index += 1;
                    continue;
                }
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(err).context("aguardando frame"),
            }
        }
        let (buffer, meta) = CaptureStream::next(&mut stream).context("capturando frame")?;
        if let Some(previous) = last_sequence {
            summary.dropped_by_sequence +=
                u64::from(meta.sequence.wrapping_sub(previous).saturating_sub(1));
        }
        last_sequence = Some(meta.sequence);
        if meta.flags.contains(Flags::ERROR) {
            summary.flagged_corrupted += 1;
        }
        let used = (meta.bytesused as usize).min(buffer.len());
        let stem = format!("frame-{index:08}-{}", unix_ms());
        write_frame(&opts.output, &stem, &format, &buffer[..used])?;
        summary.frames_written += 1;
        index += 1;
    }
    summary.finished_unix_ms = unix_ms();
    let mut json = serde_json::to_vec_pretty(&summary)?;
    json.push(b'\n');
    fs::write(opts.output.join("capture.json"), json).context("gravando capture.json")?;
    Ok(summary)
}

fn write_frame(dir: &Path, stem: &str, format: &Format, data: &[u8]) -> Result<()> {
    match &format.fourcc.repr {
        // MJPEG já é JPEG: gravar sem recodificar não perde nada e acompanha a taxa de quadros.
        b"MJPG" => fs::write(dir.join(format!("{stem}.jpg")), data).context("gravando frame MJPEG"),
        b"YUYV" => {
            let rgb = yuyv_to_rgb(
                data,
                format.width as usize,
                format.height as usize,
                format.stride as usize,
            )?;
            write_png_fast(
                &dir.join(format!("{stem}.png")),
                &rgb,
                format.width,
                format.height,
            )
        }
        other => bail!(
            "FOURCC {} não suportado (use MJPG ou YUYV)",
            String::from_utf8_lossy(other)
        ),
    }
}
