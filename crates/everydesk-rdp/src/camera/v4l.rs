//! Câmeras do V4L2 (T-243). O MJPEG vai como a câmera entrega; formato sem compressão só quando a
//! câmera não tem MJPEG, e pequeno, porque cada quadro vai inteiro pela rede.
// O nome da câmera vem do `VIDIOC_QUERYCAP` direto: o do crate `v4l` entra em pânico com nome fora do
// UTF-8, e pânico num callback do FreeRDP derruba o cliente.
#![allow(unsafe_code)]

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use everydesk_rdpecam::{Format, MediaType};
use v4l::buffer::{Flags as BufferFlags, Type};
use v4l::capability::Flags;
use v4l::frameinterval::FrameIntervalEnum;
use v4l::framesize::FrameSizeEnum;
use v4l::io::mmap::Stream as MmapStream;
use v4l::io::traits::CaptureStream;
use v4l::video::Capture as _;
use v4l::video::capture::Parameters;
use v4l::{Device, FourCC};

use super::{CameraInfo, Capture, Source};

const BY_ID: &str = "/dev/v4l/by-id";
/// MJPEG até 720p: acima disso, sem H.264, a câmera sozinha ocupa dezenas de Mbit/s.
const COMPRESSED_MAX: Limits = Limits {
    width: 1280,
    height: 720,
    fps: 30,
};
const RAW_MAX: Limits = Limits {
    width: 640,
    height: 480,
    fps: 15,
};
/// Tamanhos comuns tentados quando a câmera aceita uma faixa contínua.
const COMMON_SIZES: [(u32, u32); 10] = [
    (1280, 720),
    (960, 540),
    (848, 480),
    (640, 480),
    (640, 360),
    (424, 240),
    (320, 240),
    (320, 180),
    (176, 144),
    (160, 120),
];
const MAX_TYPES: usize = 16;
const BUFFERS: u32 = 4;

#[derive(Clone, Copy)]
struct Limits {
    width: u32,
    height: u32,
    fps: u32,
}

pub(super) fn list() -> Vec<CameraInfo> {
    candidates()
        .into_iter()
        .filter_map(|(id, path)| {
            let camera = probe(&path)?;
            Some(CameraInfo {
                id,
                name: camera.name,
            })
        })
        .collect()
}

/// A câmera escolhida, ou a primeira que servir sem escolha. Escolhida e ausente fica sem câmera:
/// outra câmera, talvez a de outro cômodo, não entra no lugar dela sem a pessoa saber.
pub(super) fn open(choice: Option<&str>) -> Option<Box<dyn Source>> {
    let candidates = candidates();
    let camera = match choice {
        Some(id) => {
            let (_, path) = candidates
                .into_iter()
                .find(|(candidate, _)| candidate == id)?;
            probe(&path)
        }
        None => candidates.into_iter().find_map(|(_, path)| probe(&path)),
    }?;
    Some(Box::new(camera))
}

/// Os nós de vídeo, pelo nome estável quando existe (`/dev/v4l/by-id` aponta para o `/dev/videoN`).
fn candidates() -> Vec<(String, PathBuf)> {
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    let mut links: Vec<PathBuf> = std::fs::read_dir(BY_ID)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    links.sort();
    for link in links {
        if let Ok(node) = std::fs::canonicalize(&link)
            && seen.insert(node.clone())
        {
            found.push((link.to_string_lossy().into_owned(), node));
        }
    }
    let mut nodes: Vec<(u32, PathBuf)> = std::fs::read_dir("/dev")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let index = name.to_str()?.strip_prefix("video")?.parse().ok()?;
            Some((index, entry.path()))
        })
        .collect();
    nodes.sort();
    for (_, node) in nodes {
        if seen.insert(node.clone()) {
            found.push((node.to_string_lossy().into_owned(), node));
        }
    }
    found
}

struct Camera {
    path: PathBuf,
    name: String,
}

/// Nó de captura de vídeo com algum tipo que dá para levar; o de metadados da UVC fica de fora.
fn probe(path: &Path) -> Option<Camera> {
    let device = Device::with_path(path).ok()?;
    let (name, caps) = capabilities(&device).ok()?;
    if !caps.contains(Flags::VIDEO_CAPTURE) || offered(&device).is_empty() {
        return None;
    }
    let name = if name.is_empty() {
        "Câmera".to_owned()
    } else {
        name
    };
    Some(Camera {
        path: path.to_owned(),
        name,
    })
}

fn capabilities(device: &Device) -> io::Result<(String, Flags)> {
    // SAFETY: zero é um valor válido para a struct de C, que o kernel preenche.
    let mut caps: v4l::v4l_sys::v4l2_capability = unsafe { std::mem::zeroed() };
    // SAFETY: o `VIDIOC_QUERYCAP` só escreve na struct, do tamanho que o kernel espera, durante a
    // chamada; o descritor é o do dispositivo aberto.
    unsafe {
        v4l::v4l2::ioctl(
            device.handle().fd(),
            v4l::v4l2::vidioc::VIDIOC_QUERYCAP,
            (&raw mut caps).cast(),
        )?;
    }
    let end = caps
        .card
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(caps.card.len());
    let name = String::from_utf8_lossy(&caps.card[..end]).trim().to_owned();
    // Com DEVICE_CAPS, as capacidades deste nó; sem, as do aparelho inteiro.
    let flags = if caps.capabilities & Flags::DEVICE_CAPS.bits() != 0 {
        caps.device_caps
    } else {
        caps.capabilities
    };
    Ok((name, Flags::from(flags)))
}

fn format_of(fourcc: FourCC) -> Option<Format> {
    Some(match &fourcc.repr {
        b"MJPG" => Format::MJPG,
        b"YUYV" => Format::YUY2,
        b"NV12" => Format::NV12,
        b"YU12" => Format::I420,
        _ => return None,
    })
}

fn fourcc_of(format: Format) -> Option<FourCC> {
    Some(FourCC::new(match format {
        Format::MJPG => b"MJPG",
        Format::YUY2 => b"YUYV",
        Format::NV12 => b"NV12",
        Format::I420 => b"YU12",
        _ => return None,
    }))
}

/// Um tipo por tamanho, do maior para o menor, com a maior taxa dentro do limite.
fn offered(device: &Device) -> Vec<MediaType> {
    let Ok(formats) = device.enum_formats() else {
        return Vec::new();
    };
    let compressed = formats
        .iter()
        .any(|f| format_of(f.fourcc) == Some(Format::MJPG));
    let mut types: Vec<MediaType> = Vec::new();
    for fourcc in formats.iter().map(|f| f.fourcc) {
        let Some(format) = format_of(fourcc) else {
            continue;
        };
        let limits = match format {
            Format::MJPG => COMPRESSED_MAX,
            _ if compressed => continue,
            _ => RAW_MAX,
        };
        let Ok(sizes) = device.enum_framesizes(fourcc) else {
            continue;
        };
        for (width, height) in sizes.into_iter().flat_map(|size| sizes_of(&size.size)) {
            let fits = (16..=limits.width).contains(&width)
                && (16..=limits.height).contains(&height)
                && width.is_multiple_of(8)
                && height.is_multiple_of(2);
            if !fits || types.iter().any(|t| (t.width, t.height) == (width, height)) {
                continue;
            }
            if let Some(fps) = best_fps(device, fourcc, width, height, limits.fps) {
                types.push(MediaType::new(format, width, height, fps));
            }
        }
    }
    types.sort_by_key(|t| std::cmp::Reverse(u64::from(t.width) * u64::from(t.height)));
    types.truncate(MAX_TYPES);
    types
}

/// Os tamanhos de uma faixa contínua vêm da lista comum: a faixa inteira teria milhões de entradas.
fn sizes_of(size: &FrameSizeEnum) -> Vec<(u32, u32)> {
    match size {
        FrameSizeEnum::Discrete(d) => vec![(d.width, d.height)],
        FrameSizeEnum::Stepwise(s) => {
            let on_step =
                |value: u32, min: u32, step: u32| step == 0 || (value - min).is_multiple_of(step);
            COMMON_SIZES
                .into_iter()
                .filter(|&(w, h)| {
                    (s.min_width..=s.max_width).contains(&w)
                        && (s.min_height..=s.max_height).contains(&h)
                        && on_step(w, s.min_width, s.step_width)
                        && on_step(h, s.min_height, s.step_height)
                })
                .collect()
        }
    }
}

/// A maior taxa até `max`; câmera que não lista intervalos fica com `max`, e o driver ajusta.
fn best_fps(device: &Device, fourcc: FourCC, width: u32, height: u32, max: u32) -> Option<u32> {
    let Ok(intervals) = device.enum_frameintervals(fourcc, width, height) else {
        return Some(max);
    };
    if intervals.is_empty() {
        return Some(max);
    }
    intervals
        .iter()
        .filter_map(|interval| match &interval.interval {
            FrameIntervalEnum::Discrete(f) => f.denominator.checked_div(f.numerator),
            // O menor intervalo da faixa é a maior taxa.
            FrameIntervalEnum::Stepwise(s) => s.min.denominator.checked_div(s.min.numerator),
        })
        .map(|fps| fps.min(max))
        .filter(|&fps| fps >= 1)
        .max()
}

impl Source for Camera {
    fn name(&self) -> String {
        self.name.clone()
    }

    fn media_types(&mut self) -> Vec<MediaType> {
        Device::with_path(&self.path)
            .map(|device| offered(&device))
            .unwrap_or_default()
    }

    fn start(&mut self, media: &MediaType) -> io::Result<Box<dyn Capture>> {
        let fourcc = fourcc_of(media.format).ok_or(io::ErrorKind::InvalidInput)?;
        let device = Device::with_path(&self.path)?;
        let wanted = v4l::Format::new(media.width, media.height, fourcc);
        let format = device.set_format(&wanted)?;
        if (format.width, format.height, format.fourcc) != (media.width, media.height, fourcc) {
            return Err(io::Error::other("a câmera trocou o formato pedido"));
        }
        let row = match media.format {
            Format::YUY2 => media.width as usize * 2,
            Format::MJPG => 0,
            _ => media.width as usize,
        };
        let stride = format.stride as usize;
        // Linhas com folga só no YUYV, que é refeito linha a linha; nos planares, recusa.
        if row != 0 && stride != row && (media.format != Format::YUY2 || stride < row) {
            return Err(io::Error::other("a câmera usa linhas com folga"));
        }
        // A taxa é pedido, não ordem: o driver escolhe a mais próxima.
        let _ = device.set_params(&Parameters::with_fps(media.fps()));
        let stream = MmapStream::with_buffers(&device, Type::VideoCapture, BUFFERS)?;
        Ok(Box::new(Running {
            stream,
            rows: (row != 0 && stride != row).then_some((row, stride, media.height as usize)),
        }))
    }
}

struct Running {
    stream: MmapStream<'static>,
    /// `(bytes por linha, passo da câmera, linhas)` quando o quadro precisa ser refeito.
    rows: Option<(usize, usize, usize)>,
}

impl Capture for Running {
    fn next(&mut self, frame: &mut Vec<u8>, wait: Duration) -> io::Result<bool> {
        self.stream.set_timeout(wait);
        let (buffer, meta) = match self.stream.next() {
            Ok(next) => next,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => return Ok(false),
            Err(e) => return Err(e),
        };
        let used = (meta.bytesused as usize).min(buffer.len());
        // Quadro corrompido no caminho (USB) é pulado: o próximo vem logo.
        if used == 0 || meta.flags.contains(BufferFlags::ERROR) {
            return Ok(false);
        }
        frame.clear();
        match self.rows {
            None => frame.extend_from_slice(&buffer[..used]),
            Some((row, stride, rows)) => {
                for line in buffer[..used].chunks(stride).take(rows) {
                    frame.extend_from_slice(&line[..row.min(line.len())]);
                }
            }
        }
        Ok(true)
    }
}
