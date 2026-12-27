//! Quadros de um monitor pelo PipeWire, em memória compartilhada (MemFd ou MemPtr; DMA-BUF não, porque o
//! RemoteFX codifica na CPU), e o cursor como metadado. O laço do PipeWire não é `Send` e roda numa
//! thread própria, uma por monitor. O servidor lê só o quadro mais recente: quadro que chega durante a
//! codificação substitui o anterior em vez de entrar numa fila. No monitor virtual, o tamanho vai fixo no
//! formato, e o KWin redimensiona o monitor para o tamanho negociado (T-190).

use std::cell::Cell;
use std::os::fd::OwnedFd;
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;

use anyhow::{Context as _, bail};
use bytes::Bytes;
use ironrdp_server::{DesktopSize, PixelFormat};
use pipewire as pw;
use pw::properties::properties;
use pw::spa;
use pw::spa::buffer::ChunkFlags;
use pw::spa::buffer::meta::MetaCursor;
use pw::spa::param::ParamType;
use pw::spa::param::format::{FormatProperties, MediaSubtype, MediaType};
use pw::spa::param::video::{VideoFormat, VideoInfoRaw};
use pw::spa::pod::{
    CanonicalFixedSizedPod, ChoiceValue, Object, Pod, Property, PropertyFlags, Value,
};
use pw::spa::utils::{Choice, ChoiceEnum, ChoiceFlags, Fraction, Id, Rectangle, SpaTypes};
use tokio::sync::{Notify, watch};

/// O ponteiro comum do RDP vai até 96×96 (o `ironrdp-server` o reduz a 32×32 para o cliente sem ponteiro
/// grande); maior que isso exige a atualização de ponteiro grande, que ele não envia. O KWin não manda
/// bitmap que não caiba no metadado.
const CURSOR_MAX: u32 = 96;

pub struct Frame {
    pub width: u16,
    pub height: u16,
    pub stride: usize,
    pub format: PixelFormat,
    pub data: Bytes,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Cursor {
    Hidden,
    /// BGRA de baixo para cima, o formato do ponteiro de 32 bits do RDP.
    Image {
        width: u16,
        height: u16,
        hot_x: u16,
        hot_y: u16,
        data: Vec<u8>,
    },
}

pub type Frames = watch::Receiver<Option<Arc<Frame>>>;

pub struct Capture {
    /// Fecha quando a captura termina (sessão do portal encerrada, monitor removido, erro).
    pub frames: Frames,
    pub cursor: watch::Receiver<Option<Cursor>>,
    quit: pw::channel::Sender<()>,
    resize: pw::channel::Sender<DesktopSize>,
    thread: Option<JoinHandle<()>>,
}

impl Capture {
    /// Sem cursor em metadado, o cursor vem no quadro e o do cliente precisa sumir. `size` só para o
    /// monitor virtual: no físico o KWin esticaria a imagem até ele e desalinharia o ponteiro, e sem
    /// tamanho vale o nativo do monitor. `wake` avisa a tela de quadro, cursor e fim da captura, de
    /// qualquer dos monitores da conexão.
    pub fn start(
        fd: OwnedFd,
        node_id: u32,
        cursor_metadata: bool,
        size: Option<DesktopSize>,
        wake: Arc<Notify>,
    ) -> anyhow::Result<Self> {
        let (frames_tx, frames) = watch::channel(None);
        let (cursor_tx, cursor) = watch::channel((!cursor_metadata).then_some(Cursor::Hidden));
        let (quit, quit_rx) = pw::channel::channel();
        let (resize, resize_rx) = pw::channel::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let state = State {
            video: None,
            frames: frames_tx,
            cursor: cursor_tx,
            wake: Arc::clone(&wake),
        };
        let thread = std::thread::Builder::new()
            .name("pipewire".into())
            .spawn(move || {
                let outcome = run(fd, node_id, size, state, quit_rx, resize_rx, &ready_tx);
                if let Err(e) = outcome {
                    // Depois do `ready` ninguém mais escuta; o erro fica no log.
                    tracing::error!(error = format!("{e:#}"), "captura pelo PipeWire terminou");
                    let _ = ready_tx.send(Err(e));
                }
                // Os canais já fecharam com o estado: a tela confere e vê o fim.
                wake.notify_one();
            })
            .context("thread do PipeWire")?;
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                frames,
                cursor,
                quit,
                resize,
                thread: Some(thread),
            }),
            Ok(Err(e)) => Err(e),
            Err(_) => bail!("a thread do PipeWire terminou antes de conectar"),
        }
    }

    /// Renegocia o formato com o tamanho novo do monitor virtual. O quadro no tamanho novo chega quando o
    /// KWin redimensiona o monitor.
    pub fn resize(&self, size: DesktopSize) {
        let _ = self.resize.send(size);
    }

    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        let _ = self.quit.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct Video {
    format: PixelFormat,
    width: u16,
    height: u16,
}

struct State {
    video: Option<Video>,
    frames: watch::Sender<Option<Arc<Frame>>>,
    cursor: watch::Sender<Option<Cursor>>,
    wake: Arc<Notify>,
}

fn run(
    fd: OwnedFd,
    node_id: u32,
    size: Option<DesktopSize>,
    state: State,
    quit: pw::channel::Receiver<()>,
    resize: pw::channel::Receiver<DesktopSize>,
    ready: &mpsc::Sender<anyhow::Result<()>>,
) -> anyhow::Result<()> {
    pw::init();
    let mainloop = pw::main_loop::MainLoopRc::new(None).context("laço do PipeWire")?;
    let context = pw::context::ContextRc::new(&mainloop, None).context("contexto do PipeWire")?;
    let core = context
        .connect_fd_rc(fd, None)
        .context("conexão ao PipeWire do portal")?;
    let _quit = quit.attach(mainloop.loop_(), {
        let mainloop = mainloop.clone();
        move |()| mainloop.quit()
    });
    let stream = pw::stream::StreamRc::new(
        core,
        "everydesk-rdpd",
        properties! {
            *pw::keys::MEDIA_TYPE => "Video",
            *pw::keys::MEDIA_CATEGORY => "Capture",
            *pw::keys::MEDIA_ROLE => "Screen",
        },
    )
    .context("stream do PipeWire")?;
    let _resize = resize.attach(mainloop.loop_(), {
        let stream = stream.clone();
        let current = Cell::new(size);
        move |size| {
            if current.get() == Some(size) {
                return;
            }
            match renegotiate(&stream, size) {
                Ok(()) => current.set(Some(size)),
                Err(e) => tracing::warn!(
                    error = format!("{e:#}"),
                    "novo tamanho recusado pelo PipeWire"
                ),
            }
        }
    });
    let _listener = stream
        .add_local_listener_with_user_data(state)
        .state_changed({
            let mainloop = mainloop.clone();
            move |_, _, old, new| {
                tracing::debug!(?old, ?new, "stream do PipeWire");
                match new {
                    pw::stream::StreamState::Error(e) => {
                        tracing::warn!(error = %e, "stream do PipeWire com erro");
                        mainloop.quit();
                    }
                    // O monitor sumiu ou a sessão do portal fechou.
                    pw::stream::StreamState::Unconnected => mainloop.quit(),
                    _ => {}
                }
            }
        })
        .param_changed(on_param_changed)
        .process(on_process)
        .register()
        .context("eventos do stream do PipeWire")?;
    let format = serialize(enum_format(size))?;
    let mut params = [Pod::from_bytes(&format).context("formato do PipeWire")?];
    stream
        .connect(
            spa::utils::Direction::Input,
            Some(node_id),
            pw::stream::StreamFlags::AUTOCONNECT | pw::stream::StreamFlags::MAP_BUFFERS,
            &mut params,
        )
        .context("stream do monitor no PipeWire")?;
    let _ = ready.send(Ok(()));
    mainloop.run();
    Ok(())
}

fn renegotiate(stream: &pw::stream::Stream, size: DesktopSize) -> anyhow::Result<()> {
    let format = serialize(enum_format(Some(size)))?;
    let mut params = [Pod::from_bytes(&format).context("formato do PipeWire")?];
    stream.update_params(&mut params)?;
    tracing::info!(
        width = size.width,
        height = size.height,
        "novo tamanho pedido ao monitor virtual"
    );
    Ok(())
}

fn on_param_changed(stream: &pw::stream::Stream, state: &mut State, id: u32, param: Option<&Pod>) {
    let Some(param) = param else { return };
    if id != ParamType::Format.as_raw() {
        return;
    }
    let mut info = VideoInfoRaw::new();
    if let Err(e) = info.parse(param) {
        tracing::warn!(error = ?e, "formato de vídeo ilegível");
        return;
    }
    let size = info.size();
    let (Some(format), Ok(width), Ok(height)) = (
        pixel_format(info.format()),
        u16::try_from(size.width),
        u16::try_from(size.height),
    ) else {
        tracing::warn!(format = ?info.format(), ?size, "formato de vídeo sem suporte");
        state.video = None;
        return;
    };
    tracing::info!(width, height, ?format, "formato do monitor negociado");
    state.video = Some(Video {
        format,
        width,
        height,
    });
    // Sem isto o produtor pode escolher DMA-BUF, que a CPU não lê, e mandar o cursor no quadro.
    let buffers = match buffer_params() {
        Ok(buffers) => buffers,
        Err(e) => {
            tracing::warn!(error = format!("{e:#}"), "parâmetros de buffer do PipeWire");
            return;
        }
    };
    let mut pods: Vec<&Pod> = buffers.iter().filter_map(|b| Pod::from_bytes(b)).collect();
    if let Err(e) = stream.update_params(&mut pods) {
        tracing::warn!(error = %e, "parâmetros de buffer recusados pelo PipeWire");
    }
}

fn on_process(stream: &pw::stream::Stream, state: &mut State) {
    // O cursor só vem no buffer em que mudou: lido em todos. O quadro, só no mais recente.
    let mut latest = None;
    let mut changed = false;
    while let Some(mut buffer) = stream.dequeue_buffer() {
        if let Some(cursor) = cursor_update(&buffer) {
            state.cursor.send_replace(Some(cursor));
            changed = true;
        }
        if has_video(&mut buffer) {
            latest = Some(buffer);
        }
    }
    if let (Some(mut buffer), Some(video)) = (latest, state.video.as_ref())
        && let Some(frame) = frame_from(&mut buffer, video)
    {
        state.frames.send_replace(Some(Arc::new(frame)));
        changed = true;
    }
    if changed {
        state.wake.notify_one();
    }
}

/// Buffer só com o cursor (o ponteiro se mexeu e a tela não) vem com o pedaço vazio.
fn has_video(buffer: &mut pw::buffer::Buffer<'_>) -> bool {
    buffer.datas_mut().first().is_some_and(|data| {
        let chunk = data.chunk();
        chunk.size() > 0 && !chunk.flags().contains(ChunkFlags::CORRUPTED)
    })
}

fn frame_from(buffer: &mut pw::buffer::Buffer<'_>, video: &Video) -> Option<Frame> {
    let data = buffer.datas_mut().first_mut()?;
    let chunk = data.chunk();
    let offset = usize::try_from(chunk.offset()).ok()?;
    let row = usize::from(video.width) * 4;
    let stride = usize::try_from(chunk.stride())
        .ok()
        .filter(|&s| s >= row)
        .unwrap_or(row);
    let needed = stride * usize::from(video.height).checked_sub(1)? + row;
    let pixels = data.data()?.get(offset..)?.get(..needed)?;
    Some(Frame {
        width: video.width,
        height: video.height,
        stride,
        format: video.format,
        data: Bytes::copy_from_slice(pixels),
    })
}

fn cursor_update(buffer: &pw::buffer::Buffer<'_>) -> Option<Cursor> {
    let meta = buffer.find_meta::<MetaCursor>()?;
    // Sem bitmap, só a posição mudou; o cliente já desenha o ponteiro onde está o mouse dele.
    let bitmap = meta.bitmap()?;
    let size = bitmap.size();
    if size.width == 0 || size.height == 0 {
        return Some(Cursor::Hidden);
    }
    let hotspot = meta.hotspot();
    rdp_cursor(
        bitmap.format(),
        size,
        bitmap.stride(),
        bitmap.bitmap_data()?,
        (hotspot.x, hotspot.y),
    )
}

fn rdp_cursor(
    format: VideoFormat,
    size: Rectangle,
    stride: i32,
    pixels: &[u8],
    hotspot: (i32, i32),
) -> Option<Cursor> {
    // Posição de vermelho, verde, azul e alfa em cada pixel de origem.
    let [r, g, b, a] = match format {
        VideoFormat::RGBA => [0, 1, 2, 3],
        VideoFormat::BGRA => [2, 1, 0, 3],
        VideoFormat::ARGB => [1, 2, 3, 0],
        VideoFormat::ABGR => [3, 2, 1, 0],
        _ => return None,
    };
    let width = size.width.min(CURSOR_MAX);
    let height = size.height.min(CURSOR_MAX);
    let stride = usize::try_from(stride.unsigned_abs()).ok()?;
    let row = usize::try_from(width).ok()? * 4;
    let mut data = Vec::with_capacity(row * usize::try_from(height).ok()?);
    for y in (0..usize::try_from(height).ok()?).rev() {
        let line = pixels.get(y * stride..y * stride + row)?;
        for px in line.as_chunks::<4>().0 {
            data.extend_from_slice(&[px[b], px[g], px[r], px[a]]);
        }
    }
    let clamp = |v: i32, max: u32| u16::try_from(v.clamp(0, i32::try_from(max).ok()? - 1)).ok();
    Some(Cursor::Image {
        width: u16::try_from(width).ok()?,
        height: u16::try_from(height).ok()?,
        hot_x: clamp(hotspot.0, width)?,
        hot_y: clamp(hotspot.1, height)?,
        data,
    })
}

fn pixel_format(format: VideoFormat) -> Option<PixelFormat> {
    // Os dois nomeiam os canais na ordem dos bytes na memória.
    Some(match format {
        VideoFormat::BGRx => PixelFormat::BgrX32,
        VideoFormat::BGRA => PixelFormat::BgrA32,
        VideoFormat::RGBx => PixelFormat::RgbX32,
        VideoFormat::RGBA => PixelFormat::RgbA32,
        VideoFormat::xRGB => PixelFormat::XRgb32,
        VideoFormat::ARGB => PixelFormat::ARgb32,
        VideoFormat::xBGR => PixelFormat::XBgr32,
        VideoFormat::ABGR => PixelFormat::ABgr32,
        _ => return None,
    })
}

fn enum_format(size: Option<DesktopSize>) -> Value {
    let formats = [
        VideoFormat::BGRx,
        VideoFormat::BGRA,
        VideoFormat::RGBx,
        VideoFormat::RGBA,
        VideoFormat::xRGB,
        VideoFormat::ARGB,
        VideoFormat::xBGR,
        VideoFormat::ABGR,
    ]
    .map(|f| Id(f.as_raw()))
    .to_vec();
    let property = |key: FormatProperties, value| Property {
        key: key.as_raw(),
        flags: PropertyFlags::empty(),
        value,
    };
    let mut properties = vec![
        property(
            FormatProperties::MediaType,
            Value::Id(Id(MediaType::Video.as_raw())),
        ),
        property(
            FormatProperties::MediaSubtype,
            Value::Id(Id(MediaSubtype::Raw.as_raw())),
        ),
        property(
            FormatProperties::VideoFormat,
            Value::Choice(ChoiceValue::Id(Choice(
                ChoiceFlags::empty(),
                ChoiceEnum::Enum {
                    default: formats[0],
                    alternatives: formats,
                },
            ))),
        ),
    ];
    if let Some(size) = size {
        properties.push(property(
            FormatProperties::VideoSize,
            Value::Rectangle(Rectangle {
                width: size.width.into(),
                height: size.height.into(),
            }),
        ));
    }
    properties.extend([
        property(
            FormatProperties::VideoFramerate,
            Value::Choice(ChoiceValue::Fraction(range(
                Fraction { num: 30, denom: 1 },
                Fraction { num: 0, denom: 1 },
                Fraction {
                    num: 1000,
                    denom: 1,
                },
            ))),
        ),
        // O KWin para de renderizar quadros a mais em vez de o servidor descartá-los.
        property(
            FormatProperties::VideoMaxFramerate,
            Value::Choice(ChoiceValue::Fraction(range(
                Fraction { num: 30, denom: 1 },
                Fraction { num: 1, denom: 1 },
                Fraction { num: 30, denom: 1 },
            ))),
        ),
    ]);
    Value::Object(Object {
        type_: SpaTypes::ObjectParamFormat.as_raw(),
        id: ParamType::EnumFormat.as_raw(),
        properties,
    })
}

fn buffer_params() -> anyhow::Result<Vec<Vec<u8>>> {
    let data_types = (1 << spa::sys::SPA_DATA_MemFd) | (1 << spa::sys::SPA_DATA_MemPtr);
    let buffers = Value::Object(Object {
        type_: SpaTypes::ObjectParamBuffers.as_raw(),
        id: ParamType::Buffers.as_raw(),
        properties: vec![Property {
            key: spa::sys::SPA_PARAM_BUFFERS_dataType,
            flags: PropertyFlags::empty(),
            value: Value::Int(data_types),
        }],
    });
    let cursor_size = |side: u32| {
        let bytes = std::mem::size_of::<spa::sys::spa_meta_cursor>()
            + std::mem::size_of::<spa::sys::spa_meta_bitmap>()
            + usize::try_from(side * side * 4).unwrap_or(usize::MAX);
        i32::try_from(bytes).unwrap_or(i32::MAX)
    };
    let cursor = Value::Object(Object {
        type_: SpaTypes::ObjectParamMeta.as_raw(),
        id: ParamType::Meta.as_raw(),
        properties: vec![
            Property {
                key: spa::sys::SPA_PARAM_META_type,
                flags: PropertyFlags::empty(),
                value: Value::Id(Id(spa::sys::SPA_META_Cursor)),
            },
            Property {
                key: spa::sys::SPA_PARAM_META_size,
                flags: PropertyFlags::empty(),
                value: Value::Choice(ChoiceValue::Int(range(
                    cursor_size(64),
                    cursor_size(1),
                    cursor_size(CURSOR_MAX),
                ))),
            },
        ],
    });
    [buffers, cursor].into_iter().map(serialize).collect()
}

fn range<T: CanonicalFixedSizedPod>(default: T, min: T, max: T) -> Choice<T> {
    Choice(
        ChoiceFlags::empty(),
        ChoiceEnum::Range { default, min, max },
    )
}

pub(crate) fn serialize(value: Value) -> anyhow::Result<Vec<u8>> {
    Ok(
        spa::pod::serialize::PodSerializer::serialize(std::io::Cursor::new(Vec::new()), &value)
            .map_err(|e| anyhow::anyhow!("pod do PipeWire: {e:?}"))?
            .0
            .into_inner(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_becomes_bottom_up_bgra_and_is_clipped() {
        // 2×2 RGBA: linha de cima vermelha e verde, de baixo azul e transparente.
        let pixels = [255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 0, 0, 0, 0];
        let cursor = rdp_cursor(
            VideoFormat::RGBA,
            Rectangle {
                width: 2,
                height: 2,
            },
            8,
            &pixels,
            (5, -1),
        )
        .unwrap();
        assert_eq!(
            cursor,
            Cursor::Image {
                width: 2,
                height: 2,
                hot_x: 1,
                hot_y: 0,
                data: vec![255, 0, 0, 255, 0, 0, 0, 0, 0, 0, 255, 255, 0, 255, 0, 255],
            }
        );
        let big = vec![0u8; 128 * 128 * 4];
        let Some(Cursor::Image { width, height, .. }) = rdp_cursor(
            VideoFormat::BGRA,
            Rectangle {
                width: 128,
                height: 128,
            },
            128 * 4,
            &big,
            (0, 0),
        ) else {
            panic!("cursor grande recortado");
        };
        assert_eq!((width, height), (96, 96));
        assert!(
            rdp_cursor(
                VideoFormat::RGB,
                Rectangle {
                    width: 1,
                    height: 1
                },
                3,
                &[0; 3],
                (0, 0)
            )
            .is_none()
        );
    }

    #[test]
    fn pod_params_serialize() {
        serialize(enum_format(None)).unwrap();
        assert_eq!(buffer_params().unwrap().len(), 2);
    }

    #[test]
    fn size_goes_fixed_in_the_format_only_when_asked() {
        let size_of = |format: Value| {
            let bytes = serialize(format).unwrap();
            let (_, value) = spa::pod::deserialize::PodDeserializer::deserialize_any_from(&bytes)
                .expect("formato legível");
            let Value::Object(object) = value else {
                panic!("formato sem objeto");
            };
            object
                .properties
                .into_iter()
                .find(|p| p.key == FormatProperties::VideoSize.as_raw())
                .map(|p| p.value)
        };
        assert_eq!(size_of(enum_format(None)), None);
        let size = DesktopSize {
            width: 1600,
            height: 900,
        };
        assert_eq!(
            size_of(enum_format(Some(size))),
            Some(Value::Rectangle(Rectangle {
                width: 1600,
                height: 900
            }))
        );
    }
}
