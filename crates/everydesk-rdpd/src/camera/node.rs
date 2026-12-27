//! A câmera virtual de uma câmera do cliente no PipeWire da sessão (T-243): um stream de saída com classe
//! de fonte de vídeo e papel de câmera, que navegadores e o OBS listam como câmera. O stream conduz o
//! grafo e solta um quadro a cada amostra convertida; a conversão roda na thread dele, fora do laço da
//! conexão. Programa que passa a usar a câmera pede o stream do cliente; o último que para o encerra.

use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::rc::Rc;

use anyhow::{Context as _, bail};
use everydesk_rdpecam::MediaType;
use pipewire as pw;
use pw::properties::properties;
use pw::spa;
use pw::spa::param::ParamType;
use pw::spa::param::format::{FormatProperties, MediaSubtype, MediaType as SpaMediaType};
use pw::spa::param::video::{VideoFormat, VideoInfoRaw};
use pw::spa::pod::{ChoiceValue, Object, Pod, Property, PropertyFlags, Value};
use pw::spa::utils::{Choice, ChoiceEnum, ChoiceFlags, Fraction, Id, Rectangle, SpaTypes};
use tokio::sync::mpsc;

use super::convert::{Converter, i420_size};
use super::{Event, MAX_NAME, Sample, SampleSink};
use crate::capture::serialize;
use crate::sink::{Ready, Worker, connect, quit_on, spawn};

/// Erros de conversão seguidos que vão ao log: câmera que manda lixo não enche o diário.
const LOGGED_FAILURES: u32 = 3;

pub struct VirtualCamera {
    #[cfg(test)]
    id: u32,
    samples: pw::channel::Sender<Sample>,
    _worker: Worker,
}

impl VirtualCamera {
    /// Volta com a câmera registrada no PipeWire, oferecendo os tamanhos de `types` em I420.
    pub async fn create(
        index: usize,
        name: &str,
        types: Vec<MediaType>,
        channel: String,
        events: mpsc::UnboundedSender<Event>,
        libraries: Vec<OsString>,
    ) -> anyhow::Result<Self> {
        let (samples, received) = pw::channel::channel();
        let link = Link { channel, events };
        let description = description(name);
        let (worker, id) = spawn("pipewire-camera", move |quit, ready| {
            run(
                index,
                description,
                &types,
                link,
                libraries,
                received,
                quit,
                ready,
            )
        })
        .await?;
        tracing::info!(id, "câmera virtual criada");
        Ok(Self {
            #[cfg(test)]
            id,
            samples,
            _worker: worker,
        })
    }

    pub fn sink(&self) -> SampleSink {
        let samples = self.samples.clone();
        SampleSink::new(move |sample| samples.send(sample).is_ok())
    }
}

/// Nome da câmera virtual nos programas: o da câmera do cliente, sem caractere de controle.
fn description(name: &str) -> String {
    let clean: String = name
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME)
        .collect();
    let clean = clean.trim();
    if clean.is_empty() {
        "Câmera de quem acessa (EveryDesk)".to_owned()
    } else {
        format!("{clean} (acesso remoto)")
    }
}

/// Para onde vão os pedidos de stream desta câmera.
struct Link {
    channel: String,
    events: mpsc::UnboundedSender<Event>,
}

impl Link {
    fn demand(&self, size: Option<(usize, usize)>) {
        let _ = self.events.send(Event::Demand {
            channel: self.channel.clone(),
            size: size.map(|(w, h)| (w as u32, h as u32)),
        });
    }
}

struct State {
    converter: Converter,
    generation: u64,
    /// O quadro convertido mais recente, e se ele ainda não foi entregue.
    frame: Vec<u8>,
    fresh: bool,
    /// Tamanho negociado com os programas.
    size: Option<(usize, usize)>,
    streaming: bool,
    failures: u32,
    link: Link,
}

#[allow(clippy::too_many_arguments)]
fn run(
    index: usize,
    description: String,
    types: &[MediaType],
    link: Link,
    libraries: Vec<OsString>,
    received: pw::channel::Receiver<Sample>,
    quit: pw::channel::Receiver<()>,
    ready: &mut Ready<u32>,
) -> anyhow::Result<()> {
    let (mainloop, core) = connect()?;
    let _quit = quit_on(quit, &mainloop);
    let stream = pw::stream::StreamRc::new(
        core,
        "everydesk-rdpd-camera",
        properties! {
            // Fonte de vídeo com papel de câmera: o que o portal de câmera e o WebRTC procuram.
            *pw::keys::MEDIA_CLASS => "Video/Source",
            *pw::keys::MEDIA_ROLE => "Camera",
            *pw::keys::NODE_NAME => format!("everydesk-rdp-camera-{index}"),
            *pw::keys::NODE_DESCRIPTION => description,
        },
    )
    .context("stream do PipeWire")?;
    let state = Rc::new(RefCell::new(State {
        converter: Converter::new(libraries),
        generation: 0,
        frame: Vec::new(),
        fresh: false,
        size: None,
        streaming: false,
        failures: 0,
        link,
    }));
    // `None` até o stream chegar a `Paused`, quando o nó ganha número; `Some(false)` se falhou antes.
    let registered = Rc::new(Cell::new(None));
    let _listener = stream
        .add_local_listener_with_user_data(Rc::clone(&state))
        .state_changed({
            let mainloop = mainloop.clone();
            let registered = Rc::clone(&registered);
            move |_, state, old, new| {
                tracing::debug!(?old, ?new, "câmera virtual no PipeWire");
                let mut s = state.borrow_mut();
                let alive = match new {
                    pw::stream::StreamState::Streaming => {
                        s.streaming = true;
                        s.link.demand(s.size);
                        true
                    }
                    pw::stream::StreamState::Paused => {
                        if std::mem::take(&mut s.streaming) {
                            s.link.demand(None);
                        }
                        true
                    }
                    pw::stream::StreamState::Error(e) => {
                        tracing::warn!(error = %e, "câmera virtual com erro");
                        s.link.demand(None);
                        false
                    }
                    pw::stream::StreamState::Unconnected => {
                        s.link.demand(None);
                        false
                    }
                    pw::stream::StreamState::Connecting => return,
                };
                if registered.get().is_none() {
                    registered.set(Some(alive));
                    mainloop.quit();
                } else if !alive {
                    mainloop.quit();
                }
            }
        })
        .param_changed(on_param_changed)
        .process(on_process)
        .register()
        .context("eventos da câmera virtual")?;
    let _samples = received.attach(mainloop.loop_(), {
        let state = Rc::clone(&state);
        let stream = stream.clone();
        move |sample| on_sample(&stream, &state, sample)
    });
    let formats = types
        .iter()
        .map(|media| serialize(enum_format(media)))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut params: Vec<&Pod> = formats.iter().filter_map(|f| Pod::from_bytes(f)).collect();
    stream
        .connect(
            spa::utils::Direction::Output,
            None,
            pw::stream::StreamFlags::DRIVER | pw::stream::StreamFlags::MAP_BUFFERS,
            &mut params,
        )
        .context("câmera virtual no PipeWire")?;
    // O primeiro laço vai até o registro do nó, a falha do stream ou a saída pedida.
    mainloop.run();
    match registered.get() {
        None => return Ok(()),
        Some(false) => bail!("o PipeWire recusou a câmera virtual"),
        Some(true) => {}
    }
    if let Some(ready) = ready.take() {
        let _ = ready.send(Ok(stream.node_id()));
    }
    mainloop.run();
    Ok(())
}

fn on_sample(stream: &pw::stream::StreamRc, state: &RefCell<State>, sample: Sample) {
    let mut s = state.borrow_mut();
    if sample.generation != s.generation {
        s.converter.reset();
        s.generation = sample.generation;
    }
    let State {
        converter, frame, ..
    } = &mut *s;
    let converted = converter.convert(&sample.media, &sample.data, frame);
    sample.flow.done();
    match converted {
        Ok(true) => {
            s.failures = 0;
            let size = (sample.media.width as usize, sample.media.height as usize);
            if s.streaming && s.size == Some(size) {
                s.fresh = true;
                drop(s);
                if let Err(e) = stream.trigger_process() {
                    tracing::debug!(error = %e, "quadro da câmera sem vez no grafo");
                }
            }
        }
        Ok(false) => {}
        Err(e) => {
            s.failures += 1;
            if s.failures <= LOGGED_FAILURES {
                tracing::warn!(error = format!("{e:#}"), "amostra da câmera sem conversão");
            }
        }
    }
}

fn on_param_changed(
    stream: &pw::stream::Stream,
    state: &mut Rc<RefCell<State>>,
    id: u32,
    param: Option<&Pod>,
) {
    if id != ParamType::Format.as_raw() {
        return;
    }
    let Some(param) = param else {
        state.borrow_mut().size = None;
        return;
    };
    let mut info = VideoInfoRaw::new();
    if let Err(e) = info.parse(param) {
        tracing::warn!(error = ?e, "formato pedido à câmera virtual ilegível");
        return;
    }
    if info.format() != VideoFormat::I420 {
        tracing::warn!(format = ?info.format(), "formato pedido à câmera virtual sem suporte");
        return;
    }
    let size = (info.size().width as usize, info.size().height as usize);
    tracing::info!(
        width = size.0,
        height = size.1,
        "tamanho da câmera virtual negociado"
    );
    {
        let mut s = state.borrow_mut();
        let changed = s.size.replace(size) != Some(size);
        // Troca no meio do uso, sem passar por `Paused`: o stream do cliente muda junto.
        if changed && s.streaming {
            s.link.demand(Some(size));
        }
    }
    match buffer_params(size.0, size.1) {
        Ok(buffers) => {
            let mut pods: Vec<&Pod> = Pod::from_bytes(&buffers).into_iter().collect();
            if let Err(e) = stream.update_params(&mut pods) {
                tracing::warn!(error = %e, "parâmetros de buffer recusados pelo PipeWire");
            }
        }
        Err(e) => tracing::warn!(
            error = format!("{e:#}"),
            "parâmetros de buffer da câmera virtual"
        ),
    }
}

fn on_process(stream: &pw::stream::Stream, state: &mut Rc<RefCell<State>>) {
    let mut s = state.borrow_mut();
    let Some((width, height)) = s.size else {
        return;
    };
    let size = i420_size(width, height);
    // Ciclo sem quadro novo não solta buffer: o programa mantém o anterior.
    if !s.fresh || s.frame.len() != size {
        return;
    }
    let Some(mut buffer) = stream.dequeue_buffer() else {
        return;
    };
    let Some(data) = buffer.datas_mut().first_mut() else {
        return;
    };
    let mut written = 0;
    if let Some(target) = data.data().and_then(|d| d.get_mut(..size)) {
        target.copy_from_slice(&s.frame);
        s.fresh = false;
        written = size;
    }
    let chunk = data.chunk_mut();
    *chunk.offset_mut() = 0;
    *chunk.stride_mut() = width as i32;
    *chunk.size_mut() = written as u32;
}

/// Um formato por tamanho, com o formato de pixel fixo: o WebRTC recusa lista de formatos num item só.
fn enum_format(media: &MediaType) -> Value {
    let property = |key: FormatProperties, value| Property {
        key: key.as_raw(),
        flags: PropertyFlags::empty(),
        value,
    };
    Value::Object(Object {
        type_: SpaTypes::ObjectParamFormat.as_raw(),
        id: ParamType::EnumFormat.as_raw(),
        properties: vec![
            property(
                FormatProperties::MediaType,
                Value::Id(Id(SpaMediaType::Video.as_raw())),
            ),
            property(
                FormatProperties::MediaSubtype,
                Value::Id(Id(MediaSubtype::Raw.as_raw())),
            ),
            property(
                FormatProperties::VideoFormat,
                Value::Id(Id(VideoFormat::I420.as_raw())),
            ),
            property(
                FormatProperties::VideoSize,
                Value::Rectangle(Rectangle {
                    width: media.width,
                    height: media.height,
                }),
            ),
            property(
                FormatProperties::VideoFramerate,
                Value::Fraction(Fraction {
                    num: media.fps().clamp(1, 60),
                    denom: 1,
                }),
            ),
        ],
    })
}

fn buffer_params(width: usize, height: usize) -> anyhow::Result<Vec<u8>> {
    let int = |key: u32, value: i32| Property {
        key,
        flags: PropertyFlags::empty(),
        value: Value::Int(value),
    };
    let size = i32::try_from(i420_size(width, height)).context("quadro grande demais")?;
    let stride = i32::try_from(width).context("quadro largo demais")?;
    let data_types = (1 << spa::sys::SPA_DATA_MemFd) | (1 << spa::sys::SPA_DATA_MemPtr);
    serialize(Value::Object(Object {
        type_: SpaTypes::ObjectParamBuffers.as_raw(),
        id: ParamType::Buffers.as_raw(),
        properties: vec![
            Property {
                key: spa::sys::SPA_PARAM_BUFFERS_buffers,
                flags: PropertyFlags::empty(),
                value: Value::Choice(ChoiceValue::Int(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Range {
                        default: 4,
                        min: 2,
                        max: 8,
                    },
                ))),
            },
            int(spa::sys::SPA_PARAM_BUFFERS_blocks, 1),
            int(spa::sys::SPA_PARAM_BUFFERS_size, size),
            int(spa::sys::SPA_PARAM_BUFFERS_stride, stride),
            int(spa::sys::SPA_PARAM_BUFFERS_dataType, data_types),
        ],
    }))
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    use everydesk_rdpecam::{Format, test_pattern};

    use super::super::{Flow, halves, is_test_pattern};
    use super::*;

    #[test]
    fn each_size_is_its_own_i420_format() {
        let media = MediaType::new(everydesk_rdpecam::Format::MJPG, 1280, 720, 30);
        let pod = serialize(enum_format(&media)).expect("pod");
        let mut info = VideoInfoRaw::new();
        info.parse(Pod::from_bytes(&pod).expect("pod válido"))
            .expect("formato legível");
        assert_eq!(info.format(), VideoFormat::I420);
        assert_eq!((info.size().width, info.size().height), (1280, 720));
        assert_eq!(info.framerate().num, 30);
        assert!(buffer_params(1280, 720).is_ok());
    }

    #[test]
    fn the_virtual_camera_is_named_after_the_client_camera() {
        assert_eq!(description("HD Webcam\u{7}\n"), "HD Webcam (acesso remoto)");
        assert_eq!(description(" \u{1b} "), "Câmera de quem acessa (EveryDesk)");
        assert_eq!(
            description(&"x".repeat(300)).chars().count(),
            MAX_NAME + " (acesso remoto)".len()
        );
    }

    async fn next(inbox: &mut mpsc::UnboundedReceiver<Event>) -> Event {
        tokio::time::timeout(Duration::from_secs(5), inbox.recv())
            .await
            .expect("pedido da câmera virtual no prazo")
            .expect("câmera virtual viva")
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "precisa do PipeWire de laboratório: lab/pipewire/session.sh"]
    async fn session_apps_see_the_client_camera() {
        assert!(
            std::env::var_os("EVERYDESK_PIPEWIRE_LAB").is_some(),
            "teste do PipeWire fora do laboratório: rode lab/pipewire/session.sh"
        );
        let (width, height) = (test_pattern::WIDTH, test_pattern::HEIGHT);
        let media = MediaType::new(Format::YUY2, width, height, test_pattern::FPS);
        let (events, mut inbox) = mpsc::unbounded_channel();
        let camera = VirtualCamera::create(
            1,
            "Webcam de teste",
            vec![media],
            "RDCamera_Device_0".into(),
            events,
            Vec::new(),
        )
        .await
        .expect("câmera virtual");
        // Os programas e o portal de câmera acham a câmera pela classe e pelo papel.
        let dump = Command::new("pw-dump")
            .arg(camera.id.to_string())
            .output()
            .expect("pw-dump");
        let dump = String::from_utf8_lossy(&dump.stdout);
        for property in [
            r#""node.name": "everydesk-rdp-camera-1""#,
            r#""node.description": "Webcam de teste (acesso remoto)""#,
            r#""media.class": "Video/Source""#,
            r#""media.role": "Camera""#,
        ] {
            assert!(dump.contains(property), "{property} em {dump}");
        }
        // Ninguém usa a câmera: a do cliente fica desligada.
        assert!(
            tokio::time::timeout(Duration::from_millis(300), inbox.recv())
                .await
                .is_err()
        );

        let folder = tempfile::tempdir().expect("pasta");
        let frames = folder.path().join("quadros.yuv");
        let mut app = Command::new("gst-launch-1.0")
            .args([
                "-q",
                "pipewiresrc",
                "target-object=everydesk-rdp-camera-1",
                "num-buffers=3",
                "!",
            ])
            .arg(format!(
                "video/x-raw,format=I420,width={width},height={height}"
            ))
            .args(["!", "filesink"])
            .arg(format!("location={}", frames.display()))
            .stdout(Stdio::null())
            .spawn()
            .expect("gst-launch-1.0");
        let demand = next(&mut inbox).await;
        assert!(
            matches!(demand, Event::Demand { size: Some(size), .. } if size == (width, height)),
            "{demand:?}"
        );

        // O cliente manda o padrão de teste no ritmo da câmera até o programa sair.
        let sink = camera.sink();
        let flow = Flow::new(|| {});
        let pattern = test_pattern::yuy2();
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = app.try_wait().expect("gst-launch-1.0") {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "o programa não recebeu três quadros"
            );
            flow.queued.fetch_add(1, Ordering::SeqCst);
            let sample = Sample {
                media,
                generation: 1,
                data: pattern.clone(),
                flow: Arc::clone(&flow),
            };
            assert!((sink.deliver)(sample));
            tokio::time::sleep(Duration::from_millis(1000 / u64::from(test_pattern::FPS))).await;
        };
        assert!(status.success(), "{status}");
        let bytes = std::fs::read(&frames).expect("quadros gravados");
        let size = i420_size(width as usize, height as usize);
        assert_eq!(bytes.len(), 3 * size);
        for frame in bytes.chunks_exact(size) {
            let seen = halves(frame, width as usize, height as usize);
            assert!(is_test_pattern(seen), "{seen:?}");
        }
        assert_eq!(
            flow.queued.load(Ordering::SeqCst),
            0,
            "amostras sem conversão"
        );

        // O programa saiu: a câmera do cliente desliga.
        let demand = next(&mut inbox).await;
        assert!(
            matches!(demand, Event::Demand { size: None, .. }),
            "{demand:?}"
        );
    }
}
