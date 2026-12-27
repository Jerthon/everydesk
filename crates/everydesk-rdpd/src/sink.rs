//! Som da sessão no PipeWire (T-188): o sink virtual do modo privado, a gravação do monitor de um
//! sink e a fonte virtual do microfone. Cada um com conexão e thread próprias, como a captura da tela.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Context as _, bail};
use pipewire as pw;
use pw::properties::properties;
use pw::spa;
use pw::spa::param::ParamType;
use pw::spa::param::audio::{AudioFormat, AudioInfoRaw};
use pw::spa::pod::{Object, Pod, Value};
use pw::spa::utils::SpaTypes;
use tokio::sync::{oneshot, watch};

use crate::capture::serialize;
use crate::microphone::{self, Queue};
use crate::sound::{WAVE_MS, Waves};

/// O agente de sessão reconhece o nó do backend RDP pelo nome (§6.11), e o sink padrão, que a sessão
/// guarda pelo nome, passa sozinho ao sink da conexão seguinte.
const SINK_NAME: &str = "everydesk-rdp";
const SINK_DESCRIPTION: &str = "EveryDesk (acesso remoto)";
/// Também com "rdp" no nome, pelo mesmo motivo.
const SOURCE_NAME: &str = "everydesk-rdp-mic";
const SOURCE_DESCRIPTION: &str = "EveryDesk (microfone do acesso remoto)";
/// O aviso ao agente espera o sink; PipeWire que não responde nisso está travado.
const READY_WAIT: Duration = Duration::from_secs(2);

pub(crate) type Ready<T> = Option<oneshot::Sender<anyhow::Result<T>>>;

/// Laço do PipeWire numa thread, encerrado no descarte.
pub(crate) struct Worker {
    quit: pw::channel::Sender<()>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.quit.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// `run` recebe o pedido de saída e o aviso de pronto, e roda o laço até a saída.
pub(crate) async fn spawn<T: Send + 'static>(
    name: &str,
    run: impl FnOnce(pw::channel::Receiver<()>, &mut Ready<T>) -> anyhow::Result<()> + Send + 'static,
) -> anyhow::Result<(Worker, T)> {
    let (quit, quit_rx) = pw::channel::channel();
    let (ready_tx, ready_rx) = oneshot::channel();
    let thread = std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let mut ready = Some(ready_tx);
            if let Err(e) = run(quit_rx, &mut ready) {
                match ready.take() {
                    Some(ready) => {
                        let _ = ready.send(Err(e));
                    }
                    None => {
                        tracing::warn!(error = format!("{e:#}"), "som no PipeWire terminou");
                    }
                }
            }
        })
        .context("thread do PipeWire")?;
    let mut worker = Worker {
        quit,
        thread: Some(thread),
    };
    match tokio::time::timeout(READY_WAIT, ready_rx).await {
        Ok(Ok(Ok(value))) => Ok((worker, value)),
        Ok(Ok(Err(e))) => Err(e),
        Ok(Err(_)) => bail!("a thread do PipeWire terminou antes de ficar pronta"),
        Err(_) => {
            // Travada no PipeWire, a thread não atenderia a saída: esperá-la travaria a conexão.
            worker.thread = None;
            bail!("o PipeWire não respondeu em {}s", READY_WAIT.as_secs())
        }
    }
}

pub(crate) fn connect() -> anyhow::Result<(pw::main_loop::MainLoopRc, pw::core::CoreRc)> {
    pw::init();
    let mainloop = pw::main_loop::MainLoopRc::new(None).context("laço do PipeWire")?;
    let context = pw::context::ContextRc::new(&mainloop, None).context("contexto do PipeWire")?;
    let core = context
        .connect_rc(None)
        .context("conexão ao PipeWire da sessão")?;
    Ok((mainloop, core))
}

pub(crate) fn quit_on<'l>(
    quit: pw::channel::Receiver<()>,
    mainloop: &'l pw::main_loop::MainLoopRc,
) -> pw::channel::AttachedReceiver<'l, ()> {
    quit.attach(mainloop.loop_(), {
        let mainloop = mainloop.clone();
        move |()| mainloop.quit()
    })
}

/// Sink virtual da conexão no modo privado; sai com ela.
pub struct VirtualSink {
    id: u32,
    _worker: Worker,
}

impl VirtualSink {
    /// Volta com o sink já registrado no PipeWire, onde o agente de sessão o encontra.
    pub async fn create() -> anyhow::Result<Self> {
        let (worker, id) = spawn("pipewire-sink", run_sink).await?;
        tracing::info!(id, "sink virtual do acesso remoto criado");
        Ok(Self {
            id,
            _worker: worker,
        })
    }

    pub fn id(&self) -> u32 {
        self.id
    }
}

fn run_sink(quit: pw::channel::Receiver<()>, ready: &mut Ready<u32>) -> anyhow::Result<()> {
    let (mainloop, core) = connect()?;
    let _quit = quit_on(quit, &mainloop);
    let node: pw::node::Node = core
        .create_object(
            "adapter",
            &properties! {
                "factory.name" => "support.null-audio-sink",
                *pw::keys::NODE_NAME => SINK_NAME,
                *pw::keys::NODE_DESCRIPTION => SINK_DESCRIPTION,
                *pw::keys::MEDIA_CLASS => "Audio/Sink",
                "audio.position" => "FL,FR",
                // O volume e o mudo da sessão valem para quem acessa; sem isto o monitor ignora os dois.
                "monitor.channel-volumes" => "true",
            },
        )
        .context("pedido do sink virtual")?;
    let bound = Rc::new(Cell::new(None));
    let _bound = pw::proxy::ProxyT::upcast_ref(&node)
        .add_listener_local()
        .bound({
            let bound = Rc::clone(&bound);
            move |id| bound.set(Some(id))
        })
        .register();
    // O servidor processa os pedidos em ordem: na volta da ida e volta, o sink existe ou foi recusado.
    if !roundtrip(&mainloop, &core)? {
        return Ok(());
    }
    let Some(id) = bound.get() else {
        bail!("o PipeWire recusou o sink virtual");
    };
    if let Some(ready) = ready.take() {
        let _ = ready.send(Ok(id));
    }
    mainloop.run();
    Ok(())
}

/// `false` se a saída chegou antes.
fn roundtrip(
    mainloop: &pw::main_loop::MainLoopRc,
    core: &pw::core::CoreRc,
) -> anyhow::Result<bool> {
    let done = Rc::new(Cell::new(false));
    let pending = core.sync(0).context("ida e volta no PipeWire")?;
    let _listener = core
        .add_listener_local()
        .done({
            let done = Rc::clone(&done);
            let mainloop = mainloop.clone();
            move |id, seq| {
                if id == pw::core::PW_ID_CORE && seq == pending {
                    done.set(true);
                    mainloop.quit();
                }
            }
        })
        .register();
    mainloop.run();
    Ok(done.get())
}

/// Gravação do que a sessão toca, em ondas para o RDPSND.
pub struct Recorder {
    _worker: Worker,
}

impl Recorder {
    /// `target`: o sink virtual; sem ele, o sink padrão da sessão, acompanhando a troca de saída.
    pub async fn start(target: Option<u32>, rate: u32, waves: Waves) -> anyhow::Result<Self> {
        let (worker, ()) = spawn("pipewire-som", move |quit, ready| {
            run_recorder(target, rate, waves, quit, ready)
        })
        .await?;
        Ok(Self { _worker: worker })
    }
}

fn run_recorder(
    target: Option<u32>,
    rate: u32,
    waves: Waves,
    quit: pw::channel::Receiver<()>,
    ready: &mut Ready<()>,
) -> anyhow::Result<()> {
    let (mainloop, core) = connect()?;
    let _quit = quit_on(quit, &mainloop);
    let stream = pw::stream::StreamBox::new(
        &core,
        "everydesk-rdpd",
        properties! {
            *pw::keys::MEDIA_TYPE => "Audio",
            *pw::keys::MEDIA_CATEGORY => "Capture",
            *pw::keys::MEDIA_NAME => "Som do acesso remoto",
            *pw::keys::APP_NAME => "EveryDesk",
            *pw::keys::STREAM_CAPTURE_SINK => "true",
            // Buffers do tamanho das ondas, quando o resto do grafo deixa.
            *pw::keys::NODE_LATENCY => format!("{}/{rate}", rate * WAVE_MS / 1000),
        },
    )
    .context("stream do PipeWire")?;
    let _listener = stream
        .add_local_listener_with_user_data(waves)
        .state_changed({
            let mainloop = mainloop.clone();
            move |_, _, old, new| {
                tracing::debug!(?old, ?new, "gravação do som no PipeWire");
                match new {
                    pw::stream::StreamState::Error(e) => {
                        tracing::warn!(error = %e, "gravação do som com erro");
                        mainloop.quit();
                    }
                    // O sink sumiu.
                    pw::stream::StreamState::Unconnected => mainloop.quit(),
                    _ => {}
                }
            }
        })
        .process(on_process)
        .register()
        .context("eventos da gravação do som")?;
    let format = serialize(enum_format(
        rate,
        &[
            spa::sys::SPA_AUDIO_CHANNEL_FL,
            spa::sys::SPA_AUDIO_CHANNEL_FR,
        ],
    ))?;
    let mut params = [Pod::from_bytes(&format).context("formato do som")?];
    stream
        .connect(
            spa::utils::Direction::Input,
            target,
            pw::stream::StreamFlags::AUTOCONNECT | pw::stream::StreamFlags::MAP_BUFFERS,
            &mut params,
        )
        .context("gravação do monitor no PipeWire")?;
    if let Some(ready) = ready.take() {
        let _ = ready.send(Ok(()));
    }
    mainloop.run();
    Ok(())
}

fn on_process(stream: &pw::stream::Stream, waves: &mut Waves) {
    while let Some(mut buffer) = stream.dequeue_buffer() {
        let Some(data) = buffer.datas_mut().first_mut() else {
            continue;
        };
        let chunk = data.chunk();
        let (Ok(offset), Ok(size)) = (
            usize::try_from(chunk.offset()),
            usize::try_from(chunk.size()),
        ) else {
            continue;
        };
        if let Some(pcm) = data
            .data()
            .and_then(|d| d.get(offset..offset.checked_add(size)?))
        {
            waves.push(pcm);
        }
    }
}

/// Fonte virtual do microfone de quem acessa; sai com a conexão.
pub struct VirtualSource {
    #[cfg(test)]
    id: u32,
    _worker: Worker,
}

impl VirtualSource {
    /// Volta com a fonte registrada no PipeWire. `recording` fica `true` enquanto algum aplicativo grava
    /// dela; o som vem de `queue`.
    pub async fn create(queue: Arc<Queue>, recording: watch::Sender<bool>) -> anyhow::Result<Self> {
        let (worker, id) = spawn("pipewire-mic", move |quit, ready| {
            run_source(queue, recording, quit, ready)
        })
        .await?;
        tracing::info!(id, "fonte virtual do microfone criada");
        Ok(Self {
            #[cfg(test)]
            id,
            _worker: worker,
        })
    }

    #[cfg(test)]
    pub fn id(&self) -> u32 {
        self.id
    }
}

struct SourceState {
    queue: Arc<Queue>,
    recording: watch::Sender<bool>,
}

fn run_source(
    queue: Arc<Queue>,
    recording: watch::Sender<bool>,
    quit: pw::channel::Receiver<()>,
    ready: &mut Ready<u32>,
) -> anyhow::Result<()> {
    let (mainloop, core) = connect()?;
    let _quit = quit_on(quit, &mainloop);
    let rate = microphone::RATE;
    // Um stream com classe de fonte: os aplicativos gravam dele como de um microfone, e ele mesmo não
    // se liga a nada (sem `AUTOCONNECT`).
    let stream = pw::stream::StreamBox::new(
        &core,
        "everydesk-rdpd-mic",
        properties! {
            *pw::keys::MEDIA_CLASS => "Audio/Source",
            *pw::keys::NODE_NAME => SOURCE_NAME,
            *pw::keys::NODE_DESCRIPTION => SOURCE_DESCRIPTION,
            *pw::keys::NODE_LATENCY => format!("{}/{rate}", rate / 50),
            // Sem um grupo, o PipeWire 1.6 mantém rodando a fonte que ninguém mais grava enquanto a saída de
            // som roda, e na conexão ela roda sempre: o microfone de quem acessa ficaria aberto.
            "node.link-group" => format!("everydesk-rdpd-mic-{}", std::process::id()),
        },
    )
    .context("stream do PipeWire")?;
    // `None` até o stream chegar a `Paused`, quando o nó ganha número; `Some(false)` se falhou antes.
    let registered = Rc::new(Cell::new(None));
    let _listener = stream
        .add_local_listener_with_user_data(SourceState { queue, recording })
        .state_changed({
            let mainloop = mainloop.clone();
            let registered = Rc::clone(&registered);
            move |_, state, old, new| {
                tracing::debug!(?old, ?new, "fonte virtual do microfone no PipeWire");
                let alive = match new {
                    pw::stream::StreamState::Streaming => {
                        state.recording.send_replace(true);
                        true
                    }
                    // Ninguém grava: o que sobrou na fila não abre a próxima gravação.
                    pw::stream::StreamState::Paused => {
                        state.recording.send_replace(false);
                        state.queue.clear();
                        true
                    }
                    pw::stream::StreamState::Error(e) => {
                        tracing::warn!(error = %e, "fonte virtual do microfone com erro");
                        state.recording.send_replace(false);
                        false
                    }
                    pw::stream::StreamState::Unconnected => {
                        state.recording.send_replace(false);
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
        .process(on_source_process)
        .register()
        .context("eventos da fonte virtual")?;
    let format = serialize(enum_format(rate, &[spa::sys::SPA_AUDIO_CHANNEL_MONO]))?;
    let mut params = [Pod::from_bytes(&format).context("formato do microfone")?];
    stream
        .connect(
            spa::utils::Direction::Output,
            None,
            pw::stream::StreamFlags::MAP_BUFFERS,
            &mut params,
        )
        .context("fonte virtual no PipeWire")?;
    // O primeiro laço vai até o registro do nó, a falha do stream ou a saída pedida.
    mainloop.run();
    match registered.get() {
        None => return Ok(()),
        Some(false) => bail!("o PipeWire recusou a fonte virtual"),
        Some(true) => {}
    }
    if let Some(ready) = ready.take() {
        let _ = ready.send(Ok(stream.node_id()));
    }
    mainloop.run();
    Ok(())
}

fn on_source_process(stream: &pw::stream::Stream, state: &mut SourceState) {
    let Some(mut buffer) = stream.dequeue_buffer() else {
        return;
    };
    let requested = usize::try_from(buffer.requested()).unwrap_or(usize::MAX);
    let Some(data) = buffer.datas_mut().first_mut() else {
        return;
    };
    let Some(pcm) = data.data() else {
        return;
    };
    // Sem pedido explícito (`requested` zero), o buffer inteiro.
    let frames = match requested {
        0 => pcm.len() / 2,
        requested => requested.min(pcm.len() / 2),
    };
    state.queue.take(&mut pcm[..frames * 2]);
    let chunk = data.chunk_mut();
    *chunk.offset_mut() = 0;
    *chunk.stride_mut() = 2;
    *chunk.size_mut() = (frames * 2) as u32;
}

/// Formato pedido ao PipeWire em PCM de 16 bits: o adaptador converte taxa, canais e amostras para o
/// resto do grafo.
fn enum_format(rate: u32, positions: &[u32]) -> Value {
    let mut info = AudioInfoRaw::new();
    info.set_format(AudioFormat::S16LE);
    info.set_rate(rate);
    info.set_channels(positions.len() as u32);
    let mut position = [0; spa::sys::SPA_AUDIO_MAX_CHANNELS as usize];
    position[..positions.len()].copy_from_slice(positions);
    info.set_position(position);
    Value::Object(Object {
        type_: SpaTypes::ObjectParamFormat.as_raw(),
        id: ParamType::EnumFormat.as_raw(),
        properties: info.into(),
    })
}

#[cfg(test)]
mod tests {
    use std::f32::consts::TAU;
    use std::io::{Read as _, Write as _};
    use std::process::{Child, Command, Stdio};

    use ironrdp_server::{RdpsndServerMessage, ServerEvent};
    use tokio::sync::mpsc;

    use super::*;

    /// Meia escala.
    const TONE_PEAK: f32 = 16384.0;

    /// Tom de 1 kHz pelo `pw-cat`, no sink pedido ou no padrão.
    struct Player(Child);

    impl Player {
        fn start(target: Option<&str>) -> Self {
            let mut command = Command::new("pw-cat");
            command.args(["--playback", "--raw", "--format", "s16", "--rate", "48000"]);
            command.args(["--channels", "2"]);
            if let Some(target) = target {
                command.args(["--target", target]);
            }
            // Sem RT no contêiner, o pw-cat reclama a cada início.
            let mut child = command
                .arg("-")
                .stdin(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("pw-cat");
            let mut stdin = child.stdin.take().expect("entrada do pw-cat");
            // O pw-cat consome no ritmo do som: a escrita bloqueia e dá o compasso.
            std::thread::spawn(move || {
                let step = TAU * 1000.0 / 48_000.0;
                let mut phase = 0.0_f32;
                let mut pcm = Vec::new();
                loop {
                    pcm.clear();
                    for _ in 0..4800 {
                        let sample = ((phase.sin() * TONE_PEAK) as i16).to_le_bytes();
                        phase = (phase + step) % TAU;
                        pcm.extend_from_slice(&sample);
                        pcm.extend_from_slice(&sample);
                    }
                    if stdin.write_all(&pcm).is_err() {
                        return;
                    }
                }
            });
            Self(child)
        }
    }

    impl Drop for Player {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Maior amostra das ondas que chegam em `window`, e o tamanho delas.
    async fn listen(
        received: &mut mpsc::UnboundedReceiver<ServerEvent>,
        window: Duration,
    ) -> Option<(i16, usize)> {
        let deadline = tokio::time::Instant::now() + window;
        let mut heard: Option<(i16, usize)> = None;
        while let Ok(Some(event)) = tokio::time::timeout_at(deadline, received.recv()).await {
            let ServerEvent::Rdpsnd(RdpsndServerMessage::Wave(data, _)) = event else {
                continue;
            };
            let peak = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&s| i16::from_le_bytes(s).saturating_abs())
                .max()
                .unwrap_or(0);
            heard = Some((heard.map_or(peak, |(p, _)| p.max(peak)), data.len()));
        }
        heard
    }

    fn wpctl(args: &[&str]) {
        let status = Command::new("wpctl").args(args).status().expect("wpctl");
        assert!(status.success(), "wpctl {args:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "precisa do PipeWire de laboratório: lab/pipewire/session.sh"]
    async fn records_what_the_session_plays() {
        // Nunca no PipeWire da sessão de quem desenvolve: o sink apareceria nas configurações de som.
        assert!(
            std::env::var_os("EVERYDESK_PIPEWIRE_LAB").is_some(),
            "teste do PipeWire fora do laboratório: rode lab/pipewire/session.sh"
        );
        let sink = VirtualSink::create().await.expect("sink virtual");
        let id = sink.id().to_string();
        // O agente de sessão acha o sink pelo pw-dump (§6.11).
        let dump = Command::new("pw-dump").arg(&id).output().expect("pw-dump");
        let dump = String::from_utf8_lossy(&dump.stdout);
        assert!(dump.contains(r#""node.name": "everydesk-rdp""#), "{dump}");
        assert!(dump.contains(r#""media.class": "Audio/Sink""#), "{dump}");

        // Compartilhado: o monitor do sink padrão, aqui o único do laboratório, a 44,1 kHz.
        wpctl(&["set-default", &id]);
        let (events, mut received) = mpsc::unbounded_channel();
        let recorder = Recorder::start(None, 44_100, Waves::new(44_100, events))
            .await
            .expect("gravação do sink padrão");
        let player = Player::start(None);
        let (peak, len) = listen(&mut received, Duration::from_secs(2))
            .await
            .expect("som do sink padrão");
        assert!(peak > 14_000, "pico {peak}");
        assert_eq!(len, 882 * 4);
        drop((player, recorder));

        // Privado: o sink virtual pelo id, a 48 kHz. Silêncio não vai.
        let (events, mut received) = mpsc::unbounded_channel();
        let _recorder = Recorder::start(Some(sink.id()), 48_000, Waves::new(48_000, events))
            .await
            .expect("gravação do sink virtual");
        assert_eq!(listen(&mut received, Duration::from_secs(1)).await, None);
        let _player = Player::start(Some(SINK_NAME));
        let (full, len) = listen(&mut received, Duration::from_secs(2))
            .await
            .expect("som do sink virtual");
        assert!(full > 14_000, "pico {full}");
        assert_eq!(len, 960 * 4);

        // O volume e o mudo da sessão valem para quem acessa.
        wpctl(&["set-volume", &id, "0.5"]);
        listen(&mut received, Duration::from_millis(500)).await;
        let (half, _) = listen(&mut received, Duration::from_secs(1))
            .await
            .expect("som com metade do volume");
        assert!(
            half < full / 4 * 3,
            "pico {half} com metade do volume, {full} cheio"
        );
        wpctl(&["set-mute", &id, "1"]);
        listen(&mut received, Duration::from_millis(500)).await;
        assert_eq!(listen(&mut received, Duration::from_secs(1)).await, None);
    }

    /// Aplicativo da sessão gravando da entrada padrão pelo `pw-cat`, em mono a 48 kHz.
    struct App {
        child: Child,
        heard: mpsc::UnboundedReceiver<Vec<i16>>,
    }

    impl App {
        fn record() -> Self {
            let mut child = Command::new("pw-cat")
                .args(["--record", "--raw", "--format", "s16", "--rate", "48000"])
                .args(["--channels", "1", "-"])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("pw-cat");
            let mut stdout = child.stdout.take().expect("saída do pw-cat");
            let (sender, heard) = mpsc::unbounded_channel();
            std::thread::spawn(move || {
                // 20 ms por vez.
                let mut block = [0; 1920];
                while stdout.read_exact(&mut block).is_ok() {
                    let samples = block.as_chunks::<2>().0;
                    let samples = samples.iter().map(|&s| i16::from_le_bytes(s)).collect();
                    if sender.send(samples).is_err() {
                        return;
                    }
                }
            });
            Self { child, heard }
        }

        /// O que o aplicativo gravou em `window`.
        async fn heard(&mut self, window: Duration) -> Vec<i16> {
            let deadline = tokio::time::Instant::now() + window;
            let mut heard = Vec::new();
            while let Ok(Some(samples)) = tokio::time::timeout_at(deadline, self.heard.recv()).await
            {
                heard.extend(samples);
            }
            heard
        }
    }

    impl Drop for App {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// Uma saída de som que dá o relógio, como uma placa; vive enquanto o `pw-cli` estiver aberto.
    fn speaker() -> Player {
        let mut child = Command::new("pw-cli")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("pw-cli");
        writeln!(
            child.stdin.as_mut().expect("entrada do pw-cli"),
            "create-node adapter {{ factory.name=support.null-audio-sink node.name=lab-speaker \
             media.class=Audio/Sink audio.position=[FL FR] priority.driver=1000 \
             priority.session=1000 monitor.channel-volumes=true }}"
        )
        .expect("saída nula");
        std::thread::sleep(Duration::from_secs(1));
        Player(child)
    }

    /// No lugar do cliente, um tom de 1 kHz em pacotes de 20 ms.
    async fn feed(queue: Arc<Queue>) {
        let rate = microphone::RATE;
        let step = TAU * 1000.0 / rate as f32;
        let mut phase = 0.0_f32;
        let mut ticks = tokio::time::interval(Duration::from_millis(20));
        loop {
            ticks.tick().await;
            queue.push((0..rate / 50).map(|_| {
                let sample = (phase.sin() * TONE_PEAK) as i16;
                phase = (phase + step) % TAU;
                sample
            }));
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "precisa do PipeWire de laboratório: lab/pipewire/session.sh"]
    async fn session_apps_record_the_remote_microphone() {
        assert!(
            std::env::var_os("EVERYDESK_PIPEWIRE_LAB").is_some(),
            "teste do PipeWire fora do laboratório: rode lab/pipewire/session.sh"
        );
        // Como no modo compartilhado: o servidor grava a saída da máquina o tempo todo, e ela, que dá o relógio
        // ao PipeWire, não para.
        let _speaker = speaker();
        let (events, _received) = mpsc::unbounded_channel();
        let _recorder = Recorder::start(None, 48_000, Waves::new(48_000, events))
            .await
            .expect("gravação da saída");
        let queue = Arc::new(Queue::default());
        let (recording_sender, mut recording) = watch::channel(false);
        let source = VirtualSource::create(Arc::clone(&queue), recording_sender)
            .await
            .expect("fonte virtual");
        let id = source.id().to_string();
        // O agente de sessão acha a fonte pelo pw-dump e a torna a entrada padrão (§6.11).
        let dump = Command::new("pw-dump").arg(&id).output().expect("pw-dump");
        let dump = String::from_utf8_lossy(&dump.stdout);
        assert!(
            dump.contains(r#""node.name": "everydesk-rdp-mic""#),
            "{dump}"
        );
        assert!(dump.contains(r#""media.class": "Audio/Source""#), "{dump}");
        wpctl(&["set-default", &id]);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!*recording.borrow(), "pedido de microfone sem gravação");

        let feeder = tokio::spawn(feed(Arc::clone(&queue)));
        let mut app = App::record();
        tokio::time::timeout(Duration::from_secs(2), recording.wait_for(|r| *r))
            .await
            .expect("gravação vira pedido de microfone")
            .expect("fonte viva");
        app.heard(Duration::from_millis(500)).await;
        let heard = app.heard(Duration::from_secs(1)).await;
        let (peak, hz) = microphone::tone(&heard, 48_000).expect("som da fonte");
        assert!(peak > 14_000, "pico {peak}");
        assert!((900..=1100).contains(&hz), "{hz} Hz");

        // O mudo da sessão vale para o microfone de quem acessa.
        wpctl(&["set-mute", &id, "1"]);
        app.heard(Duration::from_millis(500)).await;
        let muted = app.heard(Duration::from_secs(1)).await;
        assert!(!muted.is_empty(), "a gravação continua");
        assert!(muted.iter().all(|&s| s == 0), "som com a fonte muda");
        wpctl(&["set-mute", &id, "0"]);

        // O aplicativo para: o pedido cai e o microfone do cliente fecha.
        drop(app);
        tokio::time::timeout(Duration::from_secs(5), recording.wait_for(|r| !*r))
            .await
            .expect("fim da gravação derruba o pedido")
            .expect("fonte viva");
        feeder.abort();
    }
}
