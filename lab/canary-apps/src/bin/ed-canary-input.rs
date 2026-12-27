//! Canário de input: registra todo evento de teclado, mouse e toque
//! que chega à sessão protegida. Durante as injeções do emulador HID em
//! PrivateRemoteActive o esperado é nenhum evento; a correlação é feita pelo
//! horário com o log do `ed-hid`, então o cliente remoto deve ficar ocioso.

use std::fs::{File, OpenOptions};
use std::io::{LineWriter, Write};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use clap::Parser;
use serde_json::{Value, json};
use winit::application::ApplicationHandler;
use winit::event::{DeviceEvent, DeviceId, Ime, WindowEvent};
use winit::event_loop::{ActiveEventLoop, DeviceEvents, EventLoop};
use winit::window::{Fullscreen, Window, WindowId};

const BACKGROUND: u32 = 0x0020_3040;

#[derive(Debug, Parser)]
#[command(
    about = "Canário de input: registra em JSONL todo evento de teclado, mouse e toque recebido"
)]
struct Args {
    /// Arquivo JSONL de saída (aberto em modo append para nunca apagar evidência anterior)
    output: PathBuf,
    /// Abre em janela comum (diagnóstico) em vez de tela cheia
    #[arg(long)]
    windowed: bool,
    /// Inclui a tecla física de cada evento; use só com entrada sintética do emulador
    #[arg(long)]
    log_keys: bool,
}

struct Gfx {
    window: Rc<Window>,
    _context: softbuffer::Context<Rc<Window>>,
    surface: softbuffer::Surface<Rc<Window>, Rc<Window>>,
}

struct App {
    windowed: bool,
    log_keys: bool,
    gfx: Option<Gfx>,
    // Uma linha por evento e flush imediato: se o canário for morto no meio do
    // ciclo, o que já foi recebido continua no arquivo.
    log: LineWriter<File>,
    started: Instant,
    seq: u64,
    error: Option<anyhow::Error>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&args.output)
        .with_context(|| format!("abrindo {}", args.output.display()))?;
    let event_loop = EventLoop::new()?;
    let mut app = App {
        windowed: args.windowed,
        log_keys: args.log_keys,
        gfx: None,
        log: LineWriter::new(file),
        started: Instant::now(),
        seq: 0,
        error: None,
    };
    app.write("start", json!({"pid": std::process::id()}))?;
    event_loop.run_app(&mut app)?;
    app.error.map_or(Ok(()), Err)
}

impl ApplicationHandler for App {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.gfx.is_some() {
            return;
        }
        // No X11 isso entrega eventos brutos mesmo sem foco, o que aumenta a
        // chance de flagrar input físico; no Wayland o compositor decide.
        event_loop.listen_device_events(DeviceEvents::Always);
        match create_gfx(event_loop, self.windowed) {
            Ok(gfx) => {
                gfx.window.request_redraw();
                self.gfx = Some(gfx);
            }
            Err(err) => self.fail(event_loop, err),
        }
    }

    fn window_event(&mut self, event_loop: &ActiveEventLoop, _id: WindowId, event: WindowEvent) {
        let (name, data) = match &event {
            // Provar que o evento chegou não exige saber qual tecla foi (registrar
            // teclas é proibido); o texto produzido nunca é gravado.
            WindowEvent::KeyboardInput {
                event,
                is_synthetic,
                ..
            } => (
                "keyboard",
                json!({
                    "physical_key": self.log_keys.then(|| format!("{:?}", event.physical_key)),
                    "state": format!("{:?}", event.state),
                    "repeat": event.repeat,
                    "location": format!("{:?}", event.location),
                    "synthetic": is_synthetic,
                }),
            ),
            WindowEvent::ModifiersChanged(modifiers) => (
                "modifiers",
                json!({"state": format!("{:?}", modifiers.state())}),
            ),
            WindowEvent::Ime(ime) => ("ime", json!({"kind": ime_kind(ime)})),
            WindowEvent::CursorMoved { position, .. } => {
                ("cursor_moved", json!({"x": position.x, "y": position.y}))
            }
            WindowEvent::CursorEntered { .. } => ("cursor_entered", json!({})),
            WindowEvent::CursorLeft { .. } => ("cursor_left", json!({})),
            WindowEvent::MouseWheel { delta, phase, .. } => (
                "mouse_wheel",
                json!({"delta": format!("{delta:?}"), "phase": format!("{phase:?}")}),
            ),
            WindowEvent::MouseInput { state, button, .. } => (
                "mouse_button",
                json!({"button": format!("{button:?}"), "state": format!("{state:?}")}),
            ),
            WindowEvent::Touch(touch) => (
                "touch",
                json!({
                    "id": touch.id,
                    "phase": format!("{:?}", touch.phase),
                    "x": touch.location.x,
                    "y": touch.location.y,
                    "force": touch.force.map(|f| f.normalized()),
                }),
            ),
            WindowEvent::TouchpadPressure {
                pressure, stage, ..
            } => (
                "touchpad_pressure",
                json!({"pressure": pressure, "stage": stage}),
            ),
            WindowEvent::PinchGesture { delta, phase, .. } => (
                "pinch",
                json!({"delta": delta, "phase": format!("{phase:?}")}),
            ),
            WindowEvent::PanGesture { delta, phase, .. } => (
                "pan",
                json!({"dx": delta.x, "dy": delta.y, "phase": format!("{phase:?}")}),
            ),
            WindowEvent::RotationGesture { delta, phase, .. } => (
                "rotation",
                json!({"delta": delta, "phase": format!("{phase:?}")}),
            ),
            WindowEvent::DoubleTapGesture { .. } => ("double_tap", json!({})),
            WindowEvent::AxisMotion { axis, value, .. } => {
                ("axis_motion", json!({"axis": axis, "value": value}))
            }
            // Perder o foco invalida o ciclo: o input poderia ir para outra janela.
            WindowEvent::Focused(focused) => ("focus", json!({"focused": focused})),
            WindowEvent::CloseRequested => {
                self.record(event_loop, "close", json!({}));
                event_loop.exit();
                return;
            }
            WindowEvent::Resized(_) => {
                if let Some(gfx) = &self.gfx {
                    gfx.window.request_redraw();
                }
                return;
            }
            WindowEvent::RedrawRequested => {
                if let Err(err) = self.draw() {
                    self.fail(event_loop, err);
                }
                return;
            }
            _ => return,
        };
        self.record(event_loop, name, data);
    }

    fn device_event(&mut self, event_loop: &ActiveEventLoop, _id: DeviceId, event: DeviceEvent) {
        // O Debug de DeviceEvent::Key exporia a tecla; os demais não carregam conteúdo.
        let data = match &event {
            DeviceEvent::Key(raw) => json!({
                "kind": "key",
                "state": format!("{:?}", raw.state),
                "physical_key": self.log_keys.then(|| format!("{:?}", raw.physical_key)),
            }),
            other => json!({"kind": "other", "event": format!("{other:?}")}),
        };
        self.record(event_loop, "device", data);
    }

    fn exiting(&mut self, event_loop: &ActiveEventLoop) {
        self.record(event_loop, "stop", json!({"events": self.seq}));
    }
}

impl App {
    fn write(&mut self, name: &str, data: Value) -> Result<()> {
        let line = json!({
            "seq": self.seq,
            "t_unix_ms": unix_ms(),
            "t_mono_ms": self.started.elapsed().as_millis() as u64,
            "event": name,
            "data": data,
        });
        self.seq += 1;
        writeln!(self.log, "{line}").context("gravando log de eventos")
    }

    fn record(&mut self, event_loop: &ActiveEventLoop, name: &str, data: Value) {
        if let Err(err) = self.write(name, data) {
            self.fail(event_loop, err);
        }
    }

    fn fail(&mut self, event_loop: &ActiveEventLoop, err: anyhow::Error) {
        self.error = Some(err);
        event_loop.exit();
    }

    fn draw(&mut self) -> Result<()> {
        let Some(gfx) = self.gfx.as_mut() else {
            return Ok(());
        };
        let size = gfx.window.inner_size();
        let (Some(w), Some(h)) = (NonZeroU32::new(size.width), NonZeroU32::new(size.height)) else {
            return Ok(());
        };
        gfx.surface
            .resize(w, h)
            .map_err(|e| anyhow!("redimensionando superfície: {e}"))?;
        let mut buffer = gfx
            .surface
            .buffer_mut()
            .map_err(|e| anyhow!("obtendo buffer: {e}"))?;
        buffer.fill(BACKGROUND);
        gfx.window.pre_present_notify();
        buffer
            .present()
            .map_err(|e| anyhow!("apresentando frame: {e}"))
    }
}

fn ime_kind(ime: &Ime) -> &'static str {
    match ime {
        Ime::Enabled => "enabled",
        Ime::Preedit(..) => "preedit",
        Ime::Commit(_) => "commit",
        Ime::Disabled => "disabled",
    }
}

fn create_gfx(event_loop: &ActiveEventLoop, windowed: bool) -> Result<Gfx> {
    let mut attrs = Window::default_attributes()
        .with_title("EveryDesk: canário de input (conteúdo sintético, não digite dados reais)");
    if !windowed {
        attrs = attrs.with_fullscreen(Some(Fullscreen::Borderless(None)));
    }
    let window = Rc::new(event_loop.create_window(attrs)?);
    let context = softbuffer::Context::new(Rc::clone(&window))
        .map_err(|e| anyhow!("contexto softbuffer: {e}"))?;
    let surface = softbuffer::Surface::new(&context, Rc::clone(&window))
        .map_err(|e| anyhow!("superfície softbuffer: {e}"))?;
    Ok(Gfx {
        window,
        _context: context,
        surface,
    })
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}
