//! everydesk-login-notice: faixa sobre o greeter do Plasma Login enquanto há acesso remoto. O
//! Plasma Login não tem chave, tema nem D-Bus para um aviso; esta unidade de usuário, puxada por
//! `plasma-login-wayland.target` só na sessão do greeter, lê o aviso que o agente grava e desenha uma camada
//! sobreposta que não recebe teclado nem clique.

mod render;

use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context as _, Result};
use smithay_client_toolkit::compositor::{CompositorHandler, CompositorState, Region};
use smithay_client_toolkit::output::{OutputHandler, OutputState};
use smithay_client_toolkit::reexports::calloop::EventLoop;
use smithay_client_toolkit::reexports::calloop::timer::{TimeoutAction, Timer};
use smithay_client_toolkit::reexports::calloop_wayland_source::WaylandSource;
use smithay_client_toolkit::reexports::client::globals::registry_queue_init;
use smithay_client_toolkit::reexports::client::protocol::{wl_output, wl_shm, wl_surface};
use smithay_client_toolkit::reexports::client::{Connection, QueueHandle};
use smithay_client_toolkit::registry::{ProvidesRegistryState, RegistryState};
use smithay_client_toolkit::shell::WaylandSurface as _;
use smithay_client_toolkit::shell::wlr_layer::{
    Anchor, KeyboardInteractivity, Layer, LayerShell, LayerShellHandler, LayerSurface,
    LayerSurfaceConfigure,
};
use smithay_client_toolkit::shm::slot::SlotPool;
use smithay_client_toolkit::shm::{Shm, ShmHandler};
use smithay_client_toolkit::{delegate_registry, registry_handlers};

const NOTICE_PATH: &str = "/run/everydesk/login-notice";
/// O agente escreve uma linha curta; um arquivo maior não vira faixa gigante.
const MAX_NOTICE: usize = 400;
const POLL: Duration = Duration::from_secs(1);

fn main() -> Result<()> {
    // Caminho alternativo só para teste; a unit usa o padrão.
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| NOTICE_PATH.to_owned());
    let font = render::load_font(&font_path()?)?;
    let conn = connect()?;
    let (globals, queue) = registry_queue_init(&conn).context("registro Wayland")?;
    let qh = queue.handle();
    let compositor = CompositorState::bind(&globals, &qh).context("wl_compositor")?;
    let layer_shell =
        LayerShell::bind(&globals, &qh).context("zwlr_layer_shell_v1 indisponível")?;
    let shm = Shm::bind(&globals, &qh).context("wl_shm")?;
    let pool = SlotPool::new(4096 * 64 * 4, &shm).context("memória compartilhada")?;
    let mut state = Notice {
        registry: RegistryState::new(&globals),
        outputs: OutputState::new(&globals, &qh),
        compositor,
        layer_shell,
        shm,
        pool,
        font,
        qh: qh.clone(),
        text: None,
        bands: Vec::new(),
    };

    let mut event_loop: EventLoop<Notice> = EventLoop::try_new().context("laço de eventos")?;
    WaylandSource::new(conn, queue)
        .insert(event_loop.handle())
        .map_err(|e| anyhow::anyhow!("fonte Wayland: {e}"))?;
    event_loop
        .handle()
        .insert_source(Timer::immediate(), move |_, _, state: &mut Notice| {
            state.set_text(read_notice(&path));
            TimeoutAction::ToDuration(POLL)
        })
        .map_err(|e| anyhow::anyhow!("temporizador: {e}"))?;
    loop {
        event_loop
            .dispatch(None, &mut state)
            .context("despacho de eventos")?;
    }
}

/// Fonte sem serifa do sistema pelo fontconfig, com as do Fedora e do Ubuntu como reserva.
/// O gerenciador de usuário do greeter não recebe `WAYLAND_DISPLAY`: o Plasma Login acha o KWin pelo
/// `wayland-0`, padrão da libwayland que o `connect_to_env` não aplica (visto em VM).
fn connect() -> Result<Connection> {
    if std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("WAYLAND_SOCKET").is_some()
    {
        return Connection::connect_to_env().context("sem compositor Wayland");
    }
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").context("sem XDG_RUNTIME_DIR")?;
    let stream = UnixStream::connect(Path::new(&runtime).join("wayland-0"))
        .context("sem compositor Wayland em wayland-0")?;
    Connection::from_socket(stream).context("conexão Wayland")
}

fn font_path() -> Result<String> {
    let matched = Command::new("fc-match")
        .args(["-f", "%{file}", "sans-serif:weight=semibold"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|p| !p.is_empty());
    matched
        .into_iter()
        .chain(
            [
                "/usr/share/fonts/google-noto-vf/NotoSans[wght].ttf",
                "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            ]
            .map(str::to_owned),
        )
        .find(|p| std::path::Path::new(p).is_file())
        .context("nenhuma fonte encontrada para o aviso")
}

fn read_notice(path: &str) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let line: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
            (!line.is_empty()).then(|| line.chars().take(MAX_NOTICE).collect())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            eprintln!("aviso ilegível em {path}: {e}");
            None
        }
    }
}

struct Band {
    layer: LayerSurface,
    output: Option<wl_output::WlOutput>,
    width: u32,
    scale: i32,
    configured: bool,
}

struct Notice {
    registry: RegistryState,
    outputs: OutputState,
    compositor: CompositorState,
    layer_shell: LayerShell,
    shm: Shm,
    pool: SlotPool,
    font: fontdue::Font,
    qh: QueueHandle<Self>,
    text: Option<String>,
    bands: Vec<Band>,
}

impl Notice {
    fn set_text(&mut self, text: Option<String>) {
        if text == self.text {
            return;
        }
        self.text = text;
        eprintln!(
            "aviso de acesso remoto {}",
            if self.text.is_some() {
                "exibido"
            } else {
                "retirado"
            }
        );
        if self.text.is_none() {
            // Soltar a camada destrói a superfície: a faixa some da tela.
            self.bands.clear();
            return;
        }
        if self.bands.is_empty() {
            let outputs: Vec<_> = self.outputs.outputs().collect();
            if outputs.is_empty() {
                self.add_band(None);
            }
            for output in outputs {
                self.add_band(Some(output));
            }
        }
        self.draw_all();
    }

    fn add_band(&mut self, output: Option<wl_output::WlOutput>) {
        let surface = self.compositor.create_surface(&self.qh);
        let layer = self.layer_shell.create_layer_surface(
            &self.qh,
            surface,
            Layer::Overlay,
            Some("everydesk-login-notice"),
            output.as_ref(),
        );
        layer.set_anchor(Anchor::TOP | Anchor::LEFT | Anchor::RIGHT);
        layer.set_size(0, render::BAND_HEIGHT);
        // -1: a faixa fica colada na borda, sem empurrar nem ser empurrada pelo greeter.
        layer.set_exclusive_zone(-1);
        layer.set_keyboard_interactivity(KeyboardInteractivity::None);
        // Região de entrada vazia: cliques e toques atravessam a faixa até o greeter.
        if let Ok(region) = Region::new(&self.compositor) {
            layer
                .wl_surface()
                .set_input_region(Some(region.wl_region()));
        }
        layer.commit();
        self.bands.push(Band {
            layer,
            output,
            width: 0,
            scale: 1,
            configured: false,
        });
    }

    fn draw_all(&mut self) {
        for index in 0..self.bands.len() {
            self.draw(index);
        }
    }

    fn draw(&mut self, index: usize) {
        let Some(text) = self.text.clone() else {
            return;
        };
        let band = &self.bands[index];
        if !band.configured || band.width == 0 {
            return;
        }
        let scale = band.scale.max(1);
        let width = band.width * scale.unsigned_abs();
        let height = render::BAND_HEIGHT * scale.unsigned_abs();
        let Ok(stride) = i32::try_from(width * 4) else {
            return;
        };
        let (Ok(w), Ok(h)) = (i32::try_from(width), i32::try_from(height)) else {
            return;
        };
        let Ok((buffer, canvas)) = self
            .pool
            .create_buffer(w, h, stride, wl_shm::Format::Argb8888)
        else {
            eprintln!("sem memória para a faixa de {width}x{height}");
            return;
        };
        render::band(
            canvas,
            width,
            height,
            scale.unsigned_abs(),
            &self.font,
            &text,
        );
        let surface = band.layer.wl_surface();
        surface.set_buffer_scale(scale);
        surface.damage_buffer(0, 0, w, h);
        if buffer.attach_to(surface).is_ok() {
            band.layer.commit();
        }
    }
}

impl CompositorHandler for Notice {
    fn scale_factor_changed(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        surface: &wl_surface::WlSurface,
        new_factor: i32,
    ) {
        if let Some(index) = self
            .bands
            .iter()
            .position(|b| b.layer.wl_surface() == surface)
        {
            self.bands[index].scale = new_factor;
            self.draw(index);
        }
    }

    fn transform_changed(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _surface: &wl_surface::WlSurface,
        _new_transform: wl_output::Transform,
    ) {
    }

    fn frame(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _surface: &wl_surface::WlSurface,
        _time: u32,
    ) {
    }

    fn surface_enter(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _surface: &wl_surface::WlSurface,
        _output: &wl_output::WlOutput,
    ) {
    }

    fn surface_leave(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _surface: &wl_surface::WlSurface,
        _output: &wl_output::WlOutput,
    ) {
    }
}

impl OutputHandler for Notice {
    fn output_state(&mut self) -> &mut OutputState {
        &mut self.outputs
    }

    /// Monitor ligado com o aviso ativo também ganha a faixa.
    fn new_output(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        output: wl_output::WlOutput,
    ) {
        if self.text.is_some()
            && !self
                .bands
                .iter()
                .any(|b| b.output.as_ref() == Some(&output))
        {
            // A faixa sem monitor definido foi criada antes de o compositor anunciar os monitores.
            self.bands.retain(|b| b.output.is_some());
            self.add_band(Some(output));
        }
    }

    fn update_output(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _output: wl_output::WlOutput,
    ) {
    }

    fn output_destroyed(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        output: wl_output::WlOutput,
    ) {
        self.bands.retain(|b| b.output.as_ref() != Some(&output));
    }
}

impl LayerShellHandler for Notice {
    fn closed(&mut self, _conn: &Connection, _qh: &QueueHandle<Self>, layer: &LayerSurface) {
        self.bands.retain(|b| &b.layer != layer);
    }

    fn configure(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        layer: &LayerSurface,
        configure: LayerSurfaceConfigure,
        _serial: u32,
    ) {
        let Some(index) = self.bands.iter().position(|b| &b.layer == layer) else {
            return;
        };
        let band = &mut self.bands[index];
        if !band.configured {
            eprintln!(
                "faixa posicionada: {}x{}",
                configure.new_size.0, configure.new_size.1
            );
        }
        band.width = configure.new_size.0;
        band.configured = true;
        self.draw(index);
    }
}

impl ShmHandler for Notice {
    fn shm_state(&mut self) -> &mut Shm {
        &mut self.shm
    }
}

delegate_registry!(Notice);

impl ProvidesRegistryState for Notice {
    fn registry(&mut self) -> &mut RegistryState {
        &mut self.registry
    }
    registry_handlers![OutputState];
}

smithay_client_toolkit::delegate_dispatch2!(Notice);
