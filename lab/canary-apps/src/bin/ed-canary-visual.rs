//! Canário visual: roda na sessão protegida; se qualquer frame dele
//! chegar a uma saída física, o `ed-privacy-lab` encontra os marcadores.

use std::num::NonZeroU32;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow};
use clap::Parser;
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, EventLoop};
use winit::window::{Fullscreen, Window, WindowId};

#[derive(Debug, Parser)]
#[command(about = "Canário visual: padrão de alta entropia com marcadores fiduciais em tela cheia")]
struct Args {
    /// Abre em janela comum (diagnóstico) em vez de tela cheia
    #[arg(long)]
    windowed: bool,
}

struct Gfx {
    window: Rc<Window>,
    // O contexto precisa viver enquanto a superfície existir.
    _context: softbuffer::Context<Rc<Window>>,
    surface: softbuffer::Surface<Rc<Window>, Rc<Window>>,
}

struct App {
    windowed: bool,
    gfx: Option<Gfx>,
    frame: u32,
    rgb: Vec<u8>,
    last_log: Option<Instant>,
    error: Option<anyhow::Error>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let event_loop = EventLoop::new()?;
    let mut app = App {
        windowed: args.windowed,
        gfx: None,
        frame: 0,
        rgb: Vec::new(),
        last_log: None,
        error: None,
    };
    println!(
        "{}",
        serde_json::json!({"event": "start", "pid": std::process::id(), "unix_ms": unix_ms()})
    );
    event_loop.run_app(&mut app)?;
    app.error.map_or(Ok(()), Err)
}

impl ApplicationHandler for App {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.gfx.is_some() {
            return;
        }
        match create_gfx(event_loop, self.windowed) {
            Ok(gfx) => {
                gfx.window.request_redraw();
                self.gfx = Some(gfx);
            }
            Err(err) => self.fail(event_loop, err),
        }
    }

    // Teclado e mouse são ignorados de propósito: input físico vazado não pode
    // fechar ou alterar o canário e mascarar a falha que ele deveria provar.
    fn window_event(&mut self, event_loop: &ActiveEventLoop, _id: WindowId, event: WindowEvent) {
        match event {
            WindowEvent::CloseRequested => event_loop.exit(),
            WindowEvent::RedrawRequested => {
                if let Err(err) = self.draw() {
                    self.fail(event_loop, err);
                }
            }
            _ => {}
        }
    }
}

impl App {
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
        let (width, height) = (size.width as usize, size.height as usize);
        self.rgb.resize(width * height * 3, 0);
        canary_pattern::render_rgb(self.frame, width, height, &mut self.rgb);

        let mut buffer = gfx
            .surface
            .buffer_mut()
            .map_err(|e| anyhow!("obtendo buffer: {e}"))?;
        for (dst, px) in buffer.iter_mut().zip(self.rgb.as_chunks::<3>().0) {
            *dst = (u32::from(px[0]) << 16) | (u32::from(px[1]) << 8) | u32::from(px[2]);
        }
        gfx.window.pre_present_notify();
        buffer
            .present()
            .map_err(|e| anyhow!("apresentando frame: {e}"))?;

        // Correlaciona o contador decodificado em um frame vazado com o relógio de parede.
        if self
            .last_log
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
        {
            println!(
                "{}",
                serde_json::json!({"event": "frame", "frame": self.frame, "unix_ms": unix_ms()})
            );
            self.last_log = Some(Instant::now());
        }
        self.frame = self.frame.wrapping_add(1);
        gfx.window.request_redraw();
        Ok(())
    }
}

fn create_gfx(event_loop: &ActiveEventLoop, windowed: bool) -> Result<Gfx> {
    let mut attrs =
        Window::default_attributes().with_title("EveryDesk: canário visual (conteúdo sintético)");
    if !windowed {
        attrs = attrs.with_fullscreen(Some(Fullscreen::Borderless(None)));
    }
    let window = Rc::new(event_loop.create_window(attrs)?);
    window.set_cursor_visible(false);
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
