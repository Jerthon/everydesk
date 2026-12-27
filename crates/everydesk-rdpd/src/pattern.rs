//! Tela sintética do modo de teste: um bloco de cor redesenhado periodicamente, o mesmo que o
//! `rdp-test-server` desenha, no tamanho que o cliente pede pelo `disp`, e eco da entrada na saída padrão
//! (`INPUT <evento>`). A captura real da sessão entra pelo portal (T-183).

use std::num::{NonZeroU16, NonZeroUsize};
use std::time::Duration;

use anyhow::Context as _;
use async_trait::async_trait;
use bytes::Bytes;
use ironrdp_displaycontrol::pdu::DisplayControlMonitorLayout;
use ironrdp_server::{
    BitmapUpdate, DesktopSize, DisplayUpdate, KeyboardEvent, MouseEvent, PixelFormat,
    RdpServerDisplay, RdpServerDisplayUpdates, RdpServerInputHandler,
};
use tokio::sync::watch;

pub const SIZE: (u16, u16) = (320, 200);
const BLOCK: (u16, u16, u16) = (16, 16, 32);
const COLOR_BGRA: [u8; 4] = [0x20, 0x60, 0xC0, 0xFF];
const INTERVAL: Duration = Duration::from_millis(100);

#[derive(Clone)]
pub struct TestPattern {
    size: watch::Sender<DesktopSize>,
}

impl Default for TestPattern {
    fn default() -> Self {
        let (width, height) = SIZE;
        Self {
            size: watch::Sender::new(DesktopSize { width, height }),
        }
    }
}

impl RdpServerInputHandler for TestPattern {
    fn keyboard(&mut self, event: KeyboardEvent) {
        crate::announce(&format!("INPUT {event:?}"));
    }

    fn mouse(&mut self, event: MouseEvent) {
        if !matches!(event, MouseEvent::Move { .. }) {
            crate::announce(&format!("INPUT {event:?}"));
        }
    }
}

#[async_trait]
impl RdpServerDisplay for TestPattern {
    async fn size(&mut self) -> DesktopSize {
        *self.size.borrow()
    }

    async fn updates(&mut self) -> anyhow::Result<Box<dyn RdpServerDisplayUpdates>> {
        Ok(Box::new(Updates {
            sent: 0,
            size: self.size.subscribe(),
        }))
    }

    fn request_layout(&mut self, layout: DisplayControlMonitorLayout) {
        tracing::debug!(?layout, "Requesting layout");
        let Some(monitor) = layout.monitors().first() else {
            return;
        };
        let (width, height) = monitor.dimensions();
        if let (Ok(width), Ok(height)) = (width.try_into(), height.try_into()) {
            let asked = DesktopSize { width, height };
            self.size
                .send_if_modified(|size| std::mem::replace(size, asked) != asked);
        }
    }
}

struct Updates {
    sent: u32,
    size: watch::Receiver<DesktopSize>,
}

#[async_trait]
impl RdpServerDisplayUpdates for Updates {
    async fn next_update(&mut self) -> anyhow::Result<Option<DisplayUpdate>> {
        let delay = if self.sent == 0 {
            Duration::from_millis(10)
        } else {
            INTERVAL
        };
        tokio::time::sleep(delay).await;
        self.sent = self.sent.saturating_add(1);
        if self.size.has_changed().unwrap_or(false) {
            return Ok(Some(DisplayUpdate::Resize(*self.size.borrow_and_update())));
        }
        let (x, y, side) = BLOCK;
        let side_nz = NonZeroU16::new(side).context("lado positivo")?;
        Ok(Some(DisplayUpdate::Bitmap(BitmapUpdate {
            x,
            y,
            width: side_nz,
            height: side_nz,
            format: PixelFormat::BgrA32,
            data: Bytes::from(COLOR_BGRA.repeat(usize::from(side) * usize::from(side))),
            stride: NonZeroUsize::new(usize::from(side) * 4).context("stride positivo")?,
        })))
    }
}
