use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use everydesk_rdp::{FrameUpdate, Rect};

/// Superfície BGRA completa, montada a partir das regiões sujas do motor. É o segundo buffer do
/// esquema de buffer duplo: o motor escreve no dele e a UI lê daqui.
#[derive(Default)]
pub struct SharedFramebuffer {
    state: Mutex<FrameState>,
    notify_pending: AtomicBool,
}

#[derive(Default)]
struct FrameState {
    width: u16,
    height: u16,
    pixels: Vec<u8>,
    seq: u64,
    dirty: Option<Rect>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct FrameSnapshot {
    pub width: u16,
    pub height: u16,
    pub seq: u64,
    /// BGRA, linhas contíguas (`width * 4` bytes por linha).
    pub bgra: Vec<u8>,
    /// União das regiões alteradas desde o snapshot anterior.
    pub dirty: Option<Rect>,
}

/// Superfície emprestada por [`SharedFramebuffer::with_frame`].
pub struct FrameView<'a> {
    pub width: u16,
    pub height: u16,
    pub seq: u64,
    pub dirty: Option<Rect>,
    /// BGRA, linhas contíguas (`width * 4` bytes por linha).
    pub bgra: &'a [u8],
}

impl fmt::Debug for FrameView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameView")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("seq", &self.seq)
            .field("dirty", &self.dirty)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for FrameSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameSnapshot")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("seq", &self.seq)
            .field("dirty", &self.dirty)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for SharedFramebuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock();
        f.debug_struct("SharedFramebuffer")
            .field("width", &state.width)
            .field("height", &state.height)
            .field("seq", &state.seq)
            .finish_non_exhaustive()
    }
}

impl SharedFramebuffer {
    fn lock(&self) -> MutexGuard<'_, FrameState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Aplica o quadro; devolve `true` quando a UI ainda não foi avisada desde o último snapshot,
    /// o que limita a fila de eventos a um aviso pendente por vez.
    pub fn apply(&self, update: &FrameUpdate) -> bool {
        let mut state = self.lock();
        if (state.width, state.height) != (update.surface_width, update.surface_height) {
            state.width = update.surface_width;
            state.height = update.surface_height;
            state.pixels = vec![0; usize::from(state.width) * usize::from(state.height) * 4];
            state.dirty = Some(Rect {
                x: 0,
                y: 0,
                width: state.width,
                height: state.height,
            });
        }
        let stride = usize::from(state.width) * 4;
        for region in &update.regions {
            let r = region.rect;
            let fits = r.right() <= state.width
                && r.bottom() <= state.height
                && region.pixels.len() == usize::from(r.width) * usize::from(r.height) * 4;
            if !fits {
                tracing::warn!(?r, "região fora da superfície descartada");
                continue;
            }
            let row_bytes = usize::from(r.width) * 4;
            for (row, line) in region.pixels.chunks_exact(row_bytes.max(1)).enumerate() {
                let start = (usize::from(r.y) + row) * stride + usize::from(r.x) * 4;
                state.pixels[start..start + row_bytes].copy_from_slice(line);
            }
            state.dirty = Some(state.dirty.map_or(r, |d| d.union(r)));
        }
        state.seq = update.seq;
        drop(state);
        !self.notify_pending.swap(true, Ordering::AcqRel)
    }

    pub fn seq(&self) -> u64 {
        self.lock().seq
    }

    /// Tamanho atual da superfície sem consumir a região suja (a UI usa para mapear o ponteiro).
    pub fn dimensions(&self) -> (u16, u16) {
        let state = self.lock();
        (state.width, state.height)
    }

    /// Caminho da textura (T-112): empresta a superfície sob o lock para o chamador copiar só a
    /// região suja, sem clonar os ~8 MB de um quadro 1080p. Retira `dirty` e rearma o aviso, como
    /// o `snapshot`; por isso só um consumidor deve usar cada superfície.
    pub fn with_frame<R>(&self, f: impl FnOnce(FrameView<'_>) -> R) -> Option<R> {
        let mut state = self.lock();
        self.notify_pending.store(false, Ordering::Release);
        if state.pixels.is_empty() {
            return None;
        }
        let dirty = state.dirty.take();
        Some(f(FrameView {
            width: state.width,
            height: state.height,
            seq: state.seq,
            dirty,
            bgra: &state.pixels,
        }))
    }

    /// Cópia da superfície; rearma o aviso de quadro novo.
    pub fn snapshot(&self) -> Option<FrameSnapshot> {
        let mut state = self.lock();
        self.notify_pending.store(false, Ordering::Release);
        if state.pixels.is_empty() {
            return None;
        }
        Some(FrameSnapshot {
            width: state.width,
            height: state.height,
            seq: state.seq,
            bgra: state.pixels.clone(),
            dirty: state.dirty.take(),
        })
    }
}

/// PNG RGBA para evidências do laboratório (T-160).
pub fn encode_png(snapshot: &FrameSnapshot) -> Result<Vec<u8>, png::EncodingError> {
    let mut rgba = snapshot.bgra.clone();
    for pixel in rgba.as_chunks_mut::<4>().0 {
        pixel.swap(0, 2);
    }
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(
        &mut out,
        u32::from(snapshot.width),
        u32::from(snapshot.height),
    );
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header()?;
    writer.write_image_data(&rgba)?;
    writer.finish()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use everydesk_rdp::DirtyRegion;

    use super::*;

    fn update(seq: u64, size: (u16, u16), rect: Rect, pixel: [u8; 4]) -> FrameUpdate {
        FrameUpdate {
            seq,
            surface_width: size.0,
            surface_height: size.1,
            regions: vec![DirtyRegion {
                rect,
                pixels: pixel.repeat(usize::from(rect.width) * usize::from(rect.height)),
            }],
        }
    }

    fn rect(x: u16, y: u16, width: u16, height: u16) -> Rect {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    #[test]
    fn regions_are_composed_and_notification_is_coalesced() {
        let fb = SharedFramebuffer::default();
        assert!(fb.apply(&update(1, (4, 4), rect(0, 0, 4, 4), [1, 2, 3, 255])));
        assert!(!fb.apply(&update(2, (4, 4), rect(1, 1, 2, 1), [9, 9, 9, 255])));
        let snap = fb.snapshot().unwrap();
        assert_eq!(snap.seq, 2);
        assert_eq!(&snap.bgra[0..4], &[1, 2, 3, 255]);
        let offset = (4 + 1) * 4;
        assert_eq!(&snap.bgra[offset..offset + 4], &[9, 9, 9, 255]);
        assert_eq!(snap.dirty, Some(rect(0, 0, 4, 4)));
        assert!(fb.apply(&update(3, (4, 4), rect(3, 3, 1, 1), [7, 7, 7, 255])));
        assert_eq!(fb.snapshot().unwrap().dirty, Some(rect(3, 3, 1, 1)));
    }

    #[test]
    fn out_of_bounds_region_is_dropped() {
        let fb = SharedFramebuffer::default();
        fb.apply(&update(1, (2, 2), rect(1, 1, 5, 5), [1, 1, 1, 255]));
        assert!(fb.snapshot().unwrap().bgra.iter().all(|b| *b == 0));
    }

    #[test]
    fn png_has_rgba_order() {
        let fb = SharedFramebuffer::default();
        fb.apply(&update(
            1,
            (2, 1),
            rect(0, 0, 2, 1),
            [0x10, 0x20, 0x30, 0xFF],
        ));
        let png_bytes = encode_png(&fb.snapshot().unwrap()).unwrap();
        let decoder = png::Decoder::new(std::io::Cursor::new(png_bytes));
        let mut reader = decoder.read_info().unwrap();
        let mut buf = vec![0; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut buf).unwrap();
        assert_eq!((info.width, info.height), (2, 1));
        assert_eq!(&buf[0..4], &[0x30, 0x20, 0x10, 0xFF]);
    }
}
