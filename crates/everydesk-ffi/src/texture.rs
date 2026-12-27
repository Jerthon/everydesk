//! Buffer duplo RGBA para as texturas de pixel do Flutter (T-112).
//!
//! `FlPixelBufferTexture` (Linux) e `PixelBufferTexture` (Windows) só aceitam RGBA, e o motor
//! entrega BGRA. Converter o quadro inteiro custaria vários ms em 1080p; aqui cada buffer guarda a
//! área que ficou para trás e só ela é convertida na próxima aquisição.

use everydesk_client_core::FrameView;
use everydesk_client_core::everydesk_rdp::Rect;

/// Quadro pronto para o runner; o ponteiro vale até a próxima aquisição ou o fechamento.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Acquired {
    pub data: *const u8,
    pub width: u32,
    pub height: u32,
    pub seq: u64,
}

#[derive(Debug, Default)]
pub(crate) struct TextureBuffers {
    buffers: [Vec<u8>; 2],
    /// Área desatualizada de cada buffer em relação à superfície do motor.
    stale: [Option<Rect>; 2],
    /// Buffer entregue ao motor gráfico e ainda não liberado; não pode ser escrito.
    busy: [bool; 2],
    front: Option<usize>,
    width: u16,
    height: u16,
    seq: u64,
}

impl TextureBuffers {
    /// Chamado pelo runner quando o motor gráfico terminou de usar o último buffer entregue.
    pub fn release(&mut self) {
        self.busy = [false; 2];
    }

    /// Promove o buffer de trás atualizado; sem quadro novo, devolve o mesmo da frente.
    pub fn acquire(&mut self, view: Option<FrameView<'_>>) -> Option<Acquired> {
        if let Some(view) = view {
            self.absorb(&view);
            let back = match self.front {
                Some(front) => 1 - front,
                None => usize::from(self.busy[0]),
            };
            if !self.busy[back] {
                self.refresh(back, &view);
                self.front = Some(back);
                self.seq = view.seq;
            }
        }
        let front = self.front?;
        self.busy[front] = true;
        Some(Acquired {
            data: self.buffers[front].as_ptr(),
            width: u32::from(self.width),
            height: u32::from(self.height),
            seq: self.seq,
        })
    }

    fn refresh(&mut self, index: usize, view: &FrameView<'_>) {
        let len = usize::from(view.width) * usize::from(view.height) * 4;
        if self.buffers[index].len() != len {
            self.buffers[index].clear();
            self.buffers[index].resize(len, 0);
            self.stale[index] = Some(full_rect(view));
        }
        if let Some(area) = self.stale[index].take() {
            convert_region(view, area, &mut self.buffers[index]);
        }
    }

    fn absorb(&mut self, view: &FrameView<'_>) {
        if (view.width, view.height) != (self.width, self.height) {
            self.width = view.width;
            self.height = view.height;
            self.stale = [Some(full_rect(view)); 2];
            // A frente tem o tamanho antigo e não pode mais ser entregue.
            self.front = None;
            return;
        }
        if let Some(dirty) = view.dirty {
            for stale in &mut self.stale {
                *stale = Some(stale.map_or(dirty, |s| s.union(dirty)));
            }
        }
    }
}

fn full_rect(view: &FrameView<'_>) -> Rect {
    Rect {
        x: 0,
        y: 0,
        width: view.width,
        height: view.height,
    }
}

/// BGRA → RGBA só na região, com o buffer de destino do mesmo tamanho da superfície.
fn convert_region(view: &FrameView<'_>, area: Rect, dst: &mut [u8]) {
    let stride = usize::from(view.width) * 4;
    let right = area.right().min(view.width);
    let bottom = area.bottom().min(view.height);
    if area.x >= right || area.y >= bottom || dst.len() != view.bgra.len() {
        return;
    }
    let start_col = usize::from(area.x) * 4;
    let end_col = usize::from(right) * 4;
    for row in usize::from(area.y)..usize::from(bottom) {
        let range = row * stride + start_col..row * stride + end_col;
        let src = &view.bgra[range.clone()];
        let out = &mut dst[range];
        for (s, d) in src
            .as_chunks::<4>()
            .0
            .iter()
            .zip(out.as_chunks_mut::<4>().0)
        {
            d[0] = s[2];
            d[1] = s[1];
            d[2] = s[0];
            d[3] = s[3];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(width: u16, height: u16, seq: u64, dirty: Option<Rect>, bgra: &[u8]) -> FrameView<'_> {
        FrameView {
            width,
            height,
            seq,
            dirty,
            bgra,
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

    fn pixels(acquired: Acquired) -> Vec<u8> {
        let len = acquired.width as usize * acquired.height as usize * 4;
        // SAFETY: o ponteiro vem de um Vec vivo dentro de `TextureBuffers` com esse tamanho.
        #[allow(unsafe_code)]
        unsafe {
            std::slice::from_raw_parts(acquired.data, len).to_vec()
        }
    }

    #[test]
    fn first_frame_converts_everything_to_rgba() {
        let mut t = TextureBuffers::default();
        let bgra = [1, 2, 3, 255].repeat(4);
        let a = t
            .acquire(Some(view(2, 2, 1, Some(rect(0, 0, 2, 2)), &bgra)))
            .unwrap();
        assert_eq!((a.width, a.height, a.seq), (2, 2, 1));
        assert_eq!(&pixels(a)[0..4], &[3, 2, 1, 255]);
    }

    #[test]
    fn back_buffer_catches_up_with_both_dirty_areas() {
        let mut t = TextureBuffers::default();
        let mut bgra = [0, 0, 0, 255].repeat(4);
        t.acquire(Some(view(2, 2, 1, Some(rect(0, 0, 2, 2)), &bgra)));
        t.release();
        // Quadro 2 muda o pixel (0,0); vai para o buffer 1.
        bgra[0..4].copy_from_slice(&[10, 20, 30, 255]);
        t.acquire(Some(view(2, 2, 2, Some(rect(0, 0, 1, 1)), &bgra)));
        t.release();
        // Quadro 3 muda o pixel (1,1); o buffer 0 precisa também do (0,0) que perdeu.
        bgra[12..16].copy_from_slice(&[40, 50, 60, 255]);
        let a = t
            .acquire(Some(view(2, 2, 3, Some(rect(1, 1, 1, 1)), &bgra)))
            .unwrap();
        let p = pixels(a);
        assert_eq!(&p[0..4], &[30, 20, 10, 255]);
        assert_eq!(&p[12..16], &[60, 50, 40, 255]);
    }

    #[test]
    fn busy_buffer_is_never_written() {
        let mut t = TextureBuffers::default();
        let bgra = [5, 5, 5, 255].repeat(4);
        let first = t
            .acquire(Some(view(2, 2, 1, Some(rect(0, 0, 2, 2)), &bgra)))
            .unwrap();
        // Sem liberar: o buffer de trás ainda está livre, então o quadro 2 vai para ele.
        let second = t
            .acquire(Some(view(2, 2, 2, Some(rect(0, 0, 1, 1)), &bgra)))
            .unwrap();
        assert_ne!(first.data, second.data);
        // Os dois ocupados: o terceiro quadro espera e a frente continua a mesma.
        let third = t
            .acquire(Some(view(2, 2, 3, Some(rect(0, 0, 1, 1)), &bgra)))
            .unwrap();
        assert_eq!(third.data, second.data);
        assert_eq!(third.seq, 2);
    }

    #[test]
    fn resize_reallocates_and_waits_for_full_conversion() {
        let mut t = TextureBuffers::default();
        let small = [1, 1, 1, 255].repeat(4);
        t.acquire(Some(view(2, 2, 1, Some(rect(0, 0, 2, 2)), &small)));
        t.release();
        let big = [2, 2, 2, 255].repeat(16);
        let a = t.acquire(Some(view(4, 4, 2, None, &big))).unwrap();
        assert_eq!((a.width, a.height), (4, 4));
        assert!(
            pixels(a)
                .as_chunks::<4>()
                .0
                .iter()
                .all(|p| *p == [2, 2, 2, 255])
        );
    }

    /// Medição do ADR-006 (T-003): custo de CPU da entrega de um quadro 1080p à textura.
    /// `cargo test -p everydesk-ffi --release bench_1080p -- --ignored --nocapture`
    #[test]
    #[ignore = "medição de desempenho; rodar em release"]
    fn bench_1080p() {
        let (w, h) = (1920u16, 1080u16);
        let bgra = vec![0x55u8; usize::from(w) * usize::from(h) * 4];
        for (label, dirty) in [
            ("quadro inteiro", rect(0, 0, w, h)),
            ("1/4 da tela", rect(0, 0, w / 2, h / 2)),
            ("janela 800x600", rect(100, 100, 800, 600)),
        ] {
            let mut t = TextureBuffers::default();
            t.acquire(Some(view(w, h, 0, Some(rect(0, 0, w, h)), &bgra)));
            let mut samples = Vec::new();
            for seq in 1..=300u64 {
                t.release();
                let start = std::time::Instant::now();
                let a = t
                    .acquire(Some(view(w, h, seq, Some(dirty), &bgra)))
                    .unwrap();
                samples.push(start.elapsed().as_micros());
                assert_eq!(a.seq, seq);
            }
            samples.sort_unstable();
            println!(
                "{label}: p50 {} µs, p95 {} µs",
                samples[samples.len() / 2],
                samples[samples.len() * 95 / 100]
            );
        }
    }

    #[test]
    fn no_new_frame_returns_current_front() {
        let mut t = TextureBuffers::default();
        assert!(t.acquire(None).is_none());
        let bgra = [9, 9, 9, 255].repeat(4);
        let a = t
            .acquire(Some(view(2, 2, 1, Some(rect(0, 0, 2, 2)), &bgra)))
            .unwrap();
        t.release();
        assert_eq!(t.acquire(None).unwrap().data, a.data);
    }
}
