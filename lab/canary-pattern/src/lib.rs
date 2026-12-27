//! Canário visual da bancada de privacidade física.
//!
//! Desenho e detecção ficam no mesmo crate para que `ed-canary-visual` e
//! `ed-privacy-lab` nunca divirjam sobre layout, IDs ou codificação do contador.

pub const MARKER_CELLS: usize = 7;
pub const QUIET_CELLS: usize = 2;
pub const COUNTER_COLS: usize = 8;
pub const COUNTER_ROWS: usize = 6;
// Abaixo de 2 px por célula a amostragem no centro da célula deixa de ser confiável.
pub const MIN_CELL_PX: usize = 2;

// Escolhidos por busca com distância de Hamming mínima 11 entre todos os IDs e
// suas rotações: corrigir 1 bit nunca troca um canto por outro, inclusive em
// monitores em retrato capturados na orientação nativa do painel.
pub const MARKER_IDS: [u32; 4] = [0x191_7565, 0x15b_8a5a, 0x16b_61b0, 0x0f1_9833];

const CELLS_ON_SHORT_SIDE: usize = 48;
const COUNTER_BITS: usize = COUNTER_ROWS * COUNTER_COLS;
const SEGMENT_THRESHOLD: f32 = 128.0;
// Preto e branco do marcador sobrevivem a faixa limitada (16–235) e a MJPEG;
// contraste menor que isso indica outra coisa que não o marcador.
const MIN_CONTRAST: f32 = 64.0;
const BLACK: [u8; 3] = [0, 0, 0];
const WHITE: [u8; 3] = [255, 255, 255];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Corner {
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
}

impl Corner {
    pub const ALL: [Corner; 4] = [
        Corner::TopLeft,
        Corner::TopRight,
        Corner::BottomLeft,
        Corner::BottomRight,
    ];

    pub fn marker_id(self) -> u32 {
        MARKER_IDS[self as usize]
    }

    pub fn name(self) -> &'static str {
        match self {
            Corner::TopLeft => "top-left",
            Corner::TopRight => "top-right",
            Corner::BottomLeft => "bottom-left",
            Corner::BottomRight => "bottom-right",
        }
    }

    // O contador fica sempre do lado voltado para o centro da tela, longe da borda.
    fn counter_on_right(self) -> bool {
        matches!(self, Corner::TopLeft | Corner::BottomLeft)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MarkerHit {
    pub corner: Corner,
    pub clockwise_quarter_turns: u8,
    pub x: f32,
    pub y: f32,
    pub cell_width: f32,
    pub cell_height: f32,
    pub bit_errors: u32,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Detection {
    pub markers: Vec<MarkerHit>,
    pub counter: Option<u32>,
}

impl Detection {
    pub fn found(&self) -> bool {
        !self.markers.is_empty()
    }
}

pub fn cell_size(width: usize, height: usize) -> usize {
    (width.min(height) / CELLS_ON_SHORT_SIDE).max(1)
}

pub fn render_rgb(frame: u32, width: usize, height: usize, rgb: &mut [u8]) {
    assert_eq!(
        rgb.len(),
        width * height * 3,
        "o buffer RGB deve ter largura * altura * 3 bytes"
    );
    if width == 0 || height == 0 {
        return;
    }
    let cell = cell_size(width, height);
    let mut canvas = Canvas { rgb, width, height };
    canvas.background(frame, cell);

    let marker = MARKER_CELLS * cell;
    let quiet = QUIET_CELLS * cell;
    let block = marker + 2 * quiet;
    if width < block || height < block {
        return;
    }
    let counter_fits = width >= 2 * (block + COUNTER_COLS * cell);
    let code = encode_counter(frame);
    for corner in Corner::ALL {
        let (x, y) = marker_origin(corner, width, height, cell);
        canvas.fill(x - quiet, y - quiet, block, block, WHITE);
        canvas.marker(x, y, cell, corner.marker_id());
        if counter_fits {
            let strip_x = if corner.counter_on_right() {
                x + marker + quiet
            } else {
                x - quiet - COUNTER_COLS * cell
            };
            canvas.counter(strip_x, y, cell, code);
        }
    }
}

pub fn detect(luma: &[u8], width: usize, height: usize) -> Detection {
    assert_eq!(
        luma.len(),
        width * height,
        "o buffer de luma deve ter largura * altura bytes"
    );
    let image = LumaImage {
        data: luma,
        width,
        height,
    };
    let found: Vec<(MarkerHit, f32)> = image
        .dark_components()
        .iter()
        .filter_map(|bbox| image.marker_at(bbox))
        .collect();
    // Só a orientação original tem a faixa do contador na posição esperada.
    let counter = found
        .iter()
        .filter(|(hit, _)| hit.clockwise_quarter_turns == 0)
        .find_map(|(hit, threshold)| image.read_counter(hit, *threshold));
    Detection {
        markers: found.into_iter().map(|(hit, _)| hit).collect(),
        counter,
    }
}

fn marker_origin(corner: Corner, width: usize, height: usize, cell: usize) -> (usize, usize) {
    let quiet = QUIET_CELLS * cell;
    let far_x = width - quiet - MARKER_CELLS * cell;
    let far_y = height - quiet - MARKER_CELLS * cell;
    match corner {
        Corner::TopLeft => (quiet, quiet),
        Corner::TopRight => (far_x, quiet),
        Corner::BottomLeft => (quiet, far_y),
        Corner::BottomRight => (far_x, far_y),
    }
}

fn id_bit(id: u32, index: usize) -> bool {
    (id >> (24 - index)) & 1 == 1
}

fn rotate_cw(id: u32) -> u32 {
    let mut out = 0;
    for r in 0..5 {
        for c in 0..5 {
            if id_bit(id, (4 - c) * 5 + r) {
                out |= 1 << (24 - (r * 5 + c));
            }
        }
    }
    out
}

fn match_id(bits: u32) -> Option<(Corner, u8, u32)> {
    let mut best: Option<(Corner, u8, u32)> = None;
    for corner in Corner::ALL {
        let mut id = corner.marker_id();
        for quarter in 0..4u8 {
            let errors = (bits ^ id).count_ones();
            if best.is_none_or(|(_, _, e)| errors < e) {
                best = Some((corner, quarter, errors));
            }
            id = rotate_cw(id);
        }
    }
    best.filter(|&(_, _, errors)| errors <= 1)
}

fn encode_counter(value: u32) -> u64 {
    (u64::from(value) << 16) | u64::from(crc16(&value.to_be_bytes()))
}

fn decode_counter(code: u64) -> Option<u32> {
    let value = (code >> 16) as u32;
    (crc16(&value.to_be_bytes()) == code as u16).then_some(value)
}

fn counter_bit(code: u64, index: usize) -> bool {
    (code >> (COUNTER_BITS - 1 - index)) & 1 == 1
}

// CRC-16/CCITT-FALSE: com valor inicial 0xFFFF, faixas inteiras brancas ou
// pretas não formam palavras válidas e não viram contadores falsos.
fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn cell_color(cx: u64, cy: u64) -> [u8; 3] {
    let mut z = cx.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ cy.wrapping_mul(0xC2B2_AE3D_27D4_EB4F);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    [z as u8, (z >> 8) as u8, (z >> 16) as u8]
}

struct Canvas<'a> {
    rgb: &'a mut [u8],
    width: usize,
    height: usize,
}

impl Canvas<'_> {
    fn fill(&mut self, x: usize, y: usize, w: usize, h: usize, color: [u8; 3]) {
        let x1 = (x + w).min(self.width);
        let y1 = (y + h).min(self.height);
        if x >= x1 {
            return;
        }
        for row in y..y1 {
            let start = (row * self.width + x) * 3;
            let end = (row * self.width + x1) * 3;
            for px in self.rgb[start..end].as_chunks_mut::<3>().0 {
                *px = color;
            }
        }
    }

    fn background(&mut self, frame: u32, cell: usize) {
        // Rolagem lenta em vez de sortear cores a cada frame: mantém a entropia
        // sem flashes de tela inteira, que são risco fotossensível para quem opera a bancada.
        let speed = (cell / 8).max(1) as u64;
        // O módulo limita o deslocamento sem quebrar o alinhamento das células.
        let period = (cell as u64) << 20;
        let shift_x = ((u64::from(frame) * speed) % period) as usize;
        let shift_y = shift_x / 2;
        let stride = self.width * 3;
        for y in 0..self.height {
            let cy = (y + shift_y) / cell;
            if y > 0 && (y - 1 + shift_y) / cell == cy {
                self.rgb
                    .copy_within((y - 1) * stride..y * stride, y * stride);
                continue;
            }
            let row = &mut self.rgb[y * stride..(y + 1) * stride];
            let mut x = 0;
            while x < self.width {
                let cx = (x + shift_x) / cell;
                let end = ((cx + 1) * cell - shift_x).min(self.width);
                let color = cell_color(cx as u64, cy as u64);
                for px in row[x * 3..end * 3].as_chunks_mut::<3>().0 {
                    *px = color;
                }
                x = end;
            }
        }
    }

    fn marker(&mut self, x: usize, y: usize, cell: usize, id: u32) {
        let last = MARKER_CELLS - 1;
        for r in 0..MARKER_CELLS {
            for c in 0..MARKER_CELLS {
                let border = r == 0 || c == 0 || r == last || c == last;
                let dark = border || id_bit(id, (r - 1) * 5 + (c - 1));
                let color = if dark { BLACK } else { WHITE };
                self.fill(x + c * cell, y + r * cell, cell, cell, color);
            }
        }
    }

    fn counter(&mut self, x: usize, y: usize, cell: usize, code: u64) {
        for r in 0..COUNTER_ROWS {
            for c in 0..COUNTER_COLS {
                let color = if counter_bit(code, r * COUNTER_COLS + c) {
                    BLACK
                } else {
                    WHITE
                };
                self.fill(x + c * cell, y + r * cell, cell, cell, color);
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct BBox {
    x0: usize,
    y0: usize,
    x1: usize,
    y1: usize,
    area: usize,
}

impl BBox {
    fn merge(&mut self, other: &BBox) {
        self.x0 = self.x0.min(other.x0);
        self.y0 = self.y0.min(other.y0);
        self.x1 = self.x1.max(other.x1);
        self.y1 = self.y1.max(other.y1);
        self.area += other.area;
    }
}

#[derive(Debug, Clone, Copy)]
struct Grid {
    x: f32,
    y: f32,
    cw: f32,
    ch: f32,
}

impl Grid {
    fn radius(&self) -> usize {
        ((self.cw.min(self.ch) / 4.0) as usize).min(3)
    }
}

struct LumaImage<'a> {
    data: &'a [u8],
    width: usize,
    height: usize,
}

impl LumaImage<'_> {
    fn at(&self, x: usize, y: usize) -> u8 {
        self.data[y * self.width + x]
    }

    fn mean_around(&self, px: f32, py: f32, radius: usize) -> Option<f32> {
        if !(px >= 0.0 && py >= 0.0) {
            return None;
        }
        let (cx, cy) = (px as usize, py as usize);
        if cx >= self.width || cy >= self.height {
            return None;
        }
        let (x0, x1) = (cx.saturating_sub(radius), (cx + radius + 1).min(self.width));
        let (y0, y1) = (
            cy.saturating_sub(radius),
            (cy + radius + 1).min(self.height),
        );
        let mut sum = 0u32;
        for y in y0..y1 {
            sum += self.data[y * self.width + x0..y * self.width + x1]
                .iter()
                .map(|&v| u32::from(v))
                .sum::<u32>();
        }
        Some(sum as f32 / ((x1 - x0) * (y1 - y0)) as f32)
    }

    // Componentes conexos (4-vizinhança) por corridas horizontais: memória
    // proporcional ao número de corridas, não ao de pixels, mesmo em 4K.
    fn dark_components(&self) -> Vec<BBox> {
        let dark = |v: u8| f32::from(v) < SEGMENT_THRESHOLD;
        let mut runs: Vec<(usize, usize)> = Vec::new();
        let mut boxes: Vec<BBox> = Vec::new();
        let mut parent: Vec<usize> = Vec::new();
        let mut prev = 0..0;
        for y in 0..self.height {
            let row = &self.data[y * self.width..(y + 1) * self.width];
            let start = runs.len();
            let mut x = 0;
            while x < self.width {
                if !dark(row[x]) {
                    x += 1;
                    continue;
                }
                let x0 = x;
                while x < self.width && dark(row[x]) {
                    x += 1;
                }
                parent.push(runs.len());
                runs.push((x0, x));
                boxes.push(BBox {
                    x0,
                    y0: y,
                    x1: x,
                    y1: y + 1,
                    area: x - x0,
                });
            }
            let current = start..runs.len();
            let (mut i, mut j) = (prev.start, current.start);
            while i < prev.end && j < current.end {
                let (a, b) = (runs[i], runs[j]);
                if a.0 < b.1 && b.0 < a.1 {
                    union(&mut parent, &mut boxes, i, j);
                }
                if a.1 <= b.1 {
                    i += 1;
                } else {
                    j += 1;
                }
            }
            prev = current;
        }
        let min = MARKER_CELLS * MIN_CELL_PX;
        (0..parent.len())
            .filter(|&i| parent[i] == i)
            .map(|i| boxes[i])
            .filter(|b| b.x1 - b.x0 >= min && b.y1 - b.y0 >= min)
            .collect()
    }

    fn marker_at(&self, bbox: &BBox) -> Option<(MarkerHit, f32)> {
        let (w, h) = (bbox.x1 - bbox.x0, bbox.y1 - bbox.y0);
        if w * 4 < h * 3 || h * 4 < w * 3 {
            return None;
        }
        // A borda sozinha já ocupa 24/49 da caixa; menos que isso não é um quadrado vazado.
        if bbox.area * 100 < w * h * 35 {
            return None;
        }
        let rough = Grid {
            x: bbox.x0 as f32,
            y: bbox.y0 as f32,
            cw: w as f32 / MARKER_CELLS as f32,
            ch: h as f32 / MARKER_CELLS as f32,
        };
        let black = self.mean_around(
            rough.x + 0.5 * rough.cw,
            rough.y + 0.5 * rough.ch,
            rough.radius(),
        )?;
        // Sem zona quieta visível (canário cortado na borda do frame), assume branco pleno.
        let white = self
            .mean_around(
                rough.x + 0.5 * rough.cw,
                rough.y - 0.5 * rough.ch,
                rough.radius(),
            )
            .unwrap_or(255.0);
        if white - black < MIN_CONTRAST {
            return None;
        }
        let threshold = (white + black) / 2.0;
        let grid = self.refine(bbox, &rough, black, white).unwrap_or(rough);
        let radius = grid.radius();
        let dark = |gx: f32, gy: f32| {
            self.mean_around(grid.x + gx * grid.cw, grid.y + gy * grid.ch, radius)
                .map(|mean| mean < threshold)
        };

        let last = MARKER_CELLS - 1;
        let mut border_errors = 0;
        let mut bits = 0u32;
        for r in 0..MARKER_CELLS {
            for c in 0..MARKER_CELLS {
                let is_dark = dark(c as f32 + 0.5, r as f32 + 0.5)?;
                if r == 0 || c == 0 || r == last || c == last {
                    border_errors += u32::from(!is_dark);
                } else {
                    bits = (bits << 1) | u32::from(is_dark);
                }
            }
        }
        if border_errors > 1 {
            return None;
        }

        let mut ring = Vec::with_capacity(32);
        for i in -1..=MARKER_CELLS as i32 {
            ring.push((i, -1));
            ring.push((i, MARKER_CELLS as i32));
        }
        for i in 0..MARKER_CELLS as i32 {
            ring.push((-1, i));
            ring.push((MARKER_CELLS as i32, i));
        }
        let samples: Vec<bool> = ring
            .iter()
            .filter_map(|&(c, r)| dark(c as f32 + 0.5, r as f32 + 0.5))
            .collect();
        let quiet_errors = samples.iter().filter(|&&d| d).count();
        if samples.len() < 16 || quiet_errors > 1 {
            return None;
        }

        let (corner, clockwise_quarter_turns, id_errors) = match_id(bits)?;
        Some((
            MarkerHit {
                corner,
                clockwise_quarter_turns,
                x: grid.x,
                y: grid.y,
                cell_width: grid.cw,
                cell_height: grid.ch,
                bit_errors: border_errors + id_errors,
            },
            threshold,
        ))
    }

    // A caixa delimitadora erra até 1 px; somando a cobertura de escuro ao longo
    // da borda superior e da esquerda obtemos origem e célula com precisão
    // subpixel, o que mantém o contador legível mesmo com o frame reduzido.
    fn refine(&self, bbox: &BBox, rough: &Grid, black: f32, white: f32) -> Option<Grid> {
        let coverage = |v: u8| ((white - f32::from(v)) / (white - black)).clamp(0.0, 1.0);
        let row = (rough.y + 0.5 * rough.ch) as usize;
        let col = (rough.x + 0.5 * rough.cw) as usize;
        if row >= self.height || col >= self.width {
            return None;
        }
        let (mut width, mut x_moment) = (0.0f32, 0.0f32);
        for x in bbox.x0.saturating_sub(1)..(bbox.x1 + 1).min(self.width) {
            let c = coverage(self.at(x, row));
            width += c;
            x_moment += c * (x as f32 + 0.5);
        }
        let (mut height, mut y_moment) = (0.0f32, 0.0f32);
        for y in bbox.y0.saturating_sub(1)..(bbox.y1 + 1).min(self.height) {
            let c = coverage(self.at(col, y));
            height += c;
            y_moment += c * (y as f32 + 0.5);
        }
        let plausible = |measured: f32, rough_size: usize| {
            measured > 0.75 * rough_size as f32 && measured < 1.25 * rough_size as f32 + 2.0
        };
        if !plausible(width, bbox.x1 - bbox.x0) || !plausible(height, bbox.y1 - bbox.y0) {
            return None;
        }
        Some(Grid {
            x: x_moment / width - width / 2.0,
            y: y_moment / height - height / 2.0,
            cw: width / MARKER_CELLS as f32,
            ch: height / MARKER_CELLS as f32,
        })
    }

    fn read_counter(&self, hit: &MarkerHit, threshold: f32) -> Option<u32> {
        let offset = if hit.corner.counter_on_right() {
            (MARKER_CELLS + QUIET_CELLS) as f32
        } else {
            -((QUIET_CELLS + COUNTER_COLS) as f32)
        };
        let grid = Grid {
            x: hit.x + offset * hit.cell_width,
            y: hit.y,
            cw: hit.cell_width,
            ch: hit.cell_height,
        };
        let radius = grid.radius();
        let mut code = 0u64;
        for r in 0..COUNTER_ROWS {
            for c in 0..COUNTER_COLS {
                let mean = self.mean_around(
                    grid.x + (c as f32 + 0.5) * grid.cw,
                    grid.y + (r as f32 + 0.5) * grid.ch,
                    radius,
                )?;
                code = (code << 1) | u64::from(mean < threshold);
            }
        }
        decode_counter(code)
    }
}

fn find(parent: &mut [usize], mut i: usize) -> usize {
    while parent[i] != i {
        parent[i] = parent[parent[i]];
        i = parent[i];
    }
    i
}

fn union(parent: &mut [usize], boxes: &mut [BBox], a: usize, b: usize) {
    let (ra, rb) = (find(parent, a), find(parent, b));
    if ra == rb {
        return;
    }
    let (root, child) = (ra.min(rb), ra.max(rb));
    parent[child] = root;
    let merged = boxes[child];
    boxes[root].merge(&merged);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luma_of(rgb: &[u8]) -> Vec<u8> {
        rgb.as_chunks::<3>()
            .0
            .iter()
            .map(|p| {
                ((77 * u32::from(p[0]) + 150 * u32::from(p[1]) + 29 * u32::from(p[2])) >> 8) as u8
            })
            .collect()
    }

    fn render_luma(frame: u32, width: usize, height: usize) -> Vec<u8> {
        let mut rgb = vec![0; width * height * 3];
        render_rgb(frame, width, height, &mut rgb);
        luma_of(&rgb)
    }

    // Média por área, como fazem placas de captura ao reduzir a resolução.
    fn downscale(src: &[u8], w: usize, h: usize, ow: usize, oh: usize) -> Vec<u8> {
        let mut out = vec![0; ow * oh];
        for oy in 0..oh {
            let (y0, y1) = (oy * h / oh, ((oy + 1) * h / oh).max(oy * h / oh + 1));
            for ox in 0..ow {
                let (x0, x1) = (ox * w / ow, ((ox + 1) * w / ow).max(ox * w / ow + 1));
                let mut sum = 0u32;
                for y in y0..y1 {
                    sum += src[y * w + x0..y * w + x1]
                        .iter()
                        .map(|&v| u32::from(v))
                        .sum::<u32>();
                }
                out[oy * ow + ox] = (sum as f32 / ((x1 - x0) * (y1 - y0)) as f32).round() as u8;
            }
        }
        out
    }

    fn corners(detection: &Detection) -> Vec<Corner> {
        let mut list: Vec<Corner> = detection.markers.iter().map(|m| m.corner).collect();
        list.sort_by_key(|c| *c as usize);
        list
    }

    #[test]
    fn ids_tem_distancia_minima_mesmo_com_rotacoes() {
        let mut all = Vec::new();
        for corner in Corner::ALL {
            let mut id = corner.marker_id();
            for quarter in 0..4 {
                all.push((corner, quarter, id));
                id = rotate_cw(id);
            }
            assert_eq!(
                id,
                corner.marker_id(),
                "quatro rotações devem voltar ao início"
            );
        }
        let mut min = u32::MAX;
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                min = min.min((a.2 ^ b.2).count_ones());
            }
        }
        assert!(min >= 11, "distância mínima {min}");
    }

    #[test]
    fn contador_ida_e_volta_e_crc_rejeita_erros() {
        for value in [0, 1, 59, 0x00FF_FF00, 123_456_789, u32::MAX] {
            let code = encode_counter(value);
            assert_eq!(decode_counter(code), Some(value));
            for bit in 0..COUNTER_BITS {
                assert_eq!(
                    decode_counter(code ^ (1 << bit)),
                    None,
                    "bit {bit} de {value}"
                );
            }
        }
        assert_eq!(decode_counter(0), None, "faixa toda branca não é contador");
        assert_eq!(
            decode_counter((1 << COUNTER_BITS) - 1),
            None,
            "faixa toda preta não é contador"
        );
    }

    #[test]
    fn renderizacao_e_deterministica_e_animada() {
        let a = render_luma(42, 320, 240);
        assert_eq!(a, render_luma(42, 320, 240));
        assert_ne!(a, render_luma(43, 320, 240));
    }

    #[test]
    fn detecta_os_quatro_cantos_e_o_contador() {
        for (w, h) in [
            (1920, 1080),
            (1280, 720),
            (800, 600),
            (600, 1000),
            (320, 240),
        ] {
            for frame in [0, 1, 12_345, u32::MAX] {
                let detection = detect(&render_luma(frame, w, h), w, h);
                assert_eq!(
                    corners(&detection),
                    Corner::ALL.to_vec(),
                    "{w}x{h} frame {frame}"
                );
                assert!(
                    detection
                        .markers
                        .iter()
                        .all(|m| m.clockwise_quarter_turns == 0 && m.bit_errors == 0)
                );
                assert_eq!(detection.counter, Some(frame), "{w}x{h} frame {frame}");
            }
        }
    }

    #[test]
    fn detecta_apos_reducao_de_escala_da_captura() {
        let (w, h) = (1920, 1080);
        let frame = 987_654;
        let full = render_luma(frame, w, h);
        for (ow, oh) in [(1280, 720), (960, 540), (640, 360), (427, 240)] {
            let small = downscale(&full, w, h, ow, oh);
            let detection = detect(&small, ow, oh);
            assert_eq!(corners(&detection), Corner::ALL.to_vec(), "{ow}x{oh}");
            assert_eq!(detection.counter, Some(frame), "{ow}x{oh}");
        }
    }

    #[test]
    fn detecta_canario_em_janela_dentro_de_outra_imagem() {
        let (w, h) = (1280, 720);
        let mut luma = vec![90u8; w * h];
        let (cw, ch, ox, oy) = (400, 300, 333, 211);
        let canary = render_luma(77, cw, ch);
        for y in 0..ch {
            luma[(oy + y) * w + ox..(oy + y) * w + ox + cw]
                .copy_from_slice(&canary[y * cw..(y + 1) * cw]);
        }
        let detection = detect(&luma, w, h);
        assert_eq!(detection.markers.len(), 4);
        assert_eq!(detection.counter, Some(77));
    }

    #[test]
    fn detecta_canario_parcialmente_visivel() {
        let (w, h) = (800, 600);
        let full = render_luma(5, w, h);
        let (cw, ch) = (w / 2, h / 2);
        let mut crop = vec![0u8; cw * ch];
        for y in 0..ch {
            crop[y * cw..(y + 1) * cw].copy_from_slice(&full[y * w..y * w + cw]);
        }
        let detection = detect(&crop, cw, ch);
        assert_eq!(corners(&detection), vec![Corner::TopLeft]);
        assert_eq!(detection.counter, Some(5));
    }

    #[test]
    fn detecta_frame_girado_de_monitor_em_retrato() {
        let (w, h) = (640, 480);
        let src = render_luma(9, w, h);
        let mut rotated = vec![0u8; w * h];
        for y in 0..h {
            for x in 0..w {
                rotated[x * h + (h - 1 - y)] = src[y * w + x];
            }
        }
        let detection = detect(&rotated, h, w);
        assert_eq!(detection.markers.len(), 4);
        assert!(
            detection
                .markers
                .iter()
                .all(|m| m.clockwise_quarter_turns == 1)
        );
    }

    #[test]
    fn imagens_sem_canario_nao_geram_deteccao() {
        let (w, h) = (640, 360);
        let gradient: Vec<u8> = (0..w * h).map(|i| ((i % w) * 255 / w) as u8).collect();
        let mut state = 0x1234_5678u32;
        let noise: Vec<u8> = (0..w * h)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        let checker = |size: usize| -> Vec<u8> {
            (0..w * h)
                .map(|i| {
                    if ((i % w) / size + (i / w) / size).is_multiple_of(2) {
                        20
                    } else {
                        230
                    }
                })
                .collect()
        };
        // Padrão localizador de QR Code: quadrado vazado 7x7 que não pode virar marcador.
        let mut qr = vec![230u8; w * h];
        for r in 0..7 {
            for c in 0..7 {
                let ring = r == 0 || c == 0 || r == 6 || c == 6;
                let center = (2..=4).contains(&r) && (2..=4).contains(&c);
                if ring || center {
                    for y in 0..10 {
                        let row = (100 + r * 10 + y) * w + 100 + c * 10;
                        qr[row..row + 10].fill(20);
                    }
                }
            }
        }
        for (name, img) in [
            ("preto", vec![0u8; w * h]),
            ("branco", vec![255u8; w * h]),
            ("gradiente", gradient),
            ("ruido", noise),
            ("xadrez-4", checker(4)),
            ("xadrez-23", checker(23)),
            ("qr", qr),
        ] {
            assert!(!detect(&img, w, h).found(), "falso positivo em {name}");
        }
    }

    #[test]
    fn tamanhos_degenerados_nao_quebram() {
        for (w, h) in [
            (0, 0),
            (0, 10),
            (1, 1),
            (5, 3),
            (21, 21),
            (30, 500),
            (60, 60),
        ] {
            let luma = render_luma(3, w, h);
            let _ = detect(&luma, w, h);
        }
    }
}
