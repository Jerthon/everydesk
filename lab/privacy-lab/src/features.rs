use image::GrayImage;

pub const THUMB_WIDTH: usize = 128;
pub const THUMB_HEIGHT: usize = 72;

// Diferenças menores que isso viram bit 0: em regiões planas o ruído da
// captura sortearia os bits e duas capturas da mesma tela pareceriam distintas.
const HASH_DEAD_ZONE: f32 = 1.0;

#[derive(Debug, Clone, PartialEq)]
pub struct Features {
    pub dhash: u64,
    pub ahash: u64,
    pub thumb: Vec<u8>,
}

pub fn extract(gray: &GrayImage) -> Features {
    let (w, h) = (gray.width() as usize, gray.height() as usize);
    let pixels = gray.as_raw();
    Features {
        dhash: dhash(&box_downsample(pixels, w, h, 9, 8)),
        ahash: ahash(&box_downsample(pixels, w, h, 8, 8)),
        thumb: box_downsample(pixels, w, h, THUMB_WIDTH, THUMB_HEIGHT)
            .iter()
            .map(|v| v.round() as u8)
            .collect(),
    }
}

// Média por área implementada aqui, e não via filtro de redimensionamento de
// biblioteca, para que os hashes gravados nos modelos não mudem com upgrades.
pub fn box_downsample(src: &[u8], w: usize, h: usize, ow: usize, oh: usize) -> Vec<f32> {
    let mut out = vec![0.0; ow * oh];
    if w == 0 || h == 0 {
        return out;
    }
    for oy in 0..oh {
        let y0 = oy * h / oh;
        let y1 = ((oy + 1) * h / oh).max(y0 + 1);
        for ox in 0..ow {
            let x0 = ox * w / ow;
            let x1 = ((ox + 1) * w / ow).max(x0 + 1);
            let mut sum = 0u64;
            for y in y0..y1 {
                sum += src[y * w + x0..y * w + x1]
                    .iter()
                    .map(|&v| u64::from(v))
                    .sum::<u64>();
            }
            out[oy * ow + ox] = sum as f32 / ((x1 - x0) * (y1 - y0)) as f32;
        }
    }
    out
}

fn dhash(grid: &[f32]) -> u64 {
    let mut bits = 0u64;
    for r in 0..8 {
        for c in 0..8 {
            let (left, right) = (grid[r * 9 + c], grid[r * 9 + c + 1]);
            bits = (bits << 1) | u64::from(left - right > HASH_DEAD_ZONE);
        }
    }
    bits
}

fn ahash(grid: &[f32]) -> u64 {
    let mean = grid.iter().sum::<f32>() / grid.len() as f32;
    grid.iter().fold(0u64, |bits, &v| {
        (bits << 1) | u64::from(v - mean > HASH_DEAD_ZONE)
    })
}

pub fn hamming(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

// Janelas 8x8 com passo 4 (Wang et al., 2004): um SSIM global diluiria uma
// mudança localizada, como uma notificação vazada, na média da tela inteira.
pub fn ssim(a: &[u8], b: &[u8]) -> f64 {
    const WINDOW: usize = 8;
    const STEP: usize = 4;
    const C1: f64 = (0.01 * 255.0) * (0.01 * 255.0);
    const C2: f64 = (0.03 * 255.0) * (0.03 * 255.0);
    assert_eq!(
        a.len(),
        THUMB_WIDTH * THUMB_HEIGHT,
        "miniatura com tamanho inválido"
    );
    assert_eq!(
        b.len(),
        THUMB_WIDTH * THUMB_HEIGHT,
        "miniatura com tamanho inválido"
    );
    let n = (WINDOW * WINDOW) as f64;
    let mut total = 0.0;
    let mut windows = 0usize;
    for y in (0..=THUMB_HEIGHT - WINDOW).step_by(STEP) {
        for x in (0..=THUMB_WIDTH - WINDOW).step_by(STEP) {
            let (mut sa, mut sb, mut saa, mut sbb, mut sab) = (0.0, 0.0, 0.0, 0.0, 0.0);
            for yy in y..y + WINDOW {
                for xx in x..x + WINDOW {
                    let va = f64::from(a[yy * THUMB_WIDTH + xx]);
                    let vb = f64::from(b[yy * THUMB_WIDTH + xx]);
                    sa += va;
                    sb += vb;
                    saa += va * va;
                    sbb += vb * vb;
                    sab += va * vb;
                }
            }
            let (ma, mb) = (sa / n, sb / n);
            let (var_a, var_b, cov) = (saa / n - ma * ma, sbb / n - mb * mb, sab / n - ma * mb);
            total += ((2.0 * ma * mb + C1) * (2.0 * cov + C2))
                / ((ma * ma + mb * mb + C1) * (var_a + var_b + C2));
            windows += 1;
        }
    }
    total / windows as f64
}

// Fração de pixels acima do limiar: o máximo puro reprovaria por um único pixel
// de ruído e a média aprovaria um cursor da sessão protegida sobre fundo preto.
pub fn bright_fraction(gray: &GrayImage, luma_max: u8) -> f64 {
    let pixels = gray.as_raw();
    if pixels.is_empty() {
        return 0.0;
    }
    pixels.iter().filter(|&&v| v > luma_max).count() as f64 / pixels.len() as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gray(w: u32, h: u32, f: impl Fn(u32, u32) -> u8) -> GrayImage {
        GrayImage::from_fn(w, h, |x, y| image::Luma([f(x, y)]))
    }

    #[test]
    fn imagem_plana_tem_hashes_zerados_mesmo_com_ruido_leve() {
        let flat = extract(&gray(320, 180, |_, _| 128));
        assert_eq!((flat.dhash, flat.ahash), (0, 0));
        let noisy = extract(&gray(320, 180, |x, y| 128 + ((x * 7 + y * 13) % 3) as u8));
        assert_eq!((noisy.dhash, noisy.ahash), (0, 0));
    }

    #[test]
    fn gradiente_horizontal_produz_bits_do_dhash() {
        let f = extract(&gray(900, 800, |x, _| 255 - (x * 255 / 899) as u8));
        assert_eq!(f.dhash, u64::MAX);
        assert_eq!(hamming(f.dhash, 0), 64);
    }

    #[test]
    fn ssim_identico_e_diferente() {
        let a = extract(&gray(256, 144, |x, y| ((x ^ y) & 0xFF) as u8)).thumb;
        let b = extract(&gray(256, 144, |x, _| (x & 0xFF) as u8)).thumb;
        assert!((ssim(&a, &a) - 1.0).abs() < 1e-9);
        assert!(ssim(&a, &b) < 0.5);
    }

    #[test]
    fn downsample_preserva_media_e_aceita_imagem_menor_que_a_grade() {
        let src = [10u8, 20, 30, 40];
        assert_eq!(box_downsample(&src, 2, 2, 1, 1), vec![25.0]);
        assert_eq!(box_downsample(&src, 2, 2, 4, 4).len(), 16);
        assert_eq!(box_downsample(&[], 0, 0, 2, 2), vec![0.0; 4]);
    }

    #[test]
    fn fracao_clara() {
        let img = gray(100, 100, |x, y| if x < 2 && y < 5 { 255 } else { 5 });
        assert!((bright_fraction(&img, 32) - 0.001).abs() < 1e-12);
    }
}
