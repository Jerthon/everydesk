//! Desenho da faixa: fundo escuro translúcido e o aviso em branco, centralizado. Sem toolkit gráfico, porque
//! a sessão do greeter não tem nenhum carregado para este processo.

use anyhow::{Context as _, Result};

/// Altura lógica da faixa, antes da escala do monitor.
pub const BAND_HEIGHT: u32 = 44;
const FONT_PX: f32 = 16.0;
const MIN_FONT_PX: f32 = 12.0;
const PADDING_PX: f32 = 16.0;
/// #0F172A a 90%, pré-multiplicado na ordem de bytes do ARGB8888 do Wayland (B, G, R, A).
const BACKGROUND: [u8; 4] = premultiply(0x0F, 0x17, 0x2A, 0xE6);

pub fn load_font(path: &str) -> Result<fontdue::Font> {
    let bytes = std::fs::read(path).with_context(|| format!("fonte {path}"))?;
    fontdue::Font::from_bytes(bytes, fontdue::FontSettings::default())
        .map_err(|e| anyhow::anyhow!("fonte {path}: {e}"))
}

/// `canvas` tem `width * height` pixels ARGB8888; `scale` é a escala inteira do monitor.
pub fn band(
    canvas: &mut [u8],
    width: u32,
    height: u32,
    scale: u32,
    font: &fontdue::Font,
    text: &str,
) {
    for pixel in canvas.as_chunks_mut::<4>().0 {
        *pixel = BACKGROUND;
    }
    let scale = scale.max(1) as f32;
    let available = width as f32 - 2.0 * PADDING_PX * scale;
    let (px, line) = fit(font, text, FONT_PX * scale, MIN_FONT_PX * scale, available);
    let mut x = ((width as f32 - line_width(font, &line, px)) / 2.0).max(PADDING_PX * scale);
    let (ascent, descent) = font
        .horizontal_line_metrics(px)
        .map_or((px * 0.8, -px * 0.2), |m| (m.ascent, m.descent));
    // Centro vertical da linha (o descent é negativo).
    let baseline = (height as f32 + ascent + descent) / 2.0;
    for c in line.chars() {
        let (metrics, coverage) = font.rasterize(c, px);
        let left = (x + metrics.xmin as f32).round() as i64;
        let top = (baseline - metrics.height as f32 - metrics.ymin as f32).round() as i64;
        blend_white(
            canvas,
            (width, height),
            (left, top),
            (metrics.width, metrics.height),
            &coverage,
        );
        x += metrics.advance_width;
    }
}

/// Diminui a letra até o texto caber; se nem no mínimo couber, corta com reticências.
fn fit(
    font: &fontdue::Font,
    text: &str,
    start_px: f32,
    min_px: f32,
    available: f32,
) -> (f32, String) {
    let mut px = start_px;
    while px > min_px && line_width(font, text, px) > available {
        px -= 1.0;
    }
    if line_width(font, text, px) <= available {
        return (px, text.to_owned());
    }
    let mut chars: Vec<char> = text.chars().collect();
    while chars.pop().is_some() {
        let candidate = format!("{}…", chars.iter().collect::<String>().trim_end());
        if line_width(font, &candidate, px) <= available {
            return (px, candidate);
        }
    }
    (px, String::new())
}

fn line_width(font: &fontdue::Font, text: &str, px: f32) -> f32 {
    text.chars()
        .map(|c| font.metrics(c, px).advance_width)
        .sum()
}

/// Texto branco sobre o fundo: com cobertura `a`, a fonte pré-multiplicada vale `a` em todos os canais.
fn blend_white(
    canvas: &mut [u8],
    (width, height): (u32, u32),
    (left, top): (i64, i64),
    (glyph_w, glyph_h): (usize, usize),
    coverage: &[u8],
) {
    for gy in 0..glyph_h {
        let y = top + gy as i64;
        if y < 0 || y >= i64::from(height) {
            continue;
        }
        for gx in 0..glyph_w {
            let x = left + gx as i64;
            let a = u32::from(coverage[gy * glyph_w + gx]);
            if a == 0 || x < 0 || x >= i64::from(width) {
                continue;
            }
            let i = ((y as usize) * width as usize + x as usize) * 4;
            for channel in &mut canvas[i..i + 4] {
                *channel = (a + u32::from(*channel) * (255 - a) / 255) as u8;
            }
        }
    }
}

const fn premultiply(r: u8, g: u8, b: u8, a: u8) -> [u8; 4] {
    [scaled(b, a), scaled(g, a), scaled(r, a), a]
}

const fn scaled(channel: u8, alpha: u8) -> u8 {
    (channel as u16 * alpha as u16 / 255) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fonte do sistema de teste; sem fontconfig o teste não tem o que medir.
    fn system_font() -> Option<fontdue::Font> {
        let out = std::process::Command::new("fc-match")
            .args(["-f", "%{file}", "sans-serif"])
            .output()
            .ok()?;
        load_font(String::from_utf8_lossy(&out.stdout).trim()).ok()
    }

    #[test]
    fn long_text_shrinks_then_gets_an_ellipsis() {
        let Some(font) = system_font() else {
            return;
        };
        let text = "Acesso remoto em andamento na sessão de Maria desde 14:32.";
        let (px, line) = fit(&font, text, 16.0, 12.0, 10_000.0);
        assert_eq!((px, line.as_str()), (16.0, text));
        let narrow = line_width(&font, text, 14.0);
        let (px, line) = fit(&font, text, 16.0, 12.0, narrow);
        assert!((12.0..=14.0).contains(&px));
        assert_eq!(line, text);
        let (px, line) = fit(&font, text, 16.0, 12.0, 120.0);
        assert_eq!(px, 12.0);
        assert!(line.ends_with('…') && line_width(&font, &line, px) <= 120.0);
    }

    #[test]
    fn band_is_background_with_white_text_in_the_middle() {
        let Some(font) = system_font() else {
            return;
        };
        let (width, height) = (800, BAND_HEIGHT);
        let mut canvas = vec![0u8; (width * height * 4) as usize];
        band(
            &mut canvas,
            width,
            height,
            1,
            &font,
            "Acesso remoto em andamento",
        );
        assert_eq!(&canvas[0..4], &BACKGROUND, "canto sem texto");
        let row = (height / 2) as usize * width as usize * 4;
        let bright = canvas[row..row + width as usize * 4]
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|p| p[2] > 0xC0)
            .count();
        assert!(bright > 10, "texto claro na linha do meio");
    }
}
