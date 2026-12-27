use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use image::codecs::png::{CompressionType, FilterType, PngEncoder};
use image::{ExtendedColorType, ImageEncoder};

// BT.601 em faixa limitada, que é o que placas de captura UVC entregam em YUYV.
pub fn yuyv_to_rgb(data: &[u8], width: usize, height: usize, stride: usize) -> Result<Vec<u8>> {
    ensure!(width.is_multiple_of(2), "largura YUYV deve ser par");
    ensure!(stride >= width * 2, "stride menor que a linha YUYV");
    let needed = if height == 0 {
        0
    } else {
        stride * (height - 1) + width * 2
    };
    ensure!(
        data.len() >= needed,
        "frame YUYV truncado: {} de {needed} bytes",
        data.len()
    );
    let mut rgb = Vec::with_capacity(width * height * 3);
    for y in 0..height {
        for quad in data[y * stride..y * stride + width * 2].as_chunks::<4>().0 {
            push_rgb(&mut rgb, quad[0], quad[1], quad[3]);
            push_rgb(&mut rgb, quad[2], quad[1], quad[3]);
        }
    }
    Ok(rgb)
}

fn push_rgb(out: &mut Vec<u8>, y: u8, u: u8, v: u8) {
    let c = 298 * (i32::from(y) - 16);
    let d = i32::from(u) - 128;
    let e = i32::from(v) - 128;
    let channel = |x: i32| ((x + 128) >> 8).clamp(0, 255) as u8;
    out.extend([
        channel(c + 409 * e),
        channel(c - 100 * d - 208 * e),
        channel(c + 516 * d),
    ]);
}

// Compressão rápida: na captura o gargalo é acompanhar a taxa de quadros, não o tamanho em disco.
pub fn write_png_fast(path: &Path, rgb: &[u8], width: u32, height: u32) -> Result<()> {
    let mut writer =
        BufWriter::new(File::create(path).with_context(|| format!("criando {}", path.display()))?);
    PngEncoder::new_with_quality(&mut writer, CompressionType::Fast, FilterType::Sub)
        .write_image(rgb, width, height, ExtendedColorType::Rgb8)
        .with_context(|| format!("codificando {}", path.display()))?;
    // Sem flush explícito, um erro de disco no drop do BufWriter passaria em silêncio.
    writer
        .flush()
        .with_context(|| format!("gravando {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yuyv_preto_branco_e_stride() {
        let stride = 8;
        let data = [
            16, 128, 235, 128, 0xAA, 0xAA, 0xAA, 0xAA, 81, 90, 81, 240, 0xAA, 0xAA, 0xAA, 0xAA,
        ];
        let rgb = yuyv_to_rgb(&data, 2, 2, stride).unwrap();
        assert_eq!(&rgb[0..3], &[0, 0, 0]);
        assert_eq!(&rgb[3..6], &[255, 255, 255]);
        let red = &rgb[6..9];
        assert!(red[0] > 240 && red[1] < 10 && red[2] < 10, "{red:?}");
    }

    #[test]
    fn yuyv_rejeita_largura_impar_e_frame_truncado() {
        assert!(yuyv_to_rgb(&[0; 12], 3, 1, 6).is_err());
        assert!(yuyv_to_rgb(&[0; 7], 2, 2, 4).is_err());
    }

    #[test]
    fn png_rapido_volta_identico() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.png");
        let rgb: Vec<u8> = (0..4 * 3 * 3).map(|i| (i * 7) as u8).collect();
        write_png_fast(&path, &rgb, 4, 3).unwrap();
        let back = image::open(&path).unwrap().to_rgb8();
        assert_eq!(back.as_raw(), &rgb);
    }
}
