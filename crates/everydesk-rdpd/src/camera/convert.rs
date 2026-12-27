//! Amostras da câmera do cliente em I420 compacto (linha sem sobra), o formato da câmera virtual. O
//! I420 sai na faixa limitada da BT.601, a das webcams: o JPEG, de faixa cheia, é comprimido para ela.

use std::borrow::Cow;
use std::ffi::OsString;

use anyhow::{Context as _, bail, ensure};
use everydesk_rdpecam::{Format, MediaType};
use zune_jpeg::JpegDecoder;
use zune_jpeg::zune_core::bytestream::ZCursor;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;

use super::{MAX_HEIGHT, MAX_WIDTH};

/// Bytes de um quadro I420 de tamanho par.
pub fn i420_size(width: usize, height: usize) -> usize {
    width * height * 3 / 2
}

pub struct Converter {
    /// Onde procurar a libopenh264, na ordem do servidor.
    libraries: Vec<OsString>,
    h264: Option<everydesk_h264::CameraDecoder>,
    /// Quadro decodificado antes do recorte ou da compressão de faixa.
    scratch: Vec<u8>,
}

impl Converter {
    pub fn new(libraries: Vec<OsString>) -> Self {
        Self {
            libraries,
            h264: None,
            scratch: Vec::new(),
        }
    }

    /// Stream novo: o H.264 recomeça do IDR, sem referência do anterior.
    pub fn reset(&mut self) {
        self.h264 = None;
    }

    /// `Ok(false)`: a amostra ainda não forma quadro (H.264 só com SPS e PPS).
    pub fn convert(
        &mut self,
        media: &MediaType,
        sample: &[u8],
        out: &mut Vec<u8>,
    ) -> anyhow::Result<bool> {
        let (width, height) = (media.width as usize, media.height as usize);
        ensure!(
            width > 0 && height > 0 && width.is_multiple_of(2) && height.is_multiple_of(2),
            "tamanho {width}x{height} fora do I420"
        );
        match media.format {
            Format::I420 => {
                let size = i420_size(width, height);
                let frame = sample.get(..size).context("quadro I420 cortado")?;
                out.clear();
                out.extend_from_slice(frame);
            }
            Format::NV12 => nv12(sample, width, height, out)?,
            Format::YUY2 => yuy2(sample, width, height, out)?,
            Format::MJPG => self.mjpg(sample, width, height, out)?,
            Format::H264 => return self.h264(sample, width, height, out),
            other => bail!("formato {other:?} sem conversão"),
        }
        Ok(true)
    }

    fn mjpg(
        &mut self,
        sample: &[u8],
        width: usize,
        height: usize,
        out: &mut Vec<u8>,
    ) -> anyhow::Result<()> {
        let jpeg = with_huffman_tables(sample);
        let options = DecoderOptions::default()
            .set_max_width(MAX_WIDTH as usize)
            .set_max_height(MAX_HEIGHT as usize)
            .jpeg_set_out_colorspace(ColorSpace::YCbCr);
        let mut decoder = JpegDecoder::new_with_options(ZCursor::new(jpeg.as_ref()), options);
        decoder.decode_headers().context("cabeçalho do JPEG")?;
        let info = decoder.info().context("JPEG sem informação")?;
        ensure!(
            (usize::from(info.width), usize::from(info.height)) == (width, height),
            "JPEG de {}x{}, esperado {width}x{height}",
            info.width,
            info.height
        );
        self.scratch.resize(width * height * 3, 0);
        decoder.decode_into(&mut self.scratch).context("JPEG")?;
        ycbcr_full_to_i420(&self.scratch, width, height, out);
        Ok(())
    }

    fn h264(
        &mut self,
        sample: &[u8],
        width: usize,
        height: usize,
        out: &mut Vec<u8>,
    ) -> anyhow::Result<bool> {
        if self.h264.is_none() {
            let mut failures = Vec::new();
            for library in &self.libraries {
                match everydesk_h264::CameraDecoder::open(library) {
                    Ok(decoder) => {
                        self.h264 = Some(decoder);
                        break;
                    }
                    Err(e) => failures.push(format!("{e:#}")),
                }
            }
            if self.h264.is_none() {
                bail!("sem decodificador H.264: {}", failures.join("; "));
            }
        }
        let Some(decoder) = self.h264.as_mut() else {
            return Ok(false);
        };
        let Some((decoded_width, decoded_height)) = decoder.decode(sample, &mut self.scratch)?
        else {
            return Ok(false);
        };
        ensure!(
            decoded_width >= width && decoded_height >= height,
            "H.264 de {decoded_width}x{decoded_height}, esperado {width}x{height}"
        );
        crop_i420(
            &self.scratch,
            decoded_width,
            decoded_height,
            width,
            height,
            out,
        );
        Ok(true)
    }
}

fn nv12(sample: &[u8], width: usize, height: usize, out: &mut Vec<u8>) -> anyhow::Result<()> {
    let luma = width * height;
    let frame = sample
        .get(..i420_size(width, height))
        .context("quadro NV12 cortado")?;
    let (y, uv) = frame.split_at(luma);
    out.clear();
    out.reserve(frame.len());
    out.extend_from_slice(y);
    out.extend(uv.iter().step_by(2));
    out.extend(uv.iter().skip(1).step_by(2));
    Ok(())
}

/// 4:2:2 empacotado (Y0 U Y1 V) para 4:2:0: o croma de cada par de linhas é a média das duas.
fn yuy2(sample: &[u8], width: usize, height: usize, out: &mut Vec<u8>) -> anyhow::Result<()> {
    let row = width * 2;
    let frame = sample.get(..row * height).context("quadro YUY2 cortado")?;
    let (chroma_width, luma) = (width / 2, width * height);
    out.clear();
    out.resize(i420_size(width, height), 0);
    let (y_plane, chroma) = out.split_at_mut(luma);
    let (u_plane, v_plane) = chroma.split_at_mut(luma / 4);
    for (pair, rows) in frame.chunks_exact(row * 2).enumerate() {
        let (top, bottom) = rows.split_at(row);
        for (line, source) in [top, bottom].into_iter().enumerate() {
            let target = &mut y_plane[(pair * 2 + line) * width..][..width];
            for (y, pixel) in target.iter_mut().zip(source.iter().step_by(2)) {
                *y = *pixel;
            }
        }
        let u = &mut u_plane[pair * chroma_width..][..chroma_width];
        let v = &mut v_plane[pair * chroma_width..][..chroma_width];
        for (i, (a, b)) in top
            .as_chunks::<4>()
            .0
            .iter()
            .zip(bottom.as_chunks::<4>().0)
            .enumerate()
        {
            u[i] = average(a[1], b[1]);
            v[i] = average(a[3], b[3]);
        }
    }
    Ok(())
}

fn average(a: u8, b: u8) -> u8 {
    ((u16::from(a) + u16::from(b)).div_ceil(2)) as u8
}

/// YCbCr intercalado de faixa cheia (JPEG) para I420 de faixa limitada; croma pela média de 2×2.
fn ycbcr_full_to_i420(ycc: &[u8], width: usize, height: usize, out: &mut Vec<u8>) {
    let luma_range = |v: u8| (16 + (u32::from(v) * 219 + 127) / 255) as u8;
    let chroma_range = |sum: u32| {
        // Média de quatro amostras levada de 0..255 para 16..240 em torno de 128.
        let mean = (sum + 2) / 4;
        (16 + (mean * 224 + 127) / 255) as u8
    };
    let (chroma_width, luma) = (width / 2, width * height);
    out.clear();
    out.resize(i420_size(width, height), 0);
    let (y_plane, chroma) = out.split_at_mut(luma);
    let (u_plane, v_plane) = chroma.split_at_mut(luma / 4);
    for (target, pixel) in y_plane.iter_mut().zip(ycc.as_chunks::<3>().0) {
        *target = luma_range(pixel[0]);
    }
    for (pair, rows) in ycc.chunks_exact(width * 6).enumerate() {
        let (top, bottom) = rows.split_at(width * 3);
        for (i, (a, b)) in top
            .as_chunks::<6>()
            .0
            .iter()
            .zip(bottom.as_chunks::<6>().0)
            .enumerate()
        {
            let sum = |offset: usize| {
                u32::from(a[offset])
                    + u32::from(a[offset + 3])
                    + u32::from(b[offset])
                    + u32::from(b[offset + 3])
            };
            u_plane[pair * chroma_width + i] = chroma_range(sum(1));
            v_plane[pair * chroma_width + i] = chroma_range(sum(2));
        }
    }
}

/// Recorte do canto superior esquerdo: o H.264 sem `frame_cropping` vem no múltiplo de 16.
fn crop_i420(
    frame: &[u8],
    width: usize,
    height: usize,
    to_width: usize,
    to_height: usize,
    out: &mut Vec<u8>,
) {
    out.clear();
    out.reserve(i420_size(to_width, to_height));
    let (luma, chroma_width) = (width * height, width / 2);
    let planes = [
        (&frame[..luma], width, to_width, to_height),
        (
            &frame[luma..luma + luma / 4],
            chroma_width,
            to_width / 2,
            to_height / 2,
        ),
        (
            &frame[luma + luma / 4..],
            chroma_width,
            to_width / 2,
            to_height / 2,
        ),
    ];
    for (plane, stride, w, h) in planes {
        for row in plane.chunks(stride).take(h) {
            out.extend_from_slice(&row[..w]);
        }
    }
}

/// As tabelas de Huffman da norma (JPEG, anexo K.3): (classe e destino, contagem por tamanho, símbolos).
const STANDARD_TABLES: [(u8, [u8; 16], &[u8]); 4] = [
    (
        0x00,
        [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0],
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
    ),
    (
        0x01,
        [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0],
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
    ),
    (
        0x10,
        [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7D],
        &AC_LUMA,
    ),
    (
        0x11,
        [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77],
        &AC_CHROMA,
    ),
];

#[rustfmt::skip]
const AC_LUMA: [u8; 162] = [
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
    0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08, 0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0,
    0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0A, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2A, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5,
    0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE1, 0xE2,
    0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
    0xF9, 0xFA,
];

#[rustfmt::skip]
const AC_CHROMA: [u8; 162] = [
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
    0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xA1, 0xB1, 0xC1, 0x09, 0x23, 0x33, 0x52, 0xF0,
    0x15, 0x62, 0x72, 0xD1, 0x0A, 0x16, 0x24, 0x34, 0xE1, 0x25, 0xF1, 0x17, 0x18, 0x19, 0x1A, 0x26,
    0x27, 0x28, 0x29, 0x2A, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5,
    0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3,
    0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA,
    0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
    0xF9, 0xFA,
];

/// O MJPEG das câmeras UVC costuma vir sem as tabelas de Huffman (DHT), que valem as da norma: elas
/// entram antes do início dos dados (SOS), como faz o `mjpeg2jpeg` do FFmpeg. JPEG que não dá para
/// percorrer segue como veio, para o decodificador recusar.
fn with_huffman_tables(jpeg: &[u8]) -> Cow<'_, [u8]> {
    const SOI: [u8; 2] = [0xFF, 0xD8];
    if !jpeg.starts_with(&SOI) {
        return Cow::Borrowed(jpeg);
    }
    let mut at = SOI.len();
    loop {
        let (Some(&0xFF), Some(&marker)) = (jpeg.get(at), jpeg.get(at + 1)) else {
            return Cow::Borrowed(jpeg);
        };
        match marker {
            // Preenchimento antes do marcador.
            0xFF => at += 1,
            0xC4 => return Cow::Borrowed(jpeg),
            0xDA => {
                let mut fixed = Vec::with_capacity(jpeg.len() + 420);
                fixed.extend_from_slice(&jpeg[..at]);
                fixed.extend_from_slice(&standard_dht());
                fixed.extend_from_slice(&jpeg[at..]);
                return Cow::Owned(fixed);
            }
            _ => {
                let Some(length) = jpeg.get(at + 2..at + 4) else {
                    return Cow::Borrowed(jpeg);
                };
                at += 2 + usize::from(u16::from_be_bytes([length[0], length[1]]));
            }
        }
    }
}

fn standard_dht() -> Vec<u8> {
    let body: usize = STANDARD_TABLES
        .iter()
        .map(|(_, _, symbols)| 17 + symbols.len())
        .sum();
    let mut segment = vec![0xFF, 0xC4];
    segment.extend_from_slice(&((body + 2) as u16).to_be_bytes());
    for (class, counts, symbols) in STANDARD_TABLES {
        segment.push(class);
        segment.extend_from_slice(&counts);
        segment.extend_from_slice(symbols);
    }
    segment
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 64×48 em 4:2:2, metade esquerda vermelha e direita azul, sem DHT (como o MJPEG de webcam).
    const MJPEG: &[u8] = include_bytes!("../../tests/data/camera-mjpeg-64x48.jpg");

    fn mean(plane: &[u8]) -> u32 {
        plane.iter().map(|&v| u32::from(v)).sum::<u32>() / plane.len() as u32
    }

    /// Médias de Y, U e V das metades esquerda e direita.
    fn halves(frame: &[u8], width: usize, height: usize) -> [[u32; 3]; 2] {
        let luma = width * height;
        let (y, chroma) = frame.split_at(luma);
        let (u, v) = chroma.split_at(luma / 4);
        let half = |plane: &[u8], w: usize, right: bool| -> Vec<u8> {
            plane
                .chunks(w)
                .flat_map(|row| if right { &row[w / 2..] } else { &row[..w / 2] })
                .copied()
                .collect()
        };
        [false, true].map(|right| {
            [
                mean(&half(y, width, right)),
                mean(&half(u, width / 2, right)),
                mean(&half(v, width / 2, right)),
            ]
        })
    }

    fn near(actual: [u32; 3], expected: [u32; 3]) -> bool {
        actual.iter().zip(expected).all(|(a, e)| a.abs_diff(e) <= 6)
    }

    #[test]
    fn webcam_mjpeg_without_huffman_tables_decodes_to_limited_range() {
        assert!(
            !MJPEG.windows(2).any(|w| w == [0xFF, 0xC4]),
            "a amostra não deve ter DHT"
        );
        let mut converter = Converter::new(Vec::new());
        let mut out = Vec::new();
        let media = MediaType::new(Format::MJPG, 64, 48, 30);
        assert!(converter.convert(&media, MJPEG, &mut out).expect("MJPEG"));
        assert_eq!(out.len(), i420_size(64, 48));
        // RGB (220, 30, 30) e (30, 30, 220) na BT.601 de faixa limitada.
        let [left, right] = halves(&out, 64, 48);
        assert!(near(left, [91, 100, 212]), "esquerda {left:?}");
        assert!(near(right, [60, 212, 115]), "direita {right:?}");
    }

    #[test]
    fn jpeg_with_another_size_is_refused() {
        let mut converter = Converter::new(Vec::new());
        let media = MediaType::new(Format::MJPG, 640, 480, 30);
        assert!(converter.convert(&media, MJPEG, &mut Vec::new()).is_err());
        assert!(
            converter
                .convert(&media, &MJPEG[..100], &mut Vec::new())
                .is_err()
        );
        assert!(converter.convert(&media, b"lixo", &mut Vec::new()).is_err());
    }

    #[test]
    fn standard_tables_make_the_418_byte_segment() {
        let dht = standard_dht();
        assert_eq!(dht.len(), 2 + 418);
        assert_eq!(&dht[..4], [0xFF, 0xC4, 0x01, 0xA2]);
        // A tabela que já vem no JPEG não é trocada.
        let with = with_huffman_tables(MJPEG).into_owned();
        assert!(matches!(with_huffman_tables(&with), Cow::Borrowed(_)));
    }

    /// Quadro de 4×2 com cores por coluna, nos três formatos crus.
    #[test]
    fn raw_formats_become_the_same_i420() {
        let expected = [
            10, 20, 30, 40, 11, 21, 31, 41, // Y
            100, 101, // U
            200, 201, // V
        ];
        let yuy2_frame = [
            10, 100, 20, 200, 30, 101, 40, 201, //
            11, 100, 21, 200, 31, 101, 41, 201,
        ];
        let nv12_frame = [10, 20, 30, 40, 11, 21, 31, 41, 100, 200, 101, 201];
        let mut converter = Converter::new(Vec::new());
        for (format, frame) in [
            (Format::YUY2, &yuy2_frame[..]),
            (Format::NV12, &nv12_frame[..]),
            (Format::I420, &expected[..]),
        ] {
            let mut out = Vec::new();
            let media = MediaType::new(format, 4, 2, 30);
            assert!(
                converter
                    .convert(&media, frame, &mut out)
                    .expect("quadro cru")
            );
            assert_eq!(out, expected, "{format:?}");
            assert!(
                converter
                    .convert(&media, &frame[..frame.len() - 1], &mut out)
                    .is_err()
            );
        }
        let odd = MediaType::new(Format::I420, 3, 2, 30);
        assert!(converter.convert(&odd, &expected, &mut Vec::new()).is_err());
        let rgb = MediaType::new(Format::RGB32, 4, 2, 30);
        assert!(converter.convert(&rgb, &[0; 32], &mut Vec::new()).is_err());
    }

    #[test]
    fn yuy2_chroma_is_the_mean_of_the_two_rows() {
        let frame = [0, 10, 0, 50, 0, 20, 0, 60];
        let mut out = Vec::new();
        yuy2(&frame, 2, 2, &mut out).expect("quadro");
        assert_eq!(out, [0, 0, 0, 0, 15, 55]);
    }

    #[test]
    fn padded_h264_frames_are_cropped() {
        // 4×4 decodificado, 2×2 pedido.
        let frame: Vec<u8> = (0..24).collect();
        let mut out = Vec::new();
        crop_i420(&frame, 4, 4, 2, 2, &mut out);
        assert_eq!(out, [0, 1, 4, 5, 16, 20]);
    }
}
