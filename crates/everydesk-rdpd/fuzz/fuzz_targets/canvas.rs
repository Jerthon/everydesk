#![no_main]
//! Composição dos quadros do portal na tela que vai ao RemoteFX e ao H.264: bitmaps em qualquer posição
//! e formato, inclusive de antes de um redimensionamento, com o contrato da captura (linha de pelo menos
//! `largura * 4` bytes e dados até o fim da última linha). A tela sai coerente para o codificador e igual
//! à de um modelo simples, pixel a pixel.

use std::num::{NonZeroU16, NonZeroUsize};

use arbitrary::{Arbitrary, Unstructured};
use bytes::Bytes;
use everydesk_rdpd::gfx::compose;
use ironrdp_server::{BitmapUpdate, DesktopSize, PixelFormat};
use libfuzzer_sys::fuzz_target;

const FORMATS: [PixelFormat; 8] = [
    PixelFormat::ARgb32,
    PixelFormat::XRgb32,
    PixelFormat::ABgr32,
    PixelFormat::XBgr32,
    PixelFormat::BgrA32,
    PixelFormat::BgrX32,
    PixelFormat::RgbA32,
    PixelFormat::RgbX32,
];

#[derive(Debug)]
struct Input {
    size: DesktopSize,
    bitmaps: Vec<BitmapUpdate>,
}

impl<'a> Arbitrary<'a> for Input {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let size = DesktopSize {
            width: u.int_in_range(1..=96)?,
            height: u.int_in_range(1..=96)?,
        };
        let mut bitmaps = Vec::new();
        for _ in 0..u.int_in_range(0..=6)? {
            // Quadro inteiro do tamanho da tela, como o do portal, ou pedaço em qualquer lugar.
            let whole = u.arbitrary::<bool>()?;
            let (x, y, width, height) = if whole {
                (0, 0, size.width, size.height)
            } else {
                (
                    u.int_in_range(0..=128)?,
                    u.int_in_range(0..=128)?,
                    u.int_in_range(1..=128)?,
                    u.int_in_range(1..=128)?,
                )
            };
            let row = usize::from(width) * 4;
            let stride = row + usize::from(u.int_in_range(0u8..=16)?);
            let len =
                stride * (usize::from(height) - 1) + row + usize::from(u.int_in_range(0u8..=8)?);
            let mut data = vec![0; len];
            u.fill_buffer(&mut data)?;
            bitmaps.push(BitmapUpdate {
                x,
                y,
                width: NonZeroU16::new(width).ok_or(arbitrary::Error::IncorrectFormat)?,
                height: NonZeroU16::new(height).ok_or(arbitrary::Error::IncorrectFormat)?,
                format: *u.choose(&FORMATS)?,
                data: Bytes::from(data),
                stride: NonZeroUsize::new(stride).ok_or(arbitrary::Error::IncorrectFormat)?,
            });
        }
        Ok(Self { size, bitmaps })
    }
}

/// O mesmo desenho, sem atalho: BGRx de linha justa, recorte na borda e cada formato convertido.
fn model(size: DesktopSize, bitmaps: &[BitmapUpdate]) -> Vec<[u8; 4]> {
    let (width, height) = (usize::from(size.width), usize::from(size.height));
    let mut pixels = vec![[0u8; 4]; width * height];
    for bitmap in bitmaps {
        let native = matches!(bitmap.format, PixelFormat::BgrX32 | PixelFormat::BgrA32);
        let [r, g, b, _] = bitmap.format.channel_offsets();
        for row in 0..usize::from(bitmap.height.get()) {
            for column in 0..usize::from(bitmap.width.get()) {
                let (x, y) = (usize::from(bitmap.x) + column, usize::from(bitmap.y) + row);
                if x >= width || y >= height {
                    continue;
                }
                let start = row * bitmap.stride.get() + column * 4;
                let Some(source) = bitmap.data.get(start..start + 4) else {
                    continue;
                };
                pixels[y * width + x] = if native {
                    [source[0], source[1], source[2], source[3]]
                } else {
                    [source[b], source[g], source[r], 0xFF]
                };
            }
        }
    }
    pixels
}

fuzz_target!(|input: Input| {
    let Some(screen) = compose(input.size, &input.bitmaps) else {
        return;
    };
    let (width, height) = (
        usize::from(input.size.width),
        usize::from(input.size.height),
    );
    assert_eq!(
        (screen.width.get(), screen.height.get()),
        (input.size.width, input.size.height)
    );
    // O codificador H.264 recusa o quadro sem isto, e o RemoteFX lê a tela inteira.
    let stride = screen.stride.get();
    assert!(stride >= width * 4, "stride {stride} < {}", width * 4);
    assert!(
        screen.data.len() >= stride * height,
        "{} < {}",
        screen.data.len(),
        stride * height
    );
    let expected = model(input.size, &input.bitmaps);
    for y in 0..height {
        for x in 0..width {
            let start = y * stride + x * 4;
            assert_eq!(
                screen.data[start..start + 4],
                expected[y * width + x],
                "pixel {x},{y}"
            );
        }
    }
});
