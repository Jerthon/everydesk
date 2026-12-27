//! Codificador H.264 do servidor próprio (SPEC §6.18, T-187). A libopenh264 é a do sistema, carregada
//! em tempo de execução: só o binário distribuído pela Cisco tem a licença de patente (Q10), então ela
//! nunca é compilada nem empacotada aqui. A conversão para YUV 4:2:0 usa a BT.709 de faixa cheia, a que
//! o FreeRDP e o mstsc aplicam ao AVC420 do EGFX.
// Só a carga da biblioteca (`load`), a versão dela (`open`), a troca da taxa (`apply_bitrate`) e a
// leitura da saída da 2.4 (`so7`).
#![allow(unsafe_code)]

use std::ffi::{OsStr, c_int};

use anyhow::{Context as _, anyhow, bail};
use openh264::OpenH264API;
use openh264::encoder::{
    BitRate, Encoder as Codec, EncoderConfig, FrameRate, RateControlMode, UsageType, VuiConfig,
};
use openh264::formats::YUVSource;
use openh264_sys2::{
    API as _, ENCODER_OPTION_BITRATE, OpenH264Version, SBitrateInfo, SPATIAL_LAYER_ALL,
};
use yuv::{
    YuvChromaSubsampling, YuvConversionMode, YuvPlanarImageMut, YuvRange, YuvStandardMatrix,
};

/// Bibliotecas na ordem de preferência (T-233). A `.so.8` (OpenH264 2.6 em diante, como a da Cisco no
/// Fedora) tem a ABI das ligações do crate `openh264`; a `.so.7` do Ubuntu 24.04 (2.4) tem a saída
/// lida por `so7`.
pub const SONAMES: [&str; 2] = ["libopenh264.so.8", "libopenh264.so.7"];

/// Formato da saída do codificador.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Abi {
    So8,
    So7,
}

/// A ABI pela versão que a própria biblioteca informa, não pelo nome do arquivo: a das ligações do
/// crate (2.6 em diante) ou a da 2.4, conferida campo a campo. As outras ficam no RemoteFX.
fn abi(version: &OpenH264Version) -> anyhow::Result<Abi> {
    match (version.uMajor, version.uMinor) {
        (2, 6..) => Ok(Abi::So8),
        (2, 4) => Ok(Abi::So7),
        (major, minor) => bail!(
            "OpenH264 {major}.{minor}.{} sem ABI conhecida",
            version.uRevision
        ),
    }
}

/// Teto de quadros por segundo informado ao controle de taxa.
const FRAME_RATE: f32 = 30.0;
/// Piso da taxa pedida: abaixo disso o texto da tela fica ilegível.
pub const MIN_BITRATE: u32 = 100_000;

/// Quadro de 32 bits por pixel na ordem B, G, R e um byte ignorado (BGRx ou BGRA).
pub struct Bgrx<'a> {
    pub data: &'a [u8],
    pub width: u16,
    pub height: u16,
    /// Bytes por linha.
    pub stride: usize,
}

pub struct Encoder {
    codec: Codec,
    /// Tamanho do quadro de entrada.
    width: u16,
    height: u16,
    planes: YuvPlanarImageMut<'static, u8>,
    /// Cópia no tamanho codificado, só para tela fora do múltiplo de 16.
    padded: Vec<u8>,
    /// Taxa pedida para os próximos quadros e a em uso no controle de taxa, até a de criação, que é
    /// também a máxima do OpenH264 (o crate põe as duas iguais).
    bitrate: u32,
    applied: u32,
    /// O crate só inicia o OpenH264 no primeiro quadro; antes disso não há taxa a trocar.
    started: bool,
    abi: Abi,
}

/// Carrega a biblioteca pelo SONAME, na busca normal do carregador dinâmico (no Fedora, o pacote
/// `openh264` do repositório da Cisco, ou o `noopenh264`, que recusa criar o codificador; no Ubuntu, o
/// `libopenh264-7`).
fn load(library: &OsStr) -> anyhow::Result<OpenH264API> {
    // SEGURANÇA: o `from_blob_path` confere o hash contra os binários do GitHub da Cisco, e o do Fedora
    // é compilado no Koji e distribuído pela Cisco, com outro hash. A ABI sai da versão que a biblioteca
    // informa (`abi`): entre os cabeçalhos da 2.4.1 e os da 2.7 só muda o PSNR no fim das estruturas,
    // então as de entrada do crate servem às duas, e a saída da 2.4 cabe na do crate. A biblioteca vem
    // do caminho do sistema, que só o root escreve.
    unsafe { OpenH264API::from_blob_path_unchecked(library) }
        .map_err(|e| anyhow!("{e}"))
        .with_context(|| format!("carregar {}", library.to_string_lossy()))
}

impl Encoder {
    /// Falha sem a biblioteca, com o `noopenh264`, com versão de ABI não conferida ou com tamanho zero.
    pub fn open(library: &OsStr, width: u16, height: u16) -> anyhow::Result<Self> {
        if width == 0 || height == 0 {
            bail!("quadro sem área ({width}x{height})");
        }
        let api = load(library)?;
        // SEGURANÇA: função sem argumentos nem estado, que toda libopenh264 exporta.
        let version = unsafe { api.WelsGetCodecVersion() };
        let bitrate = max_bitrate(width, height);
        let config = EncoderConfig::new()
            .usage_type(UsageType::ScreenContentRealTime)
            .rate_control_mode(RateControlMode::Bitrate)
            .bitrate(BitRate::from_bps(bitrate))
            .max_frame_rate(FrameRate::from_hz(FRAME_RATE))
            // Quadro pulado deixaria a tela do cliente parada no anterior até a próxima mudança.
            .skip_frames(false)
            .vui(VuiConfig::bt709_full());
        let codec = Codec::with_api_config(api, config)
            .map_err(|e| anyhow!("{e}"))
            .context("criar o codificador H.264")?;
        // Depois de criar o codificador, para o `noopenh264` recusar do mesmo jeito qualquer que seja
        // a versão que ele informa.
        let abi = abi(&version).with_context(|| library.to_string_lossy().into_owned())?;
        let (coded_width, coded_height) = coded_size(width, height);
        Ok(Self {
            codec,
            width,
            height,
            planes: YuvPlanarImageMut::alloc(
                u32::from(coded_width),
                u32::from(coded_height),
                YuvChromaSubsampling::Yuv420,
            ),
            padded: Vec::new(),
            bitrate,
            applied: bitrate,
            started: false,
            abi,
        })
    }

    /// Taxa alvo dos próximos quadros, entre `MIN_BITRATE` e a de criação (`max_bitrate`). Muda sem
    /// quadro IDR.
    pub fn set_bitrate(&mut self, bitrate: u32) {
        self.bitrate = bitrate.clamp(MIN_BITRATE, max_bitrate(self.width, self.height));
    }

    pub fn bitrate(&self) -> u32 {
        self.bitrate
    }

    fn apply_bitrate(&mut self) -> anyhow::Result<()> {
        let mut info = SBitrateInfo {
            iLayer: SPATIAL_LAYER_ALL,
            iBitrate: c_int::try_from(self.bitrate).context("taxa de bits")?,
        };
        // SEGURANÇA: o OpenH264 já foi iniciado (`started`), a opção espera um `SBitrateInfo`, que vive
        // até o fim da chamada, e a taxa não passa da máxima com que ele foi criado.
        let status = unsafe {
            self.codec
                .raw_api()
                .set_option(ENCODER_OPTION_BITRATE, (&raw mut info).cast())
        };
        if status != 0 {
            bail!(
                "o OpenH264 recusou a taxa de {} bit/s (código {status})",
                self.bitrate
            );
        }
        self.applied = self.bitrate;
        Ok(())
    }

    /// Tamanho do quadro que o codificador aceita.
    pub fn input_size(&self) -> (u16, u16) {
        (self.width, self.height)
    }

    /// O próximo quadro sai como IDR, que o cliente decodifica sem os anteriores.
    pub fn force_keyframe(&mut self) {
        self.codec.force_intra_frame();
    }

    /// Fluxo Annex B do quadro.
    pub fn encode(&mut self, frame: &Bgrx<'_>) -> anyhow::Result<Vec<u8>> {
        if (frame.width, frame.height) != (self.width, self.height) {
            bail!(
                "quadro {}x{} num codificador de {}x{}",
                frame.width,
                frame.height,
                self.width,
                self.height
            );
        }
        let row = usize::from(frame.width) * 4;
        if frame.stride < row || frame.data.len() < frame.stride * usize::from(frame.height) {
            bail!("quadro menor que o tamanho declarado");
        }
        if self.started && self.bitrate != self.applied {
            self.apply_bitrate()?;
        }
        let (coded_width, coded_height) = coded_size(self.width, self.height);
        let (data, stride) = if (coded_width, coded_height) == (frame.width, frame.height) {
            (frame.data, frame.stride)
        } else {
            pad(frame, coded_width, coded_height, &mut self.padded);
            (self.padded.as_slice(), usize::from(coded_width) * 4)
        };
        let stride = u32::try_from(stride).context("linha do quadro grande demais")?;
        yuv::bgra_to_yuv420(
            &mut self.planes,
            data,
            stride,
            YuvRange::Full,
            YuvStandardMatrix::Bt709,
            YuvConversionMode::Balanced,
        )
        .context("conversão para YUV")?;
        let stream = self
            .codec
            .encode(&Planes(&self.planes))
            .map_err(|e| anyhow!("{e}"))
            .context("codificação H.264")?;
        self.started = true;
        match self.abi {
            Abi::So8 => Ok(stream.to_vec()),
            Abi::So7 => so7::stream(stream.raw_info()),
        }
    }
}

/// Saída do codificador na ABI da `.so.7` (OpenH264 2.4.1). Depois dela, o PSNR (`rPsnr`) entrou no fim
/// de cada camada, e o leitor do crate, com o passo das camadas novas, leria a partir da segunda camada
/// no lugar errado.
mod so7 {
    use std::ffi::{c_int, c_longlong, c_uchar};
    use std::mem::{align_of, offset_of, size_of};

    use anyhow::{Context as _, bail};
    use openh264_sys2::{MAX_LAYER_NUM_OF_FRAME, SFrameBSInfo};

    const MAX_LAYERS: usize = MAX_LAYER_NUM_OF_FRAME as usize;

    /// `SLayerBSInfo` da 2.4.1.
    #[repr(C)]
    struct Layer {
        _temporal_id: c_uchar,
        _spatial_id: c_uchar,
        _quality_id: c_uchar,
        _frame_type: c_int,
        _layer_type: c_uchar,
        _sub_seq_id: c_int,
        nal_count: c_int,
        nal_lengths: *const c_int,
        buffer: *const c_uchar,
    }

    /// `SFrameBSInfo` da 2.4.1.
    #[repr(C)]
    struct Frame {
        layer_count: c_int,
        layers: [Layer; MAX_LAYERS],
        _frame_type: c_int,
        _size: c_int,
        _timestamp: c_longlong,
    }

    // Medidos com o gcc nos cabeçalhos do libopenh264-dev 2.4.1 do Ubuntu 24.04 (x86-64).
    const _: () = {
        assert!(size_of::<Layer>() == 40);
        assert!(offset_of!(Layer, nal_count) == 16);
        assert!(offset_of!(Layer, nal_lengths) == 24);
        assert!(offset_of!(Layer, buffer) == 32);
        assert!(offset_of!(Frame, layers) == 8);
        assert!(size_of::<Frame>() == 5144);
        // A biblioteca grava a estrutura dela no espaço da do crate, que é maior.
        assert!(size_of::<Frame>() <= size_of::<SFrameBSInfo>());
        assert!(align_of::<Frame>() <= align_of::<SFrameBSInfo>());
    };

    /// Fluxo Annex B do quadro que a 2.4 acabou de gravar em `info`.
    pub(super) fn stream(info: &SFrameBSInfo) -> anyhow::Result<Vec<u8>> {
        let frame = std::ptr::from_ref(info).cast::<Frame>();
        // SEGURANÇA: `Frame` cabe em `info` com o mesmo alinhamento (conferido acima), e só se leem
        // campos que a biblioteca gravou neste quadro: o número de camadas e os NALs das contadas.
        let count = unsafe { (&raw const (*frame).layer_count).read() };
        let count = usize::try_from(count)
            .ok()
            .filter(|&count| count <= MAX_LAYERS)
            .with_context(|| format!("{count} camadas no quadro"))?;
        let mut stream = Vec::new();
        for index in 0..count {
            // SEGURANÇA: como acima, com `index` < `count` ≤ `MAX_LAYERS`.
            let (nal_count, nal_lengths, buffer) = unsafe {
                let layer = &raw const (*frame).layers[index];
                (
                    (&raw const (*layer).nal_count).read(),
                    (&raw const (*layer).nal_lengths).read(),
                    (&raw const (*layer).buffer).read(),
                )
            };
            let nal_count = usize::try_from(nal_count).context("NALs da camada")?;
            if nal_count == 0 {
                continue;
            }
            if nal_lengths.is_null() || !nal_lengths.is_aligned() || buffer.is_null() {
                bail!("camada {index} com {nal_count} NALs e sem dados");
            }
            // SEGURANÇA: tamanhos e dados são da biblioteca e valem até o próximo quadro; os NALs da
            // camada ficam em sequência no buffer dela, como o crate também os lê.
            let lengths = unsafe { std::slice::from_raw_parts(nal_lengths, nal_count) };
            let size = lengths
                .iter()
                .try_fold(0_usize, |total, &length| {
                    total.checked_add(usize::try_from(length).ok()?)
                })
                .context("tamanho dos NALs")?;
            stream.extend_from_slice(unsafe { std::slice::from_raw_parts(buffer, size) });
        }
        Ok(stream)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Sem biblioteca: um IDR como a 2.4 grava (SPS e PPS numa camada, o quadro na outra), lido
        /// com o passo de 40 bytes por camada.
        #[test]
        fn layers_are_read_with_the_2_4_stride() {
            let parameter_sets = [0, 0, 0, 1, 0x67, 1, 2, 0, 0, 0, 1, 0x68, 3];
            let parameter_lengths: [c_int; 2] = [7, 6];
            let slice = [0, 0, 0, 1, 0x65, 4, 5, 6];
            let slice_lengths: [c_int; 1] = [8];
            let layer = |lengths: &[c_int], buffer: &[u8]| Layer {
                _temporal_id: 0,
                _spatial_id: 0,
                _quality_id: 0,
                _frame_type: 0,
                _layer_type: 0,
                _sub_seq_id: 0,
                nal_count: c_int::try_from(lengths.len()).unwrap(),
                nal_lengths: lengths.as_ptr(),
                buffer: buffer.as_ptr(),
            };
            let mut info = SFrameBSInfo::default();
            let frame = (&raw mut info).cast::<Frame>();
            // SEGURANÇA: `Frame` cabe em `info` com o mesmo alinhamento.
            unsafe {
                (&raw mut (*frame).layer_count).write(2);
                (&raw mut (*frame).layers[0]).write(layer(&parameter_lengths, &parameter_sets));
                (&raw mut (*frame).layers[1]).write(layer(&slice_lengths, &slice));
            }
            let stream = stream(&info).expect("quadro lido");
            assert_eq!(stream, [&parameter_sets[..], &slice[..]].concat());

            // SEGURANÇA: como acima.
            unsafe { (&raw mut (*frame).layer_count).write(129) };
            assert!(super::stream(&info).is_err(), "mais camadas que o máximo");
        }
    }
}

/// Uns 4 bits por pixel por segundo: texto nítido em tela de escritório sem saturar uma rede local. É a
/// taxa de criação, que a conexão baixa quando a rede ou o cliente não acompanham.
pub fn max_bitrate(width: u16, height: u16) -> u32 {
    (u32::from(width) * u32::from(height))
        .saturating_mul(4)
        .clamp(1_000_000, 20_000_000)
}

/// Tamanho do quadro H.264 e da superfície EGFX de uma tela: múltiplo de 16, o macrobloco. Com só par, o
/// mstsc do Windows 11 chegou a recusar o CreateSurface (erro 0x1108) numa tela de 1388×994 (09/12/2026).
pub fn coded_size(width: u16, height: u16) -> (u16, u16) {
    (
        width.div_ceil(16).saturating_mul(16),
        height.div_ceil(16).saturating_mul(16),
    )
}

/// Copia o quadro para o tamanho codificado repetindo a última coluna e a última linha.
fn pad(frame: &Bgrx<'_>, width: u16, height: u16, out: &mut Vec<u8>) {
    let row = usize::from(frame.width) * 4;
    let padded_row = usize::from(width) * 4;
    out.clear();
    out.reserve(padded_row * usize::from(height));
    for y in 0..usize::from(height) {
        let source = y.min(usize::from(frame.height) - 1) * frame.stride;
        let line = &frame.data[source..source + row];
        out.extend_from_slice(line);
        for _ in frame.width..width {
            out.extend_from_slice(&line[row - 4..]);
        }
    }
}

/// Decodificador da câmera de quem acessa (T-243), da mesma biblioteca do codificador.
pub struct CameraDecoder {
    codec: openh264::decoder::Decoder,
}

impl CameraDecoder {
    /// Falha sem a biblioteca ou com o `noopenh264`, que recusa criar o decodificador.
    pub fn open(library: &OsStr) -> anyhow::Result<Self> {
        let codec = openh264::decoder::Decoder::with_api_config(
            load(library)?,
            openh264::decoder::DecoderConfig::new(),
        )
        .map_err(|e| anyhow!("{e}"))
        .context("criar o decodificador H.264")?;
        Ok(Self { codec })
    }

    /// Uma unidade de acesso (Annex B) em I420 compacto, linha sem sobra, em `out`. Devolve o tamanho do
    /// quadro, ou `None` enquanto o decodificador ainda não tem quadro (só SPS e PPS, por exemplo).
    pub fn decode(
        &mut self,
        unit: &[u8],
        out: &mut Vec<u8>,
    ) -> anyhow::Result<Option<(usize, usize)>> {
        let Some(picture) = self.codec.decode(unit).map_err(|e| anyhow!("{e}"))? else {
            return Ok(None);
        };
        let (width, height) = picture.dimensions();
        let (y_stride, u_stride, v_stride) = picture.strides();
        let (chroma_width, chroma_height) = (width.div_ceil(2), height.div_ceil(2));
        out.clear();
        out.reserve(width * height + 2 * chroma_width * chroma_height);
        for (plane, stride, w, h) in [
            (picture.y(), y_stride, width, height),
            (picture.u(), u_stride, chroma_width, chroma_height),
            (picture.v(), v_stride, chroma_width, chroma_height),
        ] {
            for row in plane.chunks(stride).take(h) {
                let line = row
                    .get(..w)
                    .context("plano do quadro decodificado menor que o tamanho informado")?;
                out.extend_from_slice(line);
            }
        }
        if out.len() != width * height + 2 * chroma_width * chroma_height {
            bail!("quadro decodificado incompleto");
        }
        Ok(Some((width, height)))
    }
}

struct Planes<'a>(&'a YuvPlanarImageMut<'static, u8>);

impl YUVSource for Planes<'_> {
    fn dimensions(&self) -> (usize, usize) {
        (self.0.width as usize, self.0.height as usize)
    }

    fn strides(&self) -> (usize, usize, usize) {
        (
            self.0.y_stride as usize,
            self.0.u_stride as usize,
            self.0.v_stride as usize,
        )
    }

    fn y(&self) -> &[u8] {
        self.0.y_plane.borrow()
    }

    fn u(&self) -> &[u8] {
        self.0.u_plane.borrow()
    }

    fn v(&self) -> &[u8] {
        self.0.v_plane.borrow()
    }
}

#[cfg(test)]
mod tests {
    use openh264::decoder::{Decoder, DecoderConfig};

    use super::*;

    /// A `.so.8` do sistema ou a de `EVERYDESK_OPENH264` (a `.so.7` num Ubuntu 24.04).
    fn library() -> std::ffi::OsString {
        std::env::var_os("EVERYDESK_OPENH264").unwrap_or_else(|| SONAMES[0].into())
    }

    fn version(major: u32, minor: u32, revision: u32) -> OpenH264Version {
        OpenH264Version {
            uMajor: major,
            uMinor: minor,
            uRevision: revision,
            uReserved: 0,
        }
    }

    #[test]
    fn abi_follows_the_reported_version() {
        assert_eq!(abi(&version(2, 4, 1)).unwrap(), Abi::So7);
        assert_eq!(abi(&version(2, 6, 0)).unwrap(), Abi::So8);
        assert_eq!(abi(&version(2, 7, 0)).unwrap(), Abi::So8);
        for (major, minor) in [(2, 3), (2, 5), (1, 8), (3, 0)] {
            let error = abi(&version(major, minor, 0)).unwrap_err();
            assert!(error.to_string().contains("sem ABI conhecida"), "{error}");
        }
    }

    #[test]
    fn frames_are_padded_with_the_last_column_and_row() {
        // 3x3 com o pixel (x, y) valendo [x, y, 0, 0].
        let mut data = Vec::new();
        for y in 0..3u8 {
            for x in 0..3u8 {
                data.extend_from_slice(&[x, y, 0, 0]);
            }
            data.extend_from_slice(&[9; 4]); // sobra da linha, fora do quadro
        }
        let frame = Bgrx {
            data: &data,
            width: 3,
            height: 3,
            stride: 16,
        };
        let (width, height) = coded_size(3, 3);
        assert_eq!((width, height), (16, 16));
        let mut out = Vec::new();
        pad(&frame, width, height, &mut out);
        let pixel = |x: usize, y: usize| &out[(y * 16 + x) * 4..(y * 16 + x) * 4 + 2];
        assert_eq!(out.len(), 16 * 16 * 4);
        assert_eq!(pixel(1, 1), [1, 1]);
        assert_eq!(pixel(15, 0), [2, 0], "coluna repetida");
        assert_eq!(pixel(0, 15), [0, 2], "linha repetida");
        assert_eq!(pixel(15, 15), [2, 2]);
    }

    #[test]
    fn sizes_round_up_to_the_macroblock() {
        assert_eq!(coded_size(1280, 800), (1280, 800));
        assert_eq!(coded_size(1920, 1080), (1920, 1088));
        assert_eq!(coded_size(1388, 994), (1392, 1008));
        assert_eq!(coded_size(1413, 1001), (1424, 1008));
        assert_eq!(coded_size(u16::MAX, 1), (u16::MAX, 16));
    }

    #[test]
    fn bitrate_follows_the_area_within_limits() {
        assert_eq!(max_bitrate(1920, 1080), 1920 * 1080 * 4);
        assert_eq!(max_bitrate(320, 200), 1_000_000);
        assert_eq!(max_bitrate(7680, 4320), 20_000_000);
    }

    /// A taxa nova vale dos quadros seguintes, sem IDR. Tela de escritório com uma área que muda a cada
    /// quadro (ruído, que não comprime): com um quarto da taxa, os quadros encolhem até o teto de
    /// quantização do conteúdo de tela no OpenH264 sem pular quadro (uns 2/3 com a 2.6).
    #[test]
    fn lower_bitrate_shrinks_the_next_frames() {
        if std::env::var_os("EVERYDESK_NOOPENH264").is_some() {
            return;
        }
        let (width, height) = (320_u16, 240_u16);
        let mut encoder = Encoder::open(&library(), width, height)
            .expect("instale o openh264 da Cisco ou rode com EVERYDESK_NOOPENH264=1");
        let mut data = [0x80, 0x80, 0x80, 0xFF].repeat(usize::from(width) * usize::from(height));
        let mut seed = 0x2545_f491_u32;
        let mut average = |encoder: &mut Encoder| {
            let sizes: Vec<usize> = (0..40)
                .map(|_| {
                    for y in 0..64 {
                        let row = &mut data[y * usize::from(width) * 4..][..64 * 4];
                        for byte in row {
                            seed ^= seed << 13;
                            seed ^= seed >> 17;
                            seed ^= seed << 5;
                            *byte = seed as u8;
                        }
                    }
                    let frame = Bgrx {
                        data: &data,
                        width,
                        height,
                        stride: usize::from(width) * 4,
                    };
                    encoder.encode(&frame).expect("quadro codificado").len()
                })
                .collect();
            // Os primeiros dão tempo ao controle de taxa.
            sizes[10..].iter().sum::<usize>() / 30
        };
        let full = average(&mut encoder);
        encoder.set_bitrate(max_bitrate(width, height) / 4);
        let quarter = average(&mut encoder);
        assert!(
            quarter * 4 < full * 3,
            "{quarter} B por quadro com um quarto da taxa, {full} B com ela inteira"
        );

        encoder.set_bitrate(0);
        assert_eq!(encoder.bitrate(), MIN_BITRATE);
        encoder.set_bitrate(u32::MAX);
        assert_eq!(encoder.bitrate(), max_bitrate(width, height));
    }

    #[test]
    fn missing_library_is_an_error_not_a_crash() {
        let error = Encoder::open(OsStr::new("libnaoexiste-everydesk.so.8"), 64, 64)
            .err()
            .expect("sem a biblioteca");
        assert!(format!("{error:#}").contains("libnaoexiste-everydesk.so.8"));
    }

    /// Ponta a ponta com a biblioteca do sistema: a da Cisco codifica; o `noopenh264`
    /// (`EVERYDESK_NOOPENH264=1`, como na CI) carrega mas recusa criar o codificador.
    #[test]
    fn system_library_encodes_or_refuses_cleanly() {
        let opened = Encoder::open(&library(), 66, 34);
        if std::env::var_os("EVERYDESK_NOOPENH264").is_some() {
            let error = opened.err().expect("o noopenh264 não codifica");
            assert!(format!("{error:#}").contains("criar o codificador"));
            return;
        }
        let mut encoder =
            opened.expect("instale o openh264 da Cisco ou rode com EVERYDESK_NOOPENH264=1");
        let data = [0x20, 0x60, 0xC0, 0xFF].repeat(66 * 34);
        let frame = Bgrx {
            data: &data,
            width: 66,
            height: 34,
            stride: 66 * 4,
        };
        encoder.force_keyframe();
        let stream = encoder.encode(&frame).expect("quadro codificado");
        assert!(stream.starts_with(&[0, 0, 0, 1]), "Annex B");
        // NAL 7 (SPS) abre o IDR.
        assert_eq!(stream[4] & 0x1F, 7);
        let odd = Bgrx {
            data: &data[..65 * 33 * 4],
            width: 65,
            height: 33,
            stride: 65 * 4,
        };
        assert!(encoder.encode(&odd).is_err(), "tamanho diferente do aberto");
    }

    /// A câmera do cliente em H.264 chega em I420 compacto, do tamanho do quadro e com a cor dele.
    #[test]
    fn camera_frames_decode_to_tight_i420() {
        if std::env::var_os("EVERYDESK_NOOPENH264").is_some() {
            return;
        }
        let (width, height) = (64_u16, 48_u16);
        let mut encoder = Encoder::open(&library(), width, height)
            .expect("instale o openh264 da Cisco ou rode com EVERYDESK_NOOPENH264=1");
        let mut decoder = CameraDecoder::open(&library()).expect("decodificador");
        // Cinza médio: Y perto de 128 nas duas faixas, U e V em 128.
        let data = [0x80, 0x80, 0x80, 0xFF].repeat(usize::from(width) * usize::from(height));
        let frame = Bgrx {
            data: &data,
            width,
            height,
            stride: usize::from(width) * 4,
        };
        let mut out = Vec::new();
        let unit = encoder.encode(&frame).expect("quadro codificado");
        let size = decoder.decode(&unit, &mut out).expect("fluxo válido");
        assert_eq!(size, Some((64, 48)));
        assert_eq!(out.len(), 64 * 48 * 3 / 2);
        let near = |value: u8, expected: u8| value.abs_diff(expected) <= 8;
        assert!(out[..64 * 48].iter().all(|&y| near(y, 0x80)), "luma");
        assert!(out[64 * 48..].iter().all(|&c| near(c, 0x80)), "croma");
        // Fatia cortada do cliente: erro ou quadro nenhum, nunca pânico.
        let _ = decoder.decode(&[0, 0, 0, 1, 0x65, 0xFF], &mut out);
    }

    /// O fluxo volta inteiro pelo decodificador da mesma biblioteca, do IDR aos quadros P seguintes.
    /// Com a `.so.7`, confere a leitura da saída na ABI dela (`so7`).
    #[test]
    fn encoded_frames_decode_back() {
        if std::env::var_os("EVERYDESK_NOOPENH264").is_some() {
            return;
        }
        let (width, height) = (100_u16, 60_u16);
        let mut encoder = Encoder::open(&library(), width, height)
            .expect("instale o openh264 da Cisco ou rode com EVERYDESK_NOOPENH264=1");
        let mut decoder =
            Decoder::with_api_config(load(&library()).unwrap(), DecoderConfig::new()).unwrap();
        let mut data = [0x30, 0x90, 0xE0, 0xFF].repeat(usize::from(width) * usize::from(height));
        for shade in [0x10_u8, 0x50, 0x90, 0xD0] {
            data[..usize::from(width) * 4 * 8].fill(shade);
            let frame = Bgrx {
                data: &data,
                width,
                height,
                stride: usize::from(width) * 4,
            };
            let stream = encoder.encode(&frame).expect("quadro codificado");
            let picture = decoder
                .decode(&stream)
                .expect("fluxo válido")
                .expect("quadro completo");
            assert_eq!(picture.dimensions(), (112, 64), "tamanho codificado");
        }
    }
}
