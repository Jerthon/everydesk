//! MS-RDPECAM, a câmera de quem acessa (T-243): as mensagens do canal de enumeração e dos canais de cada
//! câmera, nos dois sentidos. Inteiros em little-endian; listas sem contador, pelo que sobra da mensagem.

use std::fmt;

/// Canal que o servidor abre e em que o cliente anuncia as câmeras.
pub const ENUMERATOR_CHANNEL: &str = "RDCamera_Device_Enumerator";
/// A versão 2 só soma as propriedades da câmera (brilho, foco), que nenhum lado daqui pede.
pub const MAX_VERSION: u8 = 2;
/// Cabeçalho de toda mensagem: versão e tipo.
pub const HEADER_SIZE: usize = 2;
/// Cabeçalho e número do stream antes dos bytes de uma amostra.
pub const SAMPLE_OVERHEAD: usize = HEADER_SIZE + 1;

const MEDIA_TYPE_SIZE: usize = 26;
const STREAM_DESCRIPTION_SIZE: usize = 5;
const PROPERTY_DESCRIPTION_SIZE: usize = 19;

mod id {
    pub const SUCCESS: u8 = 0x01;
    pub const ERROR: u8 = 0x02;
    pub const SELECT_VERSION_REQUEST: u8 = 0x03;
    pub const SELECT_VERSION_RESPONSE: u8 = 0x04;
    pub const DEVICE_ADDED: u8 = 0x05;
    pub const DEVICE_REMOVED: u8 = 0x06;
    pub const ACTIVATE_DEVICE: u8 = 0x07;
    pub const DEACTIVATE_DEVICE: u8 = 0x08;
    pub const STREAM_LIST_REQUEST: u8 = 0x09;
    pub const STREAM_LIST_RESPONSE: u8 = 0x0A;
    pub const MEDIA_TYPE_LIST_REQUEST: u8 = 0x0B;
    pub const MEDIA_TYPE_LIST_RESPONSE: u8 = 0x0C;
    pub const CURRENT_MEDIA_TYPE_REQUEST: u8 = 0x0D;
    pub const CURRENT_MEDIA_TYPE_RESPONSE: u8 = 0x0E;
    pub const START_STREAMS: u8 = 0x0F;
    pub const STOP_STREAMS: u8 = 0x10;
    pub const SAMPLE_REQUEST: u8 = 0x11;
    pub const SAMPLE_RESPONSE: u8 = 0x12;
    pub const SAMPLE_ERROR: u8 = 0x13;
    pub const PROPERTY_LIST_REQUEST: u8 = 0x14;
    pub const PROPERTY_LIST_RESPONSE: u8 = 0x15;
    pub const PROPERTY_VALUE_REQUEST: u8 = 0x16;
    pub const PROPERTY_VALUE_RESPONSE: u8 = 0x17;
    pub const SET_PROPERTY_VALUE: u8 = 0x18;
}

/// Formato de uma amostra. Valor desconhecido passa adiante como veio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Format(pub u8);

impl Format {
    pub const H264: Self = Self(0x01);
    pub const MJPG: Self = Self(0x02);
    pub const YUY2: Self = Self(0x03);
    pub const NV12: Self = Self(0x04);
    pub const I420: Self = Self(0x05);
    pub const RGB24: Self = Self(0x06);
    pub const RGB32: Self = Self(0x07);
}

/// Códigos de erro do protocolo.
pub mod error_code {
    pub const UNEXPECTED: u32 = 0x01;
    pub const INVALID_MESSAGE: u32 = 0x02;
    pub const NOT_INITIALIZED: u32 = 0x03;
    pub const INVALID_REQUEST: u32 = 0x04;
    pub const INVALID_STREAM_NUMBER: u32 = 0x05;
    pub const INVALID_MEDIA_TYPE: u32 = 0x06;
    pub const OUT_OF_MEMORY: u32 = 0x07;
    pub const ITEM_NOT_FOUND: u32 = 0x08;
    pub const SET_NOT_FOUND: u32 = 0x09;
    pub const OPERATION_NOT_SUPPORTED: u32 = 0x0A;
}

/// `flags` do tipo de mídia.
pub mod media_flags {
    /// Formato comprimido (H.264, MJPG).
    pub const DECODING_REQUIRED: u8 = 0x01;
    /// Linhas de baixo para cima (RGB do Windows).
    pub const BOTTOM_UP: u8 = 0x02;
}

/// `frame_source_types` de um stream.
pub const SOURCE_COLOR: u16 = 0x0001;
/// `category` de um stream.
pub const CATEGORY_CAPTURE: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MediaType {
    pub format: Format,
    pub width: u32,
    pub height: u32,
    pub frame_rate_numerator: u32,
    pub frame_rate_denominator: u32,
    pub pixel_aspect_numerator: u32,
    pub pixel_aspect_denominator: u32,
    pub flags: u8,
}

impl MediaType {
    /// Pixels quadrados; `flags` conforme o formato pede.
    pub fn new(format: Format, width: u32, height: u32, fps: u32) -> Self {
        let compressed = matches!(format, Format::H264 | Format::MJPG);
        Self {
            format,
            width,
            height,
            frame_rate_numerator: fps,
            frame_rate_denominator: 1,
            pixel_aspect_numerator: 1,
            pixel_aspect_denominator: 1,
            flags: if compressed {
                media_flags::DECODING_REQUIRED
            } else {
                0
            },
        }
    }

    /// Quadros por segundo, arredondados para baixo; zero no denominador vale zero.
    pub fn fps(&self) -> u32 {
        self.frame_rate_numerator
            .checked_div(self.frame_rate_denominator)
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamDescription {
    pub frame_source_types: u16,
    pub category: u8,
    pub selected: bool,
    pub can_be_shared: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropertyDescription {
    pub set: u8,
    pub id: u8,
    pub capabilities: u8,
    pub min: i32,
    pub max: i32,
    pub step: i32,
    pub default: i32,
}

/// As mensagens; a amostra aponta para os bytes recebidos, sem cópia.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message<'a> {
    Success,
    Error(u32),
    SelectVersionRequest,
    SelectVersionResponse,
    DeviceAdded {
        name: String,
        channel: String,
    },
    DeviceRemoved {
        channel: String,
    },
    ActivateDevice,
    DeactivateDevice,
    StreamListRequest,
    StreamList(Vec<StreamDescription>),
    MediaTypeListRequest {
        stream: u8,
    },
    MediaTypeList(Vec<MediaType>),
    CurrentMediaTypeRequest {
        stream: u8,
    },
    CurrentMediaType(MediaType),
    StartStreams(Vec<(u8, MediaType)>),
    StopStreams,
    SampleRequest {
        stream: u8,
    },
    Sample {
        stream: u8,
        data: &'a [u8],
    },
    SampleError {
        stream: u8,
        code: u32,
    },
    PropertyListRequest,
    PropertyList(Vec<PropertyDescription>),
    PropertyValueRequest {
        set: u8,
        id: u8,
    },
    PropertyValue {
        mode: u8,
        value: i32,
    },
    SetPropertyValue {
        set: u8,
        id: u8,
        mode: u8,
        value: i32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdu<'a> {
    pub version: u8,
    pub message: Message<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Menos bytes que a mensagem exige.
    Truncated,
    UnknownMessage(u8),
    /// Campo fora do formato (texto sem terminador, nome que não é UTF-8).
    Invalid(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("mensagem do MS-RDPECAM cortada"),
            Self::UnknownMessage(id) => write!(f, "mensagem do MS-RDPECAM desconhecida: {id:#04x}"),
            Self::Invalid(what) => write!(f, "mensagem do MS-RDPECAM inválida: {what}"),
        }
    }
}

impl std::error::Error for DecodeError {}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.bytes.len() < n {
            return Err(DecodeError::Truncated);
        }
        let (head, tail) = self.bytes.split_at(n);
        self.bytes = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        let mut raw = [0; 2];
        raw.copy_from_slice(self.take(2)?);
        Ok(u16::from_le_bytes(raw))
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        let mut raw = [0; 4];
        raw.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(raw))
    }

    fn i32(&mut self) -> Result<i32, DecodeError> {
        Ok(self.u32()? as i32)
    }

    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.bytes)
    }

    /// Lista de tamanho fixo até o fim da mensagem; sobra que não forma um item é erro.
    fn list<T>(
        &mut self,
        size: usize,
        mut item: impl FnMut(&mut Self) -> Result<T, DecodeError>,
    ) -> Result<Vec<T>, DecodeError> {
        if !self.bytes.len().is_multiple_of(size) {
            return Err(DecodeError::Invalid("lista com item cortado"));
        }
        let mut items = Vec::with_capacity(self.bytes.len() / size);
        while !self.bytes.is_empty() {
            items.push(item(self)?);
        }
        Ok(items)
    }

    fn media_type(&mut self) -> Result<MediaType, DecodeError> {
        Ok(MediaType {
            format: Format(self.u8()?),
            width: self.u32()?,
            height: self.u32()?,
            frame_rate_numerator: self.u32()?,
            frame_rate_denominator: self.u32()?,
            pixel_aspect_numerator: self.u32()?,
            pixel_aspect_denominator: self.u32()?,
            flags: self.u8()?,
        })
    }

    /// UTF-16 com terminador nulo.
    fn wide_string(&mut self) -> Result<String, DecodeError> {
        let mut units = Vec::new();
        loop {
            match self.u16() {
                Ok(0) => return Ok(String::from_utf16_lossy(&units)),
                Ok(unit) => units.push(unit),
                Err(_) => return Err(DecodeError::Invalid("nome da câmera sem terminador")),
            }
        }
    }

    /// Bytes com terminador nulo; o nome de canal precisa ser UTF-8.
    fn narrow_string(&mut self) -> Result<String, DecodeError> {
        let end = self
            .bytes
            .iter()
            .position(|&b| b == 0)
            .ok_or(DecodeError::Invalid("nome de canal sem terminador"))?;
        let text = self.take(end)?;
        self.take(1)?;
        String::from_utf8(text.to_vec())
            .map_err(|_| DecodeError::Invalid("nome de canal fora do UTF-8"))
    }
}

impl<'a> Pdu<'a> {
    pub fn new(version: u8, message: Message<'a>) -> Self {
        Self { version, message }
    }

    pub fn decode(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        let mut r = Reader { bytes };
        let version = r.u8()?;
        let kind = r.u8()?;
        let message = match kind {
            id::SUCCESS => Message::Success,
            id::ERROR => Message::Error(r.u32()?),
            id::SELECT_VERSION_REQUEST => Message::SelectVersionRequest,
            id::SELECT_VERSION_RESPONSE => Message::SelectVersionResponse,
            id::DEVICE_ADDED => Message::DeviceAdded {
                name: r.wide_string()?,
                channel: r.narrow_string()?,
            },
            id::DEVICE_REMOVED => Message::DeviceRemoved {
                channel: r.narrow_string()?,
            },
            id::ACTIVATE_DEVICE => Message::ActivateDevice,
            id::DEACTIVATE_DEVICE => Message::DeactivateDevice,
            id::STREAM_LIST_REQUEST => Message::StreamListRequest,
            id::STREAM_LIST_RESPONSE => {
                Message::StreamList(r.list(STREAM_DESCRIPTION_SIZE, |r| {
                    Ok(StreamDescription {
                        frame_source_types: r.u16()?,
                        category: r.u8()?,
                        selected: r.u8()? != 0,
                        can_be_shared: r.u8()? != 0,
                    })
                })?)
            }
            id::MEDIA_TYPE_LIST_REQUEST => Message::MediaTypeListRequest { stream: r.u8()? },
            id::MEDIA_TYPE_LIST_RESPONSE => {
                Message::MediaTypeList(r.list(MEDIA_TYPE_SIZE, Reader::media_type)?)
            }
            id::CURRENT_MEDIA_TYPE_REQUEST => Message::CurrentMediaTypeRequest { stream: r.u8()? },
            id::CURRENT_MEDIA_TYPE_RESPONSE => Message::CurrentMediaType(r.media_type()?),
            id::START_STREAMS => Message::StartStreams(
                r.list(1 + MEDIA_TYPE_SIZE, |r| Ok((r.u8()?, r.media_type()?)))?,
            ),
            id::STOP_STREAMS => Message::StopStreams,
            id::SAMPLE_REQUEST => Message::SampleRequest { stream: r.u8()? },
            id::SAMPLE_RESPONSE => Message::Sample {
                stream: r.u8()?,
                data: r.rest(),
            },
            id::SAMPLE_ERROR => Message::SampleError {
                stream: r.u8()?,
                code: r.u32()?,
            },
            id::PROPERTY_LIST_REQUEST => Message::PropertyListRequest,
            id::PROPERTY_LIST_RESPONSE => {
                Message::PropertyList(r.list(PROPERTY_DESCRIPTION_SIZE, |r| {
                    Ok(PropertyDescription {
                        set: r.u8()?,
                        id: r.u8()?,
                        capabilities: r.u8()?,
                        min: r.i32()?,
                        max: r.i32()?,
                        step: r.i32()?,
                        default: r.i32()?,
                    })
                })?)
            }
            id::PROPERTY_VALUE_REQUEST => Message::PropertyValueRequest {
                set: r.u8()?,
                id: r.u8()?,
            },
            id::PROPERTY_VALUE_RESPONSE => Message::PropertyValue {
                mode: r.u8()?,
                value: r.i32()?,
            },
            id::SET_PROPERTY_VALUE => Message::SetPropertyValue {
                set: r.u8()?,
                id: r.u8()?,
                mode: r.u8()?,
                value: r.i32()?,
            },
            other => return Err(DecodeError::UnknownMessage(other)),
        };
        Ok(Self { version, message })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    /// Codifica no fim de `out`, que pode vir de um quadro anterior: a amostra não aloca a cada quadro.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.reserve(self.size());
        out.push(self.version);
        let media_type = |out: &mut Vec<u8>, t: &MediaType| {
            out.push(t.format.0);
            for value in [
                t.width,
                t.height,
                t.frame_rate_numerator,
                t.frame_rate_denominator,
                t.pixel_aspect_numerator,
                t.pixel_aspect_denominator,
            ] {
                out.extend_from_slice(&value.to_le_bytes());
            }
            out.push(t.flags);
        };
        match &self.message {
            Message::Success => out.push(id::SUCCESS),
            Message::Error(code) => {
                out.push(id::ERROR);
                out.extend_from_slice(&code.to_le_bytes());
            }
            Message::SelectVersionRequest => out.push(id::SELECT_VERSION_REQUEST),
            Message::SelectVersionResponse => out.push(id::SELECT_VERSION_RESPONSE),
            Message::DeviceAdded { name, channel } => {
                out.push(id::DEVICE_ADDED);
                for unit in name.encode_utf16().chain([0]) {
                    out.extend_from_slice(&unit.to_le_bytes());
                }
                out.extend_from_slice(channel.as_bytes());
                out.push(0);
            }
            Message::DeviceRemoved { channel } => {
                out.push(id::DEVICE_REMOVED);
                out.extend_from_slice(channel.as_bytes());
                out.push(0);
            }
            Message::ActivateDevice => out.push(id::ACTIVATE_DEVICE),
            Message::DeactivateDevice => out.push(id::DEACTIVATE_DEVICE),
            Message::StreamListRequest => out.push(id::STREAM_LIST_REQUEST),
            Message::StreamList(streams) => {
                out.push(id::STREAM_LIST_RESPONSE);
                for s in streams {
                    out.extend_from_slice(&s.frame_source_types.to_le_bytes());
                    out.extend([s.category, u8::from(s.selected), u8::from(s.can_be_shared)]);
                }
            }
            Message::MediaTypeListRequest { stream } => {
                out.extend([id::MEDIA_TYPE_LIST_REQUEST, *stream])
            }
            Message::MediaTypeList(types) => {
                out.push(id::MEDIA_TYPE_LIST_RESPONSE);
                for t in types {
                    media_type(out, t);
                }
            }
            Message::CurrentMediaTypeRequest { stream } => {
                out.extend([id::CURRENT_MEDIA_TYPE_REQUEST, *stream]);
            }
            Message::CurrentMediaType(t) => {
                out.push(id::CURRENT_MEDIA_TYPE_RESPONSE);
                media_type(out, t);
            }
            Message::StartStreams(streams) => {
                out.push(id::START_STREAMS);
                for (stream, t) in streams {
                    out.push(*stream);
                    media_type(out, t);
                }
            }
            Message::StopStreams => out.push(id::STOP_STREAMS),
            Message::SampleRequest { stream } => out.extend([id::SAMPLE_REQUEST, *stream]),
            Message::Sample { stream, data } => {
                out.extend([id::SAMPLE_RESPONSE, *stream]);
                out.extend_from_slice(data);
            }
            Message::SampleError { stream, code } => {
                out.extend([id::SAMPLE_ERROR, *stream]);
                out.extend_from_slice(&code.to_le_bytes());
            }
            Message::PropertyListRequest => out.push(id::PROPERTY_LIST_REQUEST),
            Message::PropertyList(properties) => {
                out.push(id::PROPERTY_LIST_RESPONSE);
                for p in properties {
                    out.extend([p.set, p.id, p.capabilities]);
                    for value in [p.min, p.max, p.step, p.default] {
                        out.extend_from_slice(&value.to_le_bytes());
                    }
                }
            }
            Message::PropertyValueRequest { set, id } => {
                out.extend([id::PROPERTY_VALUE_REQUEST, *set, *id])
            }
            Message::PropertyValue { mode, value } => {
                out.extend([id::PROPERTY_VALUE_RESPONSE, *mode]);
                out.extend_from_slice(&value.to_le_bytes());
            }
            Message::SetPropertyValue {
                set,
                id,
                mode,
                value,
            } => {
                out.extend([id::SET_PROPERTY_VALUE, *set, *id, *mode]);
                out.extend_from_slice(&value.to_le_bytes());
            }
        }
    }

    /// Tamanho exato da mensagem codificada.
    pub fn size(&self) -> usize {
        HEADER_SIZE
            + match &self.message {
                Message::Success
                | Message::SelectVersionRequest
                | Message::SelectVersionResponse
                | Message::ActivateDevice
                | Message::DeactivateDevice
                | Message::StreamListRequest
                | Message::StopStreams
                | Message::PropertyListRequest => 0,
                Message::Error(_) => 4,
                Message::DeviceAdded { name, channel } => {
                    2 * (name.encode_utf16().count() + 1) + channel.len() + 1
                }
                Message::DeviceRemoved { channel } => channel.len() + 1,
                Message::StreamList(s) => s.len() * STREAM_DESCRIPTION_SIZE,
                Message::MediaTypeListRequest { .. }
                | Message::CurrentMediaTypeRequest { .. }
                | Message::SampleRequest { .. } => 1,
                Message::MediaTypeList(t) => t.len() * MEDIA_TYPE_SIZE,
                Message::CurrentMediaType(_) => MEDIA_TYPE_SIZE,
                Message::StartStreams(s) => s.len() * (1 + MEDIA_TYPE_SIZE),
                Message::Sample { data, .. } => 1 + data.len(),
                Message::SampleError { .. } => 5,
                Message::PropertyList(p) => p.len() * PROPERTY_DESCRIPTION_SIZE,
                Message::PropertyValueRequest { .. } => 2,
                Message::PropertyValue { .. } => 5,
                Message::SetPropertyValue { .. } => 7,
            }
    }
}

/// A câmera do build de teste do cliente, que o modo de teste do servidor confere: YUY2 com a metade
/// esquerda de uma cor e a direita de outra, para pegar troca de lado e de plano.
pub mod test_pattern {
    pub const WIDTH: u32 = 320;
    pub const HEIGHT: u32 = 240;
    pub const FPS: u32 = 15;
    /// Y, U e V de cada metade, na faixa limitada.
    pub const LEFT: [u8; 3] = [0x51, 0x5A, 0xF0];
    pub const RIGHT: [u8; 3] = [0x29, 0xF0, 0x6E];

    /// Um quadro inteiro em YUY2 (Y0 U Y1 V).
    pub fn yuy2() -> Vec<u8> {
        let row: Vec<u8> = (0..WIDTH / 2)
            .flat_map(|pair| {
                let [y, u, v] = if pair < WIDTH / 4 { LEFT } else { RIGHT };
                [y, u, y, v]
            })
            .collect();
        row.repeat(HEIGHT as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pattern_is_one_yuy2_frame() {
        let frame = test_pattern::yuy2();
        assert_eq!(
            frame.len(),
            (test_pattern::WIDTH * test_pattern::HEIGHT * 2) as usize
        );
        assert_eq!(&frame[..4], [0x51, 0x5A, 0x51, 0xF0]);
        assert_eq!(
            &frame[(test_pattern::WIDTH * 2 - 4) as usize..][..4],
            [0x29, 0xF0, 0x29, 0x6E]
        );
    }

    fn round_trip(message: Message<'_>) {
        let pdu = Pdu::new(MAX_VERSION, message);
        let bytes = pdu.encode();
        assert_eq!(bytes.len(), pdu.size(), "{pdu:?}");
        assert_eq!(Pdu::decode(&bytes), Ok(pdu));
    }

    #[test]
    fn every_message_survives_the_round_trip() {
        let media = MediaType::new(Format::MJPG, 1280, 720, 30);
        let sample = [1, 2, 3, 4];
        for message in [
            Message::Success,
            Message::Error(error_code::INVALID_REQUEST),
            Message::SelectVersionRequest,
            Message::SelectVersionResponse,
            Message::DeviceAdded {
                name: "Câmera HD".to_owned(),
                channel: "RDCamera_Device_0".to_owned(),
            },
            Message::DeviceRemoved {
                channel: "RDCamera_Device_0".to_owned(),
            },
            Message::ActivateDevice,
            Message::DeactivateDevice,
            Message::StreamListRequest,
            Message::StreamList(vec![StreamDescription {
                frame_source_types: SOURCE_COLOR,
                category: CATEGORY_CAPTURE,
                selected: true,
                can_be_shared: false,
            }]),
            Message::MediaTypeListRequest { stream: 0 },
            Message::MediaTypeList(vec![media, MediaType::new(Format::YUY2, 640, 480, 15)]),
            Message::CurrentMediaTypeRequest { stream: 0 },
            Message::CurrentMediaType(media),
            Message::StartStreams(vec![(0, media)]),
            Message::StopStreams,
            Message::SampleRequest { stream: 0 },
            Message::Sample {
                stream: 0,
                data: &sample,
            },
            Message::SampleError {
                stream: 0,
                code: error_code::NOT_INITIALIZED,
            },
            Message::PropertyListRequest,
            Message::PropertyList(vec![PropertyDescription {
                set: 2,
                id: 2,
                capabilities: 1,
                min: -10,
                max: 10,
                step: 1,
                default: 0,
            }]),
            Message::PropertyValueRequest { set: 1, id: 6 },
            Message::PropertyValue { mode: 1, value: -3 },
            Message::SetPropertyValue {
                set: 1,
                id: 6,
                mode: 2,
                value: 7,
            },
        ] {
            round_trip(message);
        }
    }

    /// Bytes montados à mão com os tamanhos do FreeRDP: 26 no tipo de mídia, 27 no início de stream.
    #[test]
    fn wire_layout_matches_freerdp() {
        let media = MediaType::new(Format::H264, 640, 480, 30);
        let bytes = Pdu::new(1, Message::StartStreams(vec![(0, media)])).encode();
        assert_eq!(bytes.len(), 2 + 27);
        assert_eq!(&bytes[..4], [1, 0x0F, 0, 0x01]);
        assert_eq!(&bytes[4..8], 640u32.to_le_bytes());
        assert_eq!(bytes[28], media_flags::DECODING_REQUIRED);

        let added = Pdu::new(
            1,
            Message::DeviceAdded {
                name: "Cam".to_owned(),
                channel: "/dev/video0".to_owned(),
            },
        )
        .encode();
        assert_eq!(&added[2..10], [b'C', 0, b'a', 0, b'm', 0, 0, 0]);
        assert_eq!(&added[10..], b"/dev/video0\0");
    }

    #[test]
    fn sample_points_into_the_received_bytes() {
        let bytes = [2, 0x12, 0, 0xFF, 0xD8, 0xFF];
        let pdu = Pdu::decode(&bytes).unwrap_or_else(|e| panic!("{e}"));
        let Message::Sample { stream, data } = pdu.message else {
            panic!("esperava amostra: {pdu:?}");
        };
        assert_eq!(stream, 0);
        assert_eq!(data.as_ptr(), bytes[3..].as_ptr());
    }

    #[test]
    fn malformed_messages_are_errors_not_panics() {
        assert_eq!(Pdu::decode(&[]), Err(DecodeError::Truncated));
        assert_eq!(Pdu::decode(&[1]), Err(DecodeError::Truncated));
        assert_eq!(
            Pdu::decode(&[1, 0x99]),
            Err(DecodeError::UnknownMessage(0x99))
        );
        assert_eq!(Pdu::decode(&[1, 0x02, 1, 2]), Err(DecodeError::Truncated));
        // Lista com sobra que não forma um tipo de mídia.
        assert!(matches!(
            Pdu::decode(&[1, 0x0C, 1, 2, 3]),
            Err(DecodeError::Invalid(_))
        ));
        // Nome sem terminador, nos dois textos.
        assert!(matches!(
            Pdu::decode(&[1, 0x05, b'a', 0]),
            Err(DecodeError::Invalid(_))
        ));
        assert!(matches!(
            Pdu::decode(&[1, 0x05, b'a', 0, 0, 0, b'x']),
            Err(DecodeError::Invalid(_))
        ));
        assert!(matches!(
            Pdu::decode(&[1, 0x06, 0xFF, 0xFE, 0]),
            Err(DecodeError::Invalid(_))
        ));
        // Todo prefixo de uma mensagem válida falha sem pânico.
        let full = Pdu::new(
            2,
            Message::CurrentMediaType(MediaType::new(Format::NV12, 2, 2, 1)),
        )
        .encode();
        for end in 0..full.len() {
            assert!(Pdu::decode(&full[..end]).is_err(), "prefixo de {end} bytes");
        }
    }

    #[test]
    fn fps_never_divides_by_zero() {
        let mut media = MediaType::new(Format::I420, 2, 2, 30);
        assert_eq!(media.fps(), 30);
        media.frame_rate_denominator = 0;
        assert_eq!(media.fps(), 0);
        media.frame_rate_numerator = 30_000;
        media.frame_rate_denominator = 1001;
        assert_eq!(media.fps(), 29);
    }
}
