use std::fmt;

use serde::ser::SerializeStruct as _;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelId {
    Rdpgfx,
    Disp,
    Rdpsnd,
    Audin,
    Cliprdr,
    /// Câmera deste computador no host (MS-RDPECAM, T-243). Nome do protocolo, como os outros.
    #[serde(rename = "rdpecam")]
    Camera,
}

impl ChannelId {
    pub const ALL: [ChannelId; 6] = [
        Self::Rdpgfx,
        Self::Disp,
        Self::Rdpsnd,
        Self::Audin,
        Self::Cliprdr,
        Self::Camera,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rdpgfx => "rdpgfx",
            Self::Disp => "disp",
            Self::Rdpsnd => "rdpsnd",
            Self::Audin => "audin",
            Self::Cliprdr => "cliprdr",
            Self::Camera => "rdpecam",
        }
    }
}

impl fmt::Display for ChannelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Estado exibido na UI. Nunca "ativo" sem negociação real com o servidor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChannelState {
    NotRequested,
    Negotiating,
    Negotiated,
    RefusedByServer,
    BlockedByPolicy,
    NoOsPermission,
    UnsupportedByEngine,
    Failed { detail: String },
    Closed,
}

/// Marcos de conexão reportados pelo motor, na ordem em que acontecem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineStage {
    Gateway,
    Transport,
    Tls,
    Nla,
    Channels,
    Active,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl Rect {
    pub fn union(self, other: Rect) -> Rect {
        let left = self.x.min(other.x);
        let top = self.y.min(other.y);
        let right = self.right().max(other.right());
        let bottom = self.bottom().max(other.bottom());
        Rect {
            x: left,
            y: top,
            width: right.saturating_sub(left),
            height: bottom.saturating_sub(top),
        }
    }

    pub fn right(self) -> u16 {
        self.x.saturating_add(self.width)
    }

    pub fn bottom(self) -> u16 {
        self.y.saturating_add(self.height)
    }
}

/// Pixels BGRA (8 bits por canal, alfa 255), linhas contíguas: `pixels.len() == w * h * 4`.
#[derive(Clone, PartialEq, Eq)]
pub struct DirtyRegion {
    pub rect: Rect,
    pub pixels: Vec<u8>,
}

impl fmt::Debug for DirtyRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Conteúdo de tela nunca vai para logs.
        f.debug_struct("DirtyRegion")
            .field("rect", &self.rect)
            .field("bytes", &self.pixels.len())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameUpdate {
    pub seq: u64,
    pub surface_width: u16,
    pub surface_height: u16,
    pub regions: Vec<DirtyRegion>,
}

/// Oito monitores 4K cabem; acima disso é o host tentando fazer o app reservar memória: 65535 ×
/// 65535 em BGRA passa de 17 GB, e a reserva que falha aborta o processo inteiro.
#[cfg(any(feature = "ironrdp", feature = "freerdp"))]
const MAX_DESKTOP_PIXELS: u64 = 8192 * 8192;

/// A área de trabalho que o host impõe, na conexão ou numa reativação; o erro é o detalhe da recusa.
#[cfg(any(feature = "ironrdp", feature = "freerdp"))]
pub(crate) fn check_desktop_size(width: u32, height: u32) -> Result<(), String> {
    if u64::from(width) * u64::from(height) > MAX_DESKTOP_PIXELS {
        return Err(format!(
            "área de trabalho do host grande demais ({width}×{height})"
        ));
    }
    Ok(())
}

/// Cursor que o host pede para a tela remota (MS-RDPBCGR 2.2.9.1.1.4). A UI o aplica como cursor do
/// sistema sobre a sessão: desenhado no quadro, ele chegaria com o atraso da rede.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RemoteCursor {
    /// Seta padrão do sistema do cliente.
    Default,
    /// O host escondeu o cursor ou o desenha no próprio quadro.
    Hidden,
    Image(CursorImage),
}

/// BGRA sem alfa pré-multiplicado, linhas de cima para baixo: `pixels.len() == width * height * 4`.
#[derive(Clone, PartialEq, Eq)]
pub struct CursorImage {
    pub width: u16,
    pub height: u16,
    pub hotspot_x: u16,
    pub hotspot_y: u16,
    pub pixels: Vec<u8>,
}

impl CursorImage {
    /// Lado máximo do ponteiro grande (MS-RDPBCGR 2.2.9.1.2.1.11).
    pub const MAX_SIDE: u16 = 384;

    /// `None` para imagem vazia, maior que [`Self::MAX_SIDE`] ou com pixels que não batem com o
    /// tamanho. O ponto quente fora da imagem vai para a borda mais próxima.
    pub fn new(width: u16, height: u16, hotspot: (u16, u16), pixels: Vec<u8>) -> Option<Self> {
        if width == 0
            || height == 0
            || width > Self::MAX_SIDE
            || height > Self::MAX_SIDE
            || pixels.len() != usize::from(width) * usize::from(height) * 4
        {
            return None;
        }
        Some(Self {
            width,
            height,
            hotspot_x: hotspot.0.min(width - 1),
            hotspot_y: hotspot.1.min(height - 1),
            pixels,
        })
    }

    /// Todo transparente: é como servidores sem o ponteiro escondido do protocolo somem com o cursor.
    pub fn is_invisible(&self) -> bool {
        self.pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| pixel[3] == 0)
    }
}

impl fmt::Debug for CursorImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CursorImage")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("hotspot", &(self.hotspot_x, self.hotspot_y))
            .finish_non_exhaustive()
    }
}

impl Serialize for CursorImage {
    // Só as medidas: os pixels não servem ao log nem ao `--json` do CLI.
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("CursorImage", 4)?;
        state.serialize_field("width", &self.width)?;
        state.serialize_field("height", &self.height)?;
        state.serialize_field("hotspot_x", &self.hotspot_x)?;
        state.serialize_field("hotspot_y", &self.hotspot_y)?;
        state.end()
    }
}

/// Amostra de um intervalo (≈1 s). Totais são acumulados desde o início da sessão.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EngineMetrics {
    pub interval_ms: u32,
    pub rtt_ms: Option<f32>,
    pub fps: f32,
    pub bitrate_kbps: f32,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub frames_decoded: u64,
    pub frames_dropped: u64,
    pub packet_loss_pct: Option<f32>,
    pub decode_ms_avg: f32,
    pub decode_ms_max: f32,
    pub codec: Option<String>,
    pub surface_width: u16,
    pub surface_height: u16,
    /// Variação do RTT entre amostras, quando o motor mede RTT.
    #[serde(default)]
    pub jitter_ms: Option<f32>,
    /// Transporte em uso (`tcp` ou `udp`), quando o motor sabe informar.
    #[serde(default)]
    pub transport: Option<String>,
    /// Decisão vigente da qualidade adaptativa (T-307), quando o motor a aplica.
    #[serde(default)]
    pub quality: Option<crate::quality::QualityDecision>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DisconnectReason {
    UserRequested,
    ServerRequested {
        detail: String,
    },
    /// Conexão negada (`0x07`). O servidor próprio a nega depois da senha, com a sessão já aberta aqui: conta,
    /// política, modo que o endpoint não oferece ou o outro modo no ar.
    ServerDenied {
        detail: String,
    },
    NetworkLost {
        detail: String,
    },
    ProtocolError {
        detail: String,
    },
}

impl DisconnectReason {
    /// Só quedas de transporte justificam reconexão automática; encerramento pelo servidor
    /// (logoff, outro usuário assumiu) deve chegar à pessoa.
    pub const fn is_recoverable(&self) -> bool {
        matches!(self, Self::NetworkLost { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(feature = "ironrdp", feature = "freerdp"))]
    #[test]
    fn desktop_size_budget() {
        // Três monitores 4K lado a lado e o teto exato passam; o máximo do protocolo não.
        assert!(check_desktop_size(11_520, 2_160).is_ok());
        assert!(check_desktop_size(8_192, 8_192).is_ok());
        assert!(check_desktop_size(8_193, 8_192).is_err());
        assert!(check_desktop_size(65_535, 65_535).is_err());
        assert!(check_desktop_size(u32::MAX, u32::MAX).is_err());
    }

    #[test]
    fn channel_names_are_the_same_in_events_and_logs() {
        use serde::de::IntoDeserializer as _;
        for channel in ChannelId::ALL {
            let name: serde::de::value::StrDeserializer<'_, serde::de::value::Error> =
                channel.as_str().into_deserializer();
            assert_eq!(ChannelId::deserialize(name).ok(), Some(channel));
        }
    }

    #[test]
    fn rect_union_covers_both() {
        let a = Rect {
            x: 10,
            y: 10,
            width: 5,
            height: 5,
        };
        let b = Rect {
            x: 0,
            y: 12,
            width: 3,
            height: 10,
        };
        assert_eq!(
            a.union(b),
            Rect {
                x: 0,
                y: 10,
                width: 15,
                height: 12
            }
        );
    }

    #[test]
    fn dirty_region_debug_hides_pixels() {
        let region = DirtyRegion {
            rect: Rect {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
            },
            pixels: vec![0xAB, 0xCD, 0xEF, 0xFF],
        };
        let text = format!("{region:?}");
        assert!(text.contains("bytes: 4"));
        assert!(!text.contains("171"));
    }

    #[test]
    fn cursor_image_checks_size_and_keeps_hotspot_inside() {
        assert!(CursorImage::new(2, 2, (0, 0), vec![0; 15]).is_none());
        assert!(CursorImage::new(0, 2, (0, 0), Vec::new()).is_none());
        assert!(CursorImage::new(385, 1, (0, 0), vec![0; 385 * 4]).is_none());
        assert!(CursorImage::new(384, 1, (0, 0), vec![0; 384 * 4]).is_some());
        let image = CursorImage::new(2, 3, (5, 9), vec![0; 24]).expect("imagem válida");
        assert_eq!((image.hotspot_x, image.hotspot_y), (1, 2));
        let text = format!("{image:?}");
        assert!(text.contains("width: 2") && !text.contains("pixels"));
        assert!(image.is_invisible());
        let mut pixels = vec![0; 24];
        pixels[23] = 1;
        assert!(
            !CursorImage::new(2, 3, (0, 0), pixels)
                .unwrap()
                .is_invisible()
        );
    }

    #[test]
    fn only_network_loss_is_recoverable() {
        assert!(
            DisconnectReason::NetworkLost {
                detail: String::new()
            }
            .is_recoverable()
        );
        assert!(!DisconnectReason::UserRequested.is_recoverable());
        assert!(
            !DisconnectReason::ServerRequested {
                detail: String::new()
            }
            .is_recoverable()
        );
        assert!(
            !DisconnectReason::ServerDenied {
                detail: String::new()
            }
            .is_recoverable()
        );
    }
}
