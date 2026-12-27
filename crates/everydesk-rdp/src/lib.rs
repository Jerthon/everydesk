//! Motor RDP do cliente: o núcleo fala só com [`RdpEngine`], [`EngineCallbacks`] e
//! [`SessionHandle`]. Implementações: `freerdp::FreeRdpEngine` (feature `freerdp`, motor do
//! produto, ADR-002), `iron::IronRdpEngine` (feature `ironrdp`, alternativa em Rust puro) e
//! `fake::FakeEngine` (feature `fake`, testes).

pub mod camera;
mod cert;
mod error;
mod event;
mod input;
pub mod quality;
mod request;
#[cfg(any(feature = "ironrdp", feature = "freerdp"))]
mod trust;

#[cfg(feature = "fake")]
pub mod fake;
#[cfg(feature = "freerdp")]
pub mod freerdp;
#[cfg(feature = "ironrdp")]
pub mod iron;
#[cfg(feature = "testing")]
pub mod testing;

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;

pub use cert::{CertContext, CertTarget, CertVerdict, PeerCertificate, sha256_fingerprint};
pub use error::ConnectError;
pub use event::{
    ChannelId, ChannelState, CursorImage, DirtyRegion, DisconnectReason, EngineMetrics,
    EngineStage, FrameUpdate, Rect, RemoteCursor,
};
pub use input::{InputEvent, Monitor, MonitorLayout, MouseButton, Scancode};
pub use request::{
    CameraChoice, ChannelSet, ClipboardDirections, ConnectRequest, Credentials, DesktopSpec,
    DriveShare, GatewayRequest,
};

#[async_trait]
pub trait RdpEngine: Send + Sync + fmt::Debug {
    /// Identificador estável para diagnóstico e auditoria (`ironrdp`, `freerdp`, `fake`).
    fn name(&self) -> &'static str;

    /// Tem o canal de clipboard de texto (`cliprdr`). Sem ele, a UI nem oferece a sincronização.
    fn supports_clipboard(&self) -> bool {
        false
    }

    /// Redireciona a pasta de troca (`ConnectRequest::drive`). Sem isso, a sessão nem cria a pasta.
    fn supports_drive(&self) -> bool {
        false
    }

    /// Leva a câmera deste computador ao host (MS-RDPECAM). Sem isso, o canal nem é pedido.
    fn supports_camera(&self) -> bool {
        false
    }

    /// Leva o microfone deste aparelho ao host. Sem isso, não adianta refazer a conexão para ligá-lo.
    fn supports_microphone(&self) -> bool {
        true
    }

    /// Conecta e devolve a sessão ativa. Falhas de conexão voltam como erro; `on_disconnect`
    /// só é chamado para sessões que chegaram a ser estabelecidas, exatamente uma vez.
    async fn connect(
        &self,
        req: ConnectRequest,
        cb: Arc<dyn EngineCallbacks>,
    ) -> Result<Box<dyn SessionHandle>, ConnectError>;
}

#[async_trait]
pub trait EngineCallbacks: Send + Sync {
    /// Chamado depois do handshake TLS e antes de qualquer credencial ser enviada. É assíncrono
    /// porque a decisão pode esperar a confirmação explícita do usuário (fixação).
    async fn verify_certificate(&self, cert: &PeerCertificate, ctx: &CertContext) -> CertVerdict;

    /// Marco concluído da conexão; permite à UI mostrar a etapa em que uma falha ocorreu.
    fn on_stage(&self, _stage: EngineStage) {}

    /// Chamado na thread do motor: a implementação deve só copiar e sinalizar, nunca bloquear.
    fn on_frame(&self, update: FrameUpdate);

    fn on_channel_state(&self, channel: ChannelId, state: ChannelState);

    /// O som do host começou ou parou de sair neste aparelho, numa thread do motor. No celular, o app pede o
    /// foco do áudio ao sistema e o devolve. O fim da sessão não avisa.
    fn on_sound(&self, _playing: bool) {}

    fn on_metrics(&self, metrics: EngineMetrics);

    /// Texto vindo do host (host→cliente). O conteúdo nunca deve ser registrado.
    fn on_clipboard_text(&self, _text: String) {}

    /// Cursor pedido pelo host, na thread do motor como `on_frame`.
    fn on_cursor(&self, _cursor: RemoteCursor) {}

    /// Monitores do host dentro do quadro, em pixels dele (Monitor Layout PDU), a cada ativação; vazio
    /// quando o host não informa.
    fn on_remote_monitors(&self, _monitors: Vec<Monitor>) {}

    fn on_disconnect(&self, reason: DisconnectReason);
}

pub trait SessionHandle: Send + Sync + fmt::Debug {
    fn send_input(&self, event: InputEvent);

    /// MS-RDPEDISP; ignorado enquanto o servidor não anunciar o canal.
    fn resize(&self, layout: MonitorLayout);

    /// Verdadeiro quando um layout novo nesta sessão não muda a resolução de fato (o servidor só
    /// escala o vídeo ou não tem o `disp`): a imagem só fica nítida reconectando no tamanho novo.
    fn resize_needs_reconnect(&self) -> bool {
        false
    }

    /// Mudo mantém o canal `audin` aberto enviando silêncio, para não quebrar aplicativos no host.
    fn set_mic_enabled(&self, enabled: bool);

    /// Volume do som do host neste aparelho, em porcentagem, para dar a vez a uma ligação ou a outro aplicativo.
    /// O motor que toca pelo servidor de som do sistema ignora: lá é ele que cuida disso.
    fn set_sound_volume(&self, _percent: u8) {}

    /// Com o app fora da tela, o servidor para de mandar a imagem até ele voltar (Suppress Output PDU); a
    /// conexão segue. O motor que não faz isso ignora o aviso e continua recebendo quadros.
    fn set_visible(&self, _visible: bool) {}

    fn clipboard(&self) -> &dyn ClipboardBridge;

    fn disconnect(&self);
}

pub trait ClipboardBridge: Send + Sync {
    /// Texto local para o host (cliente→host). O conteúdo nunca deve ser registrado.
    fn send_text(&self, text: String) -> Result<(), ClipboardError>;
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClipboardError {
    #[error("canal de clipboard não negociado")]
    NotNegotiated,
    #[error("clipboard não suportado por este motor")]
    Unsupported,
}

/// Verdadeiro quando o build tem motor RDP real; vale qualquer que seja o crate que ligou a feature.
pub const fn real_engine_available() -> bool {
    cfg!(any(feature = "freerdp", feature = "ironrdp"))
}

/// Motores compilados neste build, do preferido para o alternativo.
pub fn available_engines() -> Vec<&'static str> {
    let mut engines = Vec::new();
    if cfg!(feature = "freerdp") {
        engines.push("freerdp");
    }
    if cfg!(feature = "ironrdp") {
        engines.push("ironrdp");
    }
    engines
}

/// Motor pelo nome (`freerdp`, `ironrdp`); `None` quando não foi compilado neste build.
pub fn engine_by_name(name: &str) -> Option<Arc<dyn RdpEngine>> {
    match name {
        #[cfg(feature = "freerdp")]
        "freerdp" => Some(Arc::new(freerdp::FreeRdpEngine::new())),
        #[cfg(feature = "ironrdp")]
        "ironrdp" => Some(Arc::new(iron::IronRdpEngine::new())),
        _ => None,
    }
}

/// Motor do build atual: FreeRDP quando compilado (ADR-002), senão IronRDP; sem nenhum, um motor
/// que recusa com motivo claro, para que a UI e a CLI funcionem (perfis, cofre) mesmo assim.
pub fn default_engine() -> Arc<dyn RdpEngine> {
    available_engines()
        .first()
        .and_then(|name| engine_by_name(name))
        .unwrap_or_else(|| Arc::new(UnavailableEngine))
}

#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableEngine;

#[async_trait]
impl RdpEngine for UnavailableEngine {
    fn name(&self) -> &'static str {
        "indisponível"
    }

    async fn connect(
        &self,
        _req: ConnectRequest,
        _cb: Arc<dyn EngineCallbacks>,
    ) -> Result<Box<dyn SessionHandle>, ConnectError> {
        Err(ConnectError::Unsupported(
            "nenhum motor RDP neste build; compile com a feature `freerdp` ou `ironrdp`".to_owned(),
        ))
    }
}
