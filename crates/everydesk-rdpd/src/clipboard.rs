//! Área de transferência pelo CLIPRDR (SPEC §6.18, T-189): só texto, nas direções que a política
//! libera. O texto só atravessa quando alguém cola, e nem ele nem o tamanho vão ao log.

use std::collections::VecDeque;
#[cfg(feature = "capture")]
use std::sync::Arc;
use std::time::Duration;

use everydesk_rdpd::text::{crlf, decode_utf16, lf};
use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend, CliprdrBackendFactory};
use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest,
    FileContentsResponse, FormatDataRequest, FormatDataResponse, LockDataId,
    OwnedFormatDataResponse,
};
use ironrdp_server::{CliprdrServerFactory, ServerEvent, ServerEventSender};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

#[cfg(feature = "capture")]
use crate::portal::{ClipboardSignal, ClipboardSignals, Portal};

/// Texto maior que isto, no formato de cada lado (UTF-16 do cliente, UTF-8 da sessão), não atravessa.
const MAX_TEXT_BYTES: usize = 8 << 20;
/// Prazo do cliente para entregar o texto e do pipe do portal para ler ou escrever.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(5);
/// Modo de teste: o texto da sessão e o que o cliente de teste copia, com as quebras da sessão (LF).
const TEST_HOST_TEXT: &str = "Área de transferência da sessão\nsegunda linha ✓";
const TEST_CLIENT_TEXT: &str = "Texto do cliente\ncom acentuação ✓";
/// Tipos de texto que a sessão pode oferecer, do preferido ao último.
#[cfg(feature = "capture")]
const SESSION_TEXT: [&str; 3] = ["text/plain;charset=utf-8", "UTF8_STRING", "text/plain"];
/// Tipos com que a sessão oferece o texto do cliente, sempre em UTF-8.
#[cfg(feature = "capture")]
const CLIENT_TEXT: [&str; 2] = ["text/plain;charset=utf-8", "text/plain"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Directions {
    pub client_to_host: bool,
    pub host_to_client: bool,
}

/// O que o canal relata do cliente.
#[derive(Debug)]
enum FromClient {
    Ready,
    /// Cópia no cliente; `text`: com CF_UNICODETEXT.
    Copied {
        text: bool,
    },
    /// O cliente cola; `text`: pediu CF_UNICODETEXT.
    Wants {
        text: bool,
    },
    /// Resposta ao pedido de texto, em UTF-16LE; `None` se o cliente recusou ou passou do limite.
    Text(Option<Vec<u8>>),
}

/// O que a área de transferência da sessão relata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FromHost {
    /// Cópia na sessão por outro dono; `text`: com texto.
    Copied { text: bool },
    /// Um aplicativo da sessão cola o texto do cliente.
    Paste { serial: u32 },
}

/// Eventos do canal, guardados até a tarefa começar, depois da cortina.
pub struct Events(mpsc::UnboundedReceiver<FromClient>);

/// `None` quando a política proíbe as duas direções: o servidor não roda o canal, que nunca fica pronto.
pub fn channel(directions: Directions) -> Option<(Factory, Events)> {
    (directions.client_to_host || directions.host_to_client).then(|| {
        let (sender, receiver) = mpsc::unbounded_channel();
        (Factory(sender), Events(receiver))
    })
}

pub struct Factory(mpsc::UnboundedSender<FromClient>);

impl CliprdrBackendFactory for Factory {
    fn build_cliprdr_backend(&self) -> Box<dyn CliprdrBackend> {
        Box::new(Backend(self.0.clone()))
    }
}

/// A tarefa da área de transferência já recebe a fila de eventos do servidor quando começa.
impl ServerEventSender for Factory {
    fn set_sender(&mut self, _: mpsc::UnboundedSender<ServerEvent>) {}
}

impl CliprdrServerFactory for Factory {}

#[derive(Debug)]
struct Backend(mpsc::UnboundedSender<FromClient>);

ironrdp_pdu::ironrdp_core::impl_as_any!(Backend);

impl Backend {
    fn relay(&self, event: FromClient) {
        // Fila fechada: a conexão está acabando.
        let _ = self.0.send(event);
    }
}

impl CliprdrBackend for Backend {
    /// Só o cliente manda pasta temporária, para arquivos.
    fn temporary_directory(&self) -> &str {
        ""
    }

    /// Sem arquivos nem travas de dados: só texto.
    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
    }

    fn on_ready(&mut self) {
        self.relay(FromClient::Ready);
    }

    fn on_request_format_list(&mut self) {}

    fn on_process_negotiated_capabilities(&mut self, _: ClipboardGeneralCapabilityFlags) {}

    fn on_remote_copy(&mut self, formats: &[ClipboardFormat]) {
        let text = formats
            .iter()
            .any(|f| f.id == ClipboardFormatId::CF_UNICODETEXT);
        self.relay(FromClient::Copied { text });
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let text = request.format == ClipboardFormatId::CF_UNICODETEXT;
        self.relay(FromClient::Wants { text });
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        let data = response.data();
        let text = (!response.is_error() && data.len() <= MAX_TEXT_BYTES).then(|| data.to_vec());
        self.relay(FromClient::Text(text));
    }

    fn on_file_contents_request(&mut self, _: FileContentsRequest) {}

    fn on_file_contents_response(&mut self, _: FileContentsResponse<'_>) {}

    fn on_lock(&mut self, _: LockDataId) {}

    fn on_unlock(&mut self, _: LockDataId) {}
}

/// De onde vem a área de transferência da sessão.
pub enum Source {
    /// Modo de teste: um texto fixo.
    Test,
    /// O portal da conexão, quando a primeira tela o abrir.
    #[cfg(feature = "capture")]
    Session(watch::Receiver<Option<Arc<Portal>>>),
}

/// A tarefa da área de transferência de uma conexão; descartar encerra.
pub struct Clipboard(JoinHandle<()>);

impl Drop for Clipboard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Clipboard {
    pub fn start(
        source: Source,
        directions: Directions,
        mut released: watch::Receiver<bool>,
        events: mpsc::UnboundedSender<ServerEvent>,
        from_client: Events,
    ) -> Self {
        Self(tokio::task::spawn_local(async move {
            // Como o som, só depois da cortina.
            if released.wait_for(|released| *released).await.is_err() {
                return;
            }
            match source {
                Source::Test => run(TestHost::new(), directions, from_client, events).await,
                #[cfg(feature = "capture")]
                Source::Session(mut portal) => {
                    let Some(portal) = portal
                        .wait_for(Option::is_some)
                        .await
                        .ok()
                        .and_then(|portal| portal.clone())
                    else {
                        return;
                    };
                    // Sem os sinais, o portal não liberou a área de transferência e já disse por quê.
                    let Some(signals) = portal.take_clipboard_signals() else {
                        return;
                    };
                    let host = PortalHost {
                        portal,
                        signals,
                        text: None,
                    };
                    run(host, directions, from_client, events).await;
                }
            }
        }))
    }
}

/// A área de transferência da sessão: o portal ou, no modo de teste, um texto fixo.
trait Host {
    /// `None`: a sessão acabou.
    async fn next(&mut self) -> Option<FromHost>;
    /// O cliente copiou texto: a sessão passa a oferecê-lo.
    async fn offer(&mut self) -> anyhow::Result<()>;
    /// O texto da sessão, para o cliente que cola.
    async fn read(&mut self) -> anyhow::Result<String>;
    /// Entrega da colagem `serial`; `None` a recusa.
    async fn deliver(&mut self, serial: u32, text: Option<&str>) -> anyhow::Result<()>;
}

struct Engine<H> {
    host: H,
    directions: Directions,
    events: mpsc::UnboundedSender<ServerEvent>,
    /// O canal do cliente terminou a inicialização.
    ready: bool,
    host_text: bool,
    client_text: bool,
    /// Colagens da sessão esperando o texto do cliente, que vem de um pedido só.
    pastes: Vec<u32>,
    /// Prazo do pedido de texto em curso.
    asked: Option<Instant>,
}

async fn run<H: Host>(
    host: H,
    directions: Directions,
    Events(mut from_client): Events,
    events: mpsc::UnboundedSender<ServerEvent>,
) {
    let mut engine = Engine {
        host,
        directions,
        events,
        ready: false,
        host_text: false,
        client_text: false,
        pastes: Vec::new(),
        asked: None,
    };
    loop {
        let asked = engine.asked;
        tokio::select! {
            event = from_client.recv() => match event {
                Some(event) => engine.client(event).await,
                None => return,
            },
            event = engine.host.next() => match event {
                Some(event) => engine.session(event).await,
                None => {
                    tracing::debug!("área de transferência da sessão encerrada");
                    return;
                }
            },
            () = tokio::time::sleep_until(asked.unwrap_or_else(Instant::now)), if asked.is_some() => {
                tracing::debug!("o cliente não entregou o texto no prazo");
                engine.asked = None;
                engine.deliver_all(None).await;
            }
        }
    }
}

impl<H: Host> Engine<H> {
    fn send(&self, message: ClipboardMessage) {
        let _ = self.events.send(ServerEvent::Clipboard(message));
    }

    async fn client(&mut self, event: FromClient) {
        match event {
            FromClient::Ready => {
                tracing::debug!("área de transferência do cliente pronta");
                self.ready = true;
                if self.host_text {
                    self.announce(true);
                }
            }
            FromClient::Copied { text } => {
                tracing::debug!(text, "cópia no cliente");
                if !self.directions.client_to_host {
                    tracing::debug!("cópia do cliente ignorada: a política proíbe cliente → host");
                    return;
                }
                self.client_text = text;
                if text && let Err(e) = self.host.offer().await {
                    tracing::warn!(
                        error = format!("{e:#}"),
                        "a sessão recusou o texto do cliente"
                    );
                }
            }
            FromClient::Wants { text } => {
                tracing::debug!(text, "o cliente pediu o texto da sessão");
                let response = if text && self.directions.host_to_client && self.host_text {
                    match self.host.read().await {
                        Ok(text) => OwnedFormatDataResponse::new_unicode_string(&crlf(&text)),
                        Err(e) => {
                            tracing::debug!(
                                error = format!("{e:#}"),
                                "texto da sessão indisponível"
                            );
                            OwnedFormatDataResponse::new_error()
                        }
                    }
                } else {
                    OwnedFormatDataResponse::new_error()
                };
                self.send(ClipboardMessage::SendFormatData(response));
            }
            FromClient::Text(data) => {
                self.asked = None;
                let text = data.map(|data| lf(&decode_utf16(&data)));
                self.deliver_all(text.as_deref()).await;
            }
        }
    }

    async fn session(&mut self, event: FromHost) {
        match event {
            FromHost::Copied { text } => {
                tracing::debug!(text, "cópia na sessão");
                self.host_text = text;
                if self.ready {
                    self.announce(text);
                }
            }
            FromHost::Paste { serial } => {
                tracing::debug!(serial, "a sessão pediu o texto do cliente");
                // Sem texto do cliente, a colagem falha em vez de entregar texto antigo.
                if !(self.directions.client_to_host && self.client_text) {
                    self.deliver(serial, None).await;
                    return;
                }
                self.pastes.push(serial);
                if self.asked.is_none() {
                    self.asked = Some(Instant::now() + TRANSFER_TIMEOUT);
                    self.send(ClipboardMessage::SendInitiatePaste(
                        ClipboardFormatId::CF_UNICODETEXT,
                    ));
                }
            }
        }
    }

    async fn deliver_all(&mut self, text: Option<&str>) {
        for serial in std::mem::take(&mut self.pastes) {
            self.deliver(serial, text).await;
        }
    }

    async fn deliver(&mut self, serial: u32, text: Option<&str>) {
        if let Err(e) = self.host.deliver(serial, text).await {
            tracing::debug!(error = format!("{e:#}"), "colagem na sessão falhou");
        }
    }

    /// Para o cliente, a sessão tem CF_UNICODETEXT ou nada.
    fn announce(&self, text: bool) {
        if !self.directions.host_to_client {
            return;
        }
        let formats = if text {
            vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]
        } else {
            Vec::new()
        };
        self.send(ClipboardMessage::SendInitiateCopy(formats));
    }
}

/// Modo de teste: a sessão começa com um texto fixo e cola na hora cada texto do cliente, conferido com
/// o esperado sem ir ao log.
struct TestHost {
    queue: VecDeque<FromHost>,
    serial: u32,
}

impl TestHost {
    fn new() -> Self {
        Self {
            queue: VecDeque::from([FromHost::Copied { text: true }]),
            serial: 0,
        }
    }
}

impl Host for TestHost {
    async fn next(&mut self) -> Option<FromHost> {
        match self.queue.pop_front() {
            Some(event) => Some(event),
            None => std::future::pending().await,
        }
    }

    async fn offer(&mut self) -> anyhow::Result<()> {
        self.serial += 1;
        self.queue.push_back(FromHost::Paste {
            serial: self.serial,
        });
        Ok(())
    }

    async fn read(&mut self) -> anyhow::Result<String> {
        Ok(TEST_HOST_TEXT.to_owned())
    }

    async fn deliver(&mut self, _: u32, text: Option<&str>) -> anyhow::Result<()> {
        match text {
            Some(TEST_CLIENT_TEXT) => tracing::info!("texto do cliente conferido"),
            Some(_) => tracing::warn!("texto do cliente diferente do esperado"),
            None => tracing::warn!("colagem do texto do cliente recusada"),
        }
        Ok(())
    }
}

#[cfg(feature = "capture")]
struct PortalHost {
    portal: Arc<Portal>,
    signals: ClipboardSignals,
    /// Tipo de texto da última cópia na sessão.
    text: Option<&'static str>,
}

#[cfg(feature = "capture")]
impl PortalHost {
    async fn write(&self, serial: u32, text: &str) -> anyhow::Result<()> {
        use anyhow::Context as _;
        use tokio::io::AsyncWriteExt as _;

        let fd = self.portal.selection_write(serial).await?;
        let mut pipe = tokio::net::unix::pipe::Sender::from_owned_fd(fd)?;
        tokio::time::timeout(TRANSFER_TIMEOUT, pipe.write_all(text.as_bytes()))
            .await
            .context("a sessão não leu o texto no prazo")??;
        Ok(())
    }
}

#[cfg(feature = "capture")]
impl Host for PortalHost {
    async fn next(&mut self) -> Option<FromHost> {
        loop {
            match self.signals.next().await? {
                // A oferta do texto do cliente.
                ClipboardSignal::OwnerChanged { ours: true, .. } => {}
                ClipboardSignal::OwnerChanged { mime_types, .. } => {
                    self.text = SESSION_TEXT
                        .into_iter()
                        .find(|text| mime_types.iter().any(|mime| mime == text));
                    return Some(FromHost::Copied {
                        text: self.text.is_some(),
                    });
                }
                ClipboardSignal::Transfer { serial } => return Some(FromHost::Paste { serial }),
            }
        }
    }

    async fn offer(&mut self) -> anyhow::Result<()> {
        self.portal.set_selection(&CLIENT_TEXT).await
    }

    async fn read(&mut self) -> anyhow::Result<String> {
        use anyhow::Context as _;
        use tokio::io::AsyncReadExt as _;

        let mime = self.text.context("a sessão não tem texto")?;
        let fd = self.portal.selection_read(mime).await?;
        let pipe = tokio::net::unix::pipe::Receiver::from_owned_fd(fd)?;
        let mut bytes = Vec::new();
        let limit = u64::try_from(MAX_TEXT_BYTES)? + 1;
        tokio::time::timeout(TRANSFER_TIMEOUT, pipe.take(limit).read_to_end(&mut bytes))
            .await
            .context("a sessão não entregou o texto no prazo")??;
        anyhow::ensure!(
            bytes.len() <= MAX_TEXT_BYTES,
            "texto da sessão acima do limite"
        );
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn deliver(&mut self, serial: u32, text: Option<&str>) -> anyhow::Result<()> {
        let written = match text {
            Some(text) => self
                .write(serial, text)
                .await
                .inspect_err(|e| {
                    tracing::debug!(error = format!("{e:#}"), "texto não entregue à sessão")
                })
                .is_ok(),
            None => false,
        };
        self.portal.selection_write_done(serial, written).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOTH: Directions = Directions {
        client_to_host: true,
        host_to_client: true,
    };

    #[derive(Debug, PartialEq, Eq)]
    enum Call {
        Offer,
        Read,
        Deliver(u32, Option<String>),
    }

    /// Sessão roteirizada pelo teste: os eventos chegam por uma fila e as chamadas saem por outra.
    struct Scripted {
        events: mpsc::UnboundedReceiver<FromHost>,
        calls: mpsc::UnboundedSender<Call>,
    }

    impl Host for Scripted {
        async fn next(&mut self) -> Option<FromHost> {
            self.events.recv().await
        }

        async fn offer(&mut self) -> anyhow::Result<()> {
            let _ = self.calls.send(Call::Offer);
            Ok(())
        }

        async fn read(&mut self) -> anyhow::Result<String> {
            let _ = self.calls.send(Call::Read);
            Ok("um\ndois".to_owned())
        }

        async fn deliver(&mut self, serial: u32, text: Option<&str>) -> anyhow::Result<()> {
            let _ = self
                .calls
                .send(Call::Deliver(serial, text.map(str::to_owned)));
            Ok(())
        }
    }

    struct Script {
        client: mpsc::UnboundedSender<FromClient>,
        host: mpsc::UnboundedSender<FromHost>,
        server: mpsc::UnboundedReceiver<ServerEvent>,
        calls: mpsc::UnboundedReceiver<Call>,
    }

    impl Script {
        fn client(&self, event: FromClient) {
            self.client.send(event).unwrap();
        }

        fn host(&self, event: FromHost) {
            self.host.send(event).unwrap();
        }

        async fn message(&mut self) -> ClipboardMessage {
            match self.server.recv().await {
                Some(ServerEvent::Clipboard(message)) => message,
                other => panic!("esperava mensagem da área de transferência: {other:?}"),
            }
        }

        async fn call(&mut self) -> Call {
            self.calls.recv().await.expect("chamada à sessão")
        }

        async fn response(&mut self) -> OwnedFormatDataResponse {
            match self.message().await {
                ClipboardMessage::SendFormatData(response) => response,
                other => panic!("esperava a resposta ao pedido do cliente: {other:?}"),
            }
        }

        async fn formats(&mut self) -> Vec<ClipboardFormat> {
            match self.message().await {
                ClipboardMessage::SendInitiateCopy(formats) => formats,
                other => panic!("esperava a lista de formatos: {other:?}"),
            }
        }
    }

    fn scripted(directions: Directions) -> (impl Future<Output = ()>, Script) {
        let (client, from_client) = mpsc::unbounded_channel();
        let (host, events) = mpsc::unbounded_channel();
        let (calls_sender, calls) = mpsc::unbounded_channel();
        let (server_sender, server) = mpsc::unbounded_channel();
        let host_side = Scripted {
            events,
            calls: calls_sender,
        };
        let engine = run(host_side, directions, Events(from_client), server_sender);
        let script = Script {
            client,
            host,
            server,
            calls,
        };
        (engine, script)
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[tokio::test]
    async fn text_crosses_only_when_someone_pastes() {
        let (engine, mut script) = scripted(BOTH);
        let steps = async move {
            // A cópia na sessão só vira anúncio depois que o canal do cliente fica pronto.
            script.host(FromHost::Copied { text: true });
            script.client(FromClient::Ready);
            let text = vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)];
            assert_eq!(script.formats().await, text);

            script.client(FromClient::Wants { text: true });
            assert_eq!(script.call().await, Call::Read);
            let response = script.response().await;
            assert_eq!(
                response.data(),
                OwnedFormatDataResponse::new_unicode_string("um\r\ndois").data()
            );

            // Duas colagens na sessão, um pedido só ao cliente.
            script.client(FromClient::Copied { text: true });
            assert_eq!(script.call().await, Call::Offer);
            script.host(FromHost::Paste { serial: 7 });
            script.host(FromHost::Paste { serial: 8 });
            assert!(matches!(
                script.message().await,
                ClipboardMessage::SendInitiatePaste(ClipboardFormatId::CF_UNICODETEXT)
            ));
            script.client(FromClient::Text(Some(utf16("a\r\nb\0lixo"))));
            for serial in [7, 8] {
                assert_eq!(
                    script.call().await,
                    Call::Deliver(serial, Some("a\nb".to_owned()))
                );
            }
            assert!(script.server.try_recv().is_err());

            script.host(FromHost::Copied { text: false });
            assert_eq!(script.formats().await, Vec::new());
        };
        tokio::join!(engine, steps);
    }

    #[tokio::test]
    async fn each_direction_follows_the_policy() {
        let (engine, mut script) = scripted(Directions {
            client_to_host: true,
            host_to_client: false,
        });
        let steps = async move {
            // Sessão → cliente proibido: nada de anúncio, e o pedido do cliente é recusado sem ler a
            // sessão.
            script.host(FromHost::Copied { text: true });
            script.client(FromClient::Ready);
            script.client(FromClient::Wants { text: true });
            assert!(script.response().await.is_error());
            script.client(FromClient::Copied { text: true });
            assert_eq!(script.call().await, Call::Offer);
        };
        tokio::join!(engine, steps);

        let (engine, mut script) = scripted(Directions {
            client_to_host: false,
            host_to_client: true,
        });
        let steps = async move {
            // Cliente → sessão proibido: a cópia do cliente não vira oferta e a colagem falha sem
            // pedir nada ao cliente.
            script.client(FromClient::Ready);
            script.client(FromClient::Copied { text: true });
            script.host(FromHost::Paste { serial: 1 });
            assert_eq!(script.call().await, Call::Deliver(1, None));
            assert!(script.server.try_recv().is_err());
        };
        tokio::join!(engine, steps);
    }

    #[tokio::test(start_paused = true)]
    async fn paste_fails_when_the_client_does_not_answer() {
        let (engine, mut script) = scripted(BOTH);
        let steps = async move {
            script.client(FromClient::Ready);
            script.client(FromClient::Copied { text: true });
            assert_eq!(script.call().await, Call::Offer);
            script.host(FromHost::Paste { serial: 3 });
            assert!(matches!(
                script.message().await,
                ClipboardMessage::SendInitiatePaste(_)
            ));
            let asked = Instant::now();
            assert_eq!(script.call().await, Call::Deliver(3, None));
            assert_eq!(asked.elapsed(), TRANSFER_TIMEOUT);
        };
        tokio::join!(engine, steps);
    }

    #[test]
    fn client_text_over_the_limit_or_refused_does_not_cross() {
        let (sender, mut receiver) = mpsc::unbounded_channel();
        let mut backend = Backend(sender);
        backend.on_format_data_response(FormatDataResponse::new_data(utf16("ok")));
        let huge = vec![b'a'; MAX_TEXT_BYTES + 1];
        backend.on_format_data_response(FormatDataResponse::new_data(huge));
        backend.on_format_data_response(FormatDataResponse::new_error());
        assert!(
            matches!(receiver.try_recv(), Ok(FromClient::Text(Some(data))) if data == utf16("ok"))
        );
        assert!(matches!(receiver.try_recv(), Ok(FromClient::Text(None))));
        assert!(matches!(receiver.try_recv(), Ok(FromClient::Text(None))));
    }

    #[test]
    fn policy_without_directions_drops_the_channel() {
        let none = Directions {
            client_to_host: false,
            host_to_client: false,
        };
        assert!(channel(none).is_none());
        assert!(channel(BOTH).is_some());
    }
}
