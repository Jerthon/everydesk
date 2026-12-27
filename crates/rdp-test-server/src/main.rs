//! Servidor RDP de teste em loopback: TLS com certificado autoassinado novo a cada execução,
//! CredSSP/NLA com NTLM e credencial fixa de teste, um bloco de cor redesenhado periodicamente e,
//! opcionalmente, um redimensionamento pelo servidor e uma sequência de cursores (`--pointer`).
//! Escuta só em 127.0.0.1.
//!
//! Protocolo com o teste: a primeira linha na saída padrão é
//! `READY port=<porta> sha256=<impressão>`; depois cada input recebido vira `INPUT <evento>`, e o pedido do
//! cliente para parar ou retomar a imagem, `INPUT Suppressed(<sim ou não>)`.
//! O processo termina quando a entrada padrão fecha (o teste morreu ou terminou).

use std::io::{BufRead as _, Write as _};
use std::num::{NonZeroU16, NonZeroUsize};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context as _, bail};
use async_trait::async_trait;
use bytes::Bytes;
use ironrdp_pdu::rdp::capability_sets::BitmapCodecs;
use ironrdp_server::tokio_rustls::TlsAcceptor;
use ironrdp_server::tokio_rustls::rustls::ServerConfig;
use ironrdp_server::tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use ironrdp_server::{
    BitmapUpdate, DesktopSize, DisplayUpdate, KeyboardEvent, MouseEvent, PixelFormat, RGBAPointer,
    RdpServer, RdpServerDisplay, RdpServerDisplayUpdates, RdpServerInputHandler,
};
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct Options {
    user: String,
    password: String,
    size: (u16, u16),
    block: (u16, u16, u16),
    color: [u8; 4],
    interval_ms: u64,
    resize_to: Option<(u16, u16)>,
    pointer: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            user: "laboratorio".to_owned(),
            password: "senha-de-teste-loopback".to_owned(),
            size: (320, 200),
            block: (16, 16, 32),
            color: [0x20, 0x60, 0xC0, 0xFF],
            interval_ms: 100,
            resize_to: None,
            pointer: false,
        }
    }
}

/// Cursor 8×6 com ponto quente em (2, 3): linha de cima vermelha opaca e o resto verde com metade
/// da opacidade, em BGRA. Os testes dos motores conferem esses mesmos valores.
const POINTER_SIZE: (u16, u16) = (8, 6);
const POINTER_HOTSPOT: (u16, u16) = (2, 3);
const POINTER_TOP: [u8; 4] = [0x00, 0x00, 0xFF, 0xFF];
const POINTER_BODY: [u8; 4] = [0x00, 0xFF, 0x00, 0x80];
const POINTER_CACHE_INDEX: u16 = 1;

fn test_pointer() -> RGBAPointer {
    let (width, height) = POINTER_SIZE;
    // O ponteiro de 32 bits do RDP vai de baixo para cima.
    let mut data = POINTER_BODY.repeat(usize::from(width) * usize::from(height - 1));
    data.extend(POINTER_TOP.repeat(usize::from(width)));
    RGBAPointer {
        cache_index: POINTER_CACHE_INDEX,
        width,
        height,
        hot_x: POINTER_HOTSPOT.0,
        hot_y: POINTER_HOTSPOT.1,
        data,
    }
}

/// Como o `everydesk-rdpd` esconde o cursor: o `ironrdp-server` descarta o `HidePointer`.
fn transparent_pointer() -> RGBAPointer {
    RGBAPointer {
        cache_index: POINTER_CACHE_INDEX + 1,
        width: 32,
        height: 32,
        hot_x: 0,
        hot_y: 0,
        data: vec![0; 32 * 32 * 4],
    }
}

fn pair(value: &str) -> anyhow::Result<(u16, u16)> {
    let (w, h) = value.split_once('x').context("esperado LxA")?;
    Ok((w.parse()?, h.parse()?))
}

fn parse_args() -> anyhow::Result<Options> {
    let mut options = Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let mut value = || args.next().with_context(|| format!("{flag} exige valor"));
        match flag.as_str() {
            "--user" => options.user = value()?,
            "--password" => options.password = value()?,
            "--size" => options.size = pair(&value()?)?,
            "--resize-to" => options.resize_to = Some(pair(&value()?)?),
            "--interval-ms" => options.interval_ms = value()?.parse()?,
            "--pointer" => options.pointer = true,
            "--block" => {
                let raw = value()?;
                let parts: Vec<u16> = raw.split(',').map(str::parse).collect::<Result<_, _>>()?;
                let [x, y, side] = parts[..] else {
                    bail!("--block espera X,Y,LADO");
                };
                options.block = (x, y, side);
            }
            "--color" => {
                let bytes = hex::decode(value()?)?;
                options.color = bytes
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("--color espera BGRA em 8 dígitos hex"))?;
            }
            other => bail!("opção desconhecida: {other}"),
        }
    }
    Ok(options)
}

fn emit(line: &str) {
    let mut out = std::io::stdout().lock();
    // Saída fechada: o teste já foi embora e não há a quem avisar.
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

#[derive(Clone)]
struct Handler {
    options: Arc<Options>,
    suppressed: Arc<AtomicBool>,
}

impl RdpServerInputHandler for Handler {
    fn keyboard(&mut self, event: KeyboardEvent) {
        emit(&format!("INPUT {event:?}"));
    }

    fn mouse(&mut self, event: MouseEvent) {
        if !matches!(event, MouseEvent::Move { .. }) {
            emit(&format!("INPUT {event:?}"));
        }
    }
}

#[async_trait]
impl RdpServerDisplay for Handler {
    async fn size(&mut self) -> DesktopSize {
        DesktopSize {
            width: self.options.size.0,
            height: self.options.size.1,
        }
    }

    async fn updates(&mut self) -> anyhow::Result<Box<dyn RdpServerDisplayUpdates>> {
        Ok(Box::new(Updates {
            sent: 0,
            options: Arc::clone(&self.options),
            suppressed: Arc::clone(&self.suppressed),
            reported: false,
        }))
    }
}

struct Updates {
    sent: u32,
    options: Arc<Options>,
    suppressed: Arc<AtomicBool>,
    reported: bool,
}

#[async_trait]
impl RdpServerDisplayUpdates for Updates {
    async fn next_update(&mut self) -> anyhow::Result<Option<DisplayUpdate>> {
        let delay = if self.sent == 0 {
            10
        } else {
            self.options.interval_ms
        };
        tokio::time::sleep(Duration::from_millis(delay)).await;
        let suppressed = self.suppressed.load(Ordering::Relaxed);
        if suppressed != std::mem::replace(&mut self.reported, suppressed) {
            emit(&format!("INPUT Suppressed({suppressed})"));
        }
        self.sent += 1;
        if self.sent == 4
            && let Some((width, height)) = self.options.resize_to
        {
            return Ok(Some(DisplayUpdate::Resize(DesktopSize { width, height })));
        }
        if self.options.pointer {
            // Novo, escondido e o primeiro de novo pelo cache.
            match self.sent {
                2 => return Ok(Some(DisplayUpdate::RGBAPointer(test_pointer()))),
                3 => return Ok(Some(DisplayUpdate::RGBAPointer(transparent_pointer()))),
                5 => return Ok(Some(DisplayUpdate::CachedPointer(POINTER_CACHE_INDEX))),
                _ => {}
            }
        }
        let (x, y, side) = self.options.block;
        let side_nz = NonZeroU16::new(side).context("lado positivo")?;
        let data = self
            .options
            .color
            .repeat(usize::from(side) * usize::from(side));
        Ok(Some(DisplayUpdate::Bitmap(BitmapUpdate {
            x,
            y,
            width: side_nz,
            height: side_nz,
            format: PixelFormat::BgrA32,
            data: Bytes::from(data),
            stride: NonZeroUsize::new(usize::from(side) * 4).context("stride positivo")?,
        })))
    }
}

fn main() -> anyhow::Result<()> {
    let options = Arc::new(parse_args()?);
    let key = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])?.self_signed(&key)?;
    let cert_der = cert.der().clone();
    let fingerprint = hex::encode(Sha256::digest(cert_der.as_ref()));
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
    let public_key = key.public_key_raw().to_vec();

    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;

    // Sem a entrada padrão, o processo que nos criou morreu: encerrar evita servidor órfão.
    std::thread::spawn(|| {
        for line in std::io::stdin().lock().lines() {
            if line.is_err() {
                break;
            }
        }
        std::process::exit(0);
    });

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let listener = TcpListener::from_std(listener)?;
        let suppressed = Arc::new(AtomicBool::new(false));
        let handler = Handler {
            options: Arc::clone(&options),
            suppressed: Arc::clone(&suppressed),
        };
        let mut server = RdpServer::builder()
            .with_addr(addr)
            .with_hybrid(TlsAcceptor::from(Arc::new(tls)), public_key)
            .with_input_handler(handler.clone())
            .with_display_handler(handler)
            .with_bitmap_codecs(BitmapCodecs(Vec::new()))
            .with_display_suppressed_handle(suppressed)
            .build();
        server.set_credentials(Some(ironrdp_server::Credentials {
            username: options.user.clone(),
            password: options.password.clone(),
            domain: None,
        }));
        emit(&format!("READY port={} sha256={fingerprint}", addr.port()));
        while let Ok((stream, _)) = listener.accept().await {
            let _ = server.run_connection(stream).await;
        }
        anyhow::Ok(())
    })
}
