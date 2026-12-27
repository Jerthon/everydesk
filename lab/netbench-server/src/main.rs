//! Servidor de marcadores da bancada de rede: a cada intervalo desenha um bloco 64×64 de ruído
//! (a compressão não o torna trivial, como vídeo ou rolagem) com dois marcadores na borda: a
//! sequência do quadro (linha 0) e o último token de input recebido (linha 1). Escuta só em
//! 127.0.0.1 com certificado autoassinado novo a cada execução.
//!
//! Protocolo com o `ed-netbench`: a primeira linha na saída padrão é
//! `READY port=<porta> sha256=<impressão>`; depois, cada quadro entregue para envio vira
//! `FRAME <seq> <unix_nanos>`. Termina quando a entrada padrão fecha.

use std::io::{BufRead as _, Write as _};
use std::num::{NonZeroU16, NonZeroUsize};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use async_trait::async_trait;
use ironrdp_pdu::rdp::capability_sets::BitmapCodecs;
use ironrdp_server::tokio_rustls::TlsAcceptor;
use ironrdp_server::tokio_rustls::rustls::ServerConfig;
use ironrdp_server::tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use ironrdp_server::{
    BitmapUpdate, DesktopSize, DisplayUpdate, KeyboardEvent, MouseEvent, PixelFormat, RdpServer,
    RdpServerDisplay, RdpServerDisplayUpdates, RdpServerInputHandler,
};
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;

const USER: &str = "bancada";
const PASSWORD: &str = "senha-local-da-bancada";
const SURFACE: (u16, u16) = (320, 240);
const BLOCK: u16 = 64;
const MARKER_PIXELS: usize = 8;

/// Cada nibble vai nos três canais de um pixel, no meio da faixa (`n*16+8`): tolera o pequeno erro
/// de conversão de cor sem perder o valor. O decodificador fica no `ed-netbench`.
fn encode_marker(row: &mut [u8], value: u32) {
    for (index, pixel) in row
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .take(MARKER_PIXELS)
        .enumerate()
    {
        let nibble = ((value >> (4 * index)) & 0xF) as u8;
        let level = (nibble << 4) | 0x08;
        *pixel = [level, level, level, 0xFF];
    }
}

fn noise(seed: u32, buffer: &mut [u8]) {
    let mut state = seed.wrapping_mul(0x9E37_79B9) | 1;
    for byte in buffer {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        *byte = (state >> 24) as u8;
    }
}

fn frame_block(seq: u32, token: u16) -> Vec<u8> {
    let stride = usize::from(BLOCK) * 4;
    let mut data = vec![0u8; stride * usize::from(BLOCK)];
    noise(seq, &mut data[2 * stride..]);
    encode_marker(&mut data[..stride], seq);
    encode_marker(&mut data[stride..2 * stride], u32::from(token));
    for pixel in data.as_chunks_mut::<4>().0.iter_mut() {
        pixel[3] = 0xFF;
    }
    data
}

fn unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos())
}

#[derive(Clone)]
struct Handler {
    token: Arc<AtomicU16>,
    frames: mpsc::Sender<(u32, u128)>,
    interval: Duration,
}

impl RdpServerInputHandler for Handler {
    fn keyboard(&mut self, _event: KeyboardEvent) {}

    fn mouse(&mut self, event: MouseEvent) {
        if let MouseEvent::Move { x, .. } = event {
            self.token.store(x, Ordering::Relaxed);
        }
    }
}

#[async_trait]
impl RdpServerDisplay for Handler {
    async fn size(&mut self) -> DesktopSize {
        DesktopSize {
            width: SURFACE.0,
            height: SURFACE.1,
        }
    }

    async fn updates(&mut self) -> anyhow::Result<Box<dyn RdpServerDisplayUpdates>> {
        Ok(Box::new(Updates {
            handler: self.clone(),
            seq: 0,
        }))
    }
}

struct Updates {
    handler: Handler,
    seq: u32,
}

#[async_trait]
impl RdpServerDisplayUpdates for Updates {
    async fn next_update(&mut self) -> anyhow::Result<Option<DisplayUpdate>> {
        tokio::time::sleep(self.handler.interval).await;
        self.seq = self.seq.wrapping_add(1);
        let token = self.handler.token.load(Ordering::Relaxed);
        let data = frame_block(self.seq, token);
        // Marcado quando o quadro é entregue para envio: a fila TCP sob banda baixa entra no
        // atraso medido, como num enlace real congestionado.
        let _ = self.handler.frames.send((self.seq, unix_nanos()));
        let side = NonZeroU16::new(BLOCK).context("lado do bloco")?;
        Ok(Some(DisplayUpdate::Bitmap(BitmapUpdate {
            x: 0,
            y: 0,
            width: side,
            height: side,
            format: PixelFormat::BgrA32,
            data: bytes::Bytes::from(data),
            stride: NonZeroUsize::new(usize::from(BLOCK) * 4).context("stride")?,
        })))
    }
}

fn interval_from_args() -> anyhow::Result<Duration> {
    let mut interval = Duration::from_millis(33);
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--interval-ms" => {
                let value: u64 = args.next().context("--interval-ms exige valor")?.parse()?;
                interval = Duration::from_millis(value.clamp(5, 1000));
            }
            other => anyhow::bail!("opção desconhecida: {other}"),
        }
    }
    Ok(interval)
}

fn main() -> anyhow::Result<()> {
    let interval = interval_from_args()?;
    let key = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])?.self_signed(&key)?;
    let cert_der = cert.der().clone();
    let fingerprint = hex::encode(Sha256::digest(cert_der.as_ref()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert_der],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )?;
    let public_key = key.public_key_raw().to_vec();

    let (frames_tx, frames_rx) = mpsc::channel::<(u32, u128)>();
    // Escrita numa thread própria: o laço de quadros nunca espera a saída padrão.
    std::thread::spawn(move || {
        let stdout = std::io::stdout();
        for (seq, at) in frames_rx {
            let mut out = stdout.lock();
            if writeln!(out, "FRAME {seq} {at}")
                .and_then(|()| out.flush())
                .is_err()
            {
                return;
            }
        }
    });
    // Entrada padrão fechada = a bancada terminou ou morreu: o servidor não fica órfão.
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
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let handler = Handler {
            token: Arc::new(AtomicU16::new(0)),
            frames: frames_tx,
            interval,
        };
        let mut server = RdpServer::builder()
            .with_addr(addr)
            .with_hybrid(TlsAcceptor::from(Arc::new(tls)), public_key)
            .with_input_handler(handler.clone())
            .with_display_handler(handler)
            .with_bitmap_codecs(BitmapCodecs(Vec::new()))
            .build();
        server.set_credentials(Some(ironrdp_server::Credentials {
            username: USER.to_owned(),
            password: PASSWORD.to_owned(),
            domain: None,
        }));
        {
            let mut out = std::io::stdout().lock();
            writeln!(out, "READY port={} sha256={fingerprint}", addr.port())?;
            out.flush()?;
        }
        while let Ok((stream, _)) = listener.accept().await {
            let _ = server.run_connection(stream).await;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers_use_mid_band_nibbles() {
        let block = frame_block(0x1234_5678, 0x00AB);
        assert_eq!(block[0], 0x88, "nibble 8 do quadro");
        assert_eq!(block[4], 0x78, "nibble 7 do quadro");
        let stride = usize::from(BLOCK) * 4;
        assert_eq!(block[stride], 0xB8, "nibble B do token");
        assert_eq!(block[stride + 4], 0xA8, "nibble A do token");
        assert!(
            block
                .as_chunks::<4>()
                .0
                .iter()
                .all(|pixel| pixel[3] == 0xFF)
        );
    }
}
