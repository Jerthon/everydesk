//! Motor IronRDP pelo RD Gateway: um gateway MS-TSGU simulado em loopback (TLS, Basic e WebSocket) leva o
//! túnel até o servidor RDP de teste. Nenhum gateway nem servidor RDP do sistema é tocado.
#![cfg(feature = "ironrdp")]

mod support;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use everydesk_core::profile::GatewayTransport;
use everydesk_core::{Identity, ReasonCode};
use everydesk_rdp::iron::IronRdpEngine;
use everydesk_rdp::{
    ConnectError, ConnectRequest, Credentials, GatewayRequest, RdpEngine, sha256_fingerprint,
};
use futures_util::{SinkExt as _, StreamExt as _};
use support::*;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::{self, ServerConfig};
use tokio_rustls::server::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use zeroize::Zeroizing;

const GW_USER: &str = "CORP\\gw.operador";
const GW_PASSWORD: &str = "senha-so-do-gateway";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_runs_through_the_gateway_tunnel() {
    let server = spawn_server(None);
    let gateway = spawn_gateway(Mode::Relay(server.addr)).await;
    let recorder = Arc::new(Recorder {
        pinned: Some(server.fingerprint.clone()),
        pinned_gateway: Some(gateway.fingerprint.clone()),
        ..Recorder::default()
    });
    let session = IronRdpEngine::new()
        .connect(via(&gateway, server.addr.port()), recorder.clone())
        .await
        .expect("sessão pelo gateway");

    {
        let events = lock(&recorder.events);
        let position = |name: &str| events.iter().position(|e| e == name).unwrap();
        assert!(position("gateway-cert") < position("Gateway"));
        assert!(position("Gateway") < position("Transport"));
        assert!(position("Transport") < position("cert"));
        assert!(position("cert") < position("Tls"));
        assert!(position("Channels") < position("Active"));
    }
    {
        let seen = lock(&gateway.seen);
        // A credencial do gateway, nunca a do host (SEC-12), e só depois da aprovação do certificado.
        let basic =
            base64::engine::general_purpose::STANDARD.encode(format!("{GW_USER}:{GW_PASSWORD}"));
        assert_eq!(seen.authorization, vec![format!("Basic {basic}")]);
        assert_eq!(
            seen.channel,
            Some(("localhost".to_owned(), server.addr.port()))
        );
    }

    wait_until("bloco desenhado pelo servidor", || {
        pixel_at(
            &lock(&recorder.frames),
            BLOCK_ORIGIN.0 + 3,
            BLOCK_ORIGIN.1 + 5,
        )
        .is_some()
    })
    .await;
    session.disconnect();
}

#[tokio::test]
async fn refused_gateway_certificate_sends_nothing() {
    let gateway = spawn_gateway(Mode::Relay("127.0.0.1:9".parse().unwrap())).await;
    let recorder = Arc::new(Recorder::default());
    let err = IronRdpEngine::new()
        .connect(via(&gateway, 3389), recorder.clone())
        .await
        .unwrap_err();
    assert_eq!(
        err,
        ConnectError::CertificateRejected(ReasonCode::CertPinMismatch)
    );
    assert_eq!(*lock(&recorder.events), vec!["gateway-cert".to_owned()]);
    wait_until("conexão de apresentação encerrada", || {
        lock(&gateway.seen).closed == 1
    })
    .await;
    assert_eq!(lock(&gateway.seen).requests, 0);
}

#[tokio::test]
async fn gateway_cannot_swap_the_approved_certificate() {
    let gateway = spawn_gateway(Mode::Swap).await;
    let recorder = Arc::new(Recorder {
        pinned_gateway: Some(gateway.fingerprint.clone()),
        ..Recorder::default()
    });
    let err = IronRdpEngine::new()
        .connect(via(&gateway, 3389), recorder)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        ConnectError::CertificateRejected(ReasonCode::GwCertificate)
    );
    assert_eq!(lock(&gateway.seen).requests, 0);
}

#[tokio::test]
async fn mandatory_consent_is_never_accepted_for_the_person() {
    let gateway = spawn_gateway(Mode::Consent).await;
    let recorder = Arc::new(Recorder {
        pinned_gateway: Some(gateway.fingerprint.clone()),
        ..Recorder::default()
    });
    let err = IronRdpEngine::new()
        .connect(via(&gateway, 3389), recorder.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ConnectError::Gateway {
                code: ReasonCode::GwPolicyDenied,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(!lock(&recorder.events).contains(&"Gateway".to_owned()));
}

#[tokio::test]
async fn gateway_dropping_the_http_transport_gets_rpc_over_http() {
    let gateway = spawn_gateway(Mode::DropsHttp).await;
    let recorder = Arc::new(Recorder {
        pinned_gateway: Some(gateway.fingerprint.clone()),
        ..Recorder::default()
    });
    let err = IronRdpEngine::new()
        .connect(via(&gateway, 3389), recorder)
        .await
        .unwrap_err();
    // Sem proxy RPC (404) o teste para aí; o que importa é a tentativa, no gateway e certificado aprovados.
    let (ConnectError::Network(detail) | ConnectError::Protocol(detail)) = &err else {
        panic!("falha de transporte esperada: {err:?}");
    };
    assert!(
        detail.contains("transporte HTTP:") && detail.contains("RPC-over-HTTP:"),
        "{detail}"
    );
    let seen = lock(&gateway.seen);
    let http = seen.http.first().expect("pedido do transporte HTTP");
    assert!(http.starts_with("RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\n"));
    assert_eq!(
        header(http, "user-agent").as_deref(),
        Some("MS-RDGateway/1.0")
    );
    assert!(!seen.rpc.is_empty());
    for line in &seen.rpc {
        assert!(
            (line.starts_with("RPC_IN_DATA ") || line.starts_with("RPC_OUT_DATA "))
                && line.contains(" /rpc/rpcproxy.dll?localhost:3388 "),
            "{line}"
        );
    }
}

#[tokio::test]
async fn refused_credentials_do_not_switch_transport() {
    let gateway = spawn_gateway(Mode::Denied).await;
    let recorder = Arc::new(Recorder {
        pinned_gateway: Some(gateway.fingerprint.clone()),
        ..Recorder::default()
    });
    let err = IronRdpEngine::new()
        .connect(via(&gateway, 3389), recorder)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ConnectError::Gateway {
                code: ReasonCode::GwAuthFailed,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(lock(&gateway.seen).rpc.is_empty());
}

fn via(gateway: &Gateway, target_port: u16) -> ConnectRequest {
    let mut req = request("localhost", target_port, PASSWORD);
    req.gateway = Some(GatewayRequest {
        host: "localhost".to_owned(),
        port: gateway.port,
        transport: GatewayTransport::Auto,
        credentials: Credentials::new(
            Identity::parse(GW_USER).expect("conta do gateway"),
            Zeroizing::new(GW_PASSWORD.to_owned()),
        ),
    });
    req
}

#[derive(Clone, Copy)]
enum Mode {
    /// Túnel completo até o servidor RDP de teste.
    Relay(SocketAddr),
    /// Outro certificado depois da conexão de apresentação.
    Swap,
    /// Termo de aceite obrigatório na criação do túnel.
    Consent,
    /// Derruba o transporte HTTP sem responder (RST), como gateways corporativos que só atendem RPC-over-HTTP.
    DropsHttp,
    /// Recusa toda credencial com 401.
    Denied,
}

#[derive(Default)]
struct Seen {
    requests: usize,
    /// Conexões TLS que terminaram sem nenhuma requisição.
    closed: usize,
    authorization: Vec<String>,
    channel: Option<(String, u16)>,
    /// Cabeçalhos dos pedidos do transporte HTTP derrubados.
    http: Vec<String>,
    /// Linhas de pedido do RPC-over-HTTP.
    rpc: Vec<String>,
}

struct Gateway {
    port: u16,
    fingerprint: String,
    seen: Arc<Mutex<Seen>>,
}

async fn spawn_gateway(mode: Mode) -> Gateway {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("porta do gateway");
    let port = listener.local_addr().expect("endereço do gateway").port();
    let (approved, fingerprint) = tls_config();
    let (other, _) = tls_config();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let gateway_seen = Arc::clone(&seen);
    tokio::spawn(async move {
        for accepted in 0.. {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let config = match mode {
                Mode::Swap if accepted > 0 => Arc::clone(&other),
                _ => Arc::clone(&approved),
            };
            let seen = Arc::clone(&gateway_seen);
            tokio::spawn(async move {
                if let Ok(tls) = TlsAcceptor::from(config).accept(tcp).await {
                    serve(tls, mode, seen).await;
                }
            });
        }
    });
    Gateway {
        port,
        fingerprint,
        seen,
    }
}

fn tls_config() -> (Arc<ServerConfig>, String) {
    let key = rcgen::KeyPair::generate().expect("chave do gateway");
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .and_then(|params| params.self_signed(&key))
        .expect("certificado do gateway");
    let der = cert.der().to_vec();
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("versões de TLS")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(der.clone())],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .expect("configuração TLS do gateway");
    (Arc::new(config), sha256_fingerprint(&der))
}

async fn serve(mut tls: TlsStream<TcpStream>, mode: Mode, seen: Arc<Mutex<Seen>>) {
    let Some(mut head) = read_head(&mut tls).await else {
        lock(&seen).closed += 1;
        return;
    };
    lock(&seen).requests += 1;
    match mode {
        Mode::DropsHttp => return drop_http(tls, &head, &seen).await,
        Mode::Denied => return deny(tls, head, &seen).await,
        _ => {}
    }
    if header(&head, "authorization").is_none() {
        tls.write_all(
            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"EveryDesk\"\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .expect("resposta 401");
        let Some(next) = read_head(&mut tls).await else {
            return;
        };
        lock(&seen).requests += 1;
        head = next;
    }
    lock(&seen)
        .authorization
        .push(header(&head, "authorization").unwrap_or_default());
    let key = header(&head, "sec-websocket-key").expect("pedido de WebSocket");
    let accept = derive_accept_key(key.as_bytes());
    let upgrade = format!(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    tls.write_all(upgrade.as_bytes())
        .await
        .expect("resposta 101");
    let ws = WebSocketStream::from_raw_socket(tls, Role::Server, None).await;
    tunnel(ws, mode, seen).await;
}

async fn drop_http(mut tls: TlsStream<TcpStream>, head: &str, seen: &Mutex<Seen>) {
    let line = head.lines().next().unwrap_or_default().to_owned();
    if line.starts_with("RDG_") {
        lock(seen).http.push(head.to_owned());
        // RST no lugar de resposta, como no gateway que motivou o fallback.
        let _ = socket2::SockRef::from(tls.get_ref().0).set_linger(Some(Duration::ZERO));
        return;
    }
    lock(seen).rpc.push(line);
    let _ = tls
        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        .await;
    let _ = tls.shutdown().await;
}

async fn deny(mut tls: TlsStream<TcpStream>, mut head: String, seen: &Mutex<Seen>) {
    loop {
        if !head.starts_with("RDG_") {
            lock(seen)
                .rpc
                .push(head.lines().next().unwrap_or_default().to_owned());
        }
        if tls
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"EveryDesk\"\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .is_err()
        {
            return;
        }
        let Some(next) = read_head(&mut tls).await else {
            return;
        };
        lock(seen).requests += 1;
        head = next;
    }
}

/// Cabeçalho da requisição, sem corpo: o cliente espera a resposta antes de mandar mais nada.
async fn read_head(tls: &mut TlsStream<TcpStream>) -> Option<String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if tls.read(&mut byte).await.ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    String::from_utf8(head).ok()
}

fn header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

const HANDSHAKE_REQUEST: u16 = 0x01;
const HANDSHAKE_RESPONSE: u16 = 0x02;
const TUNNEL_CREATE: u16 = 0x04;
const TUNNEL_RESPONSE: u16 = 0x05;
const TUNNEL_AUTH: u16 = 0x06;
const TUNNEL_AUTH_RESPONSE: u16 = 0x07;
const CHANNEL_CREATE: u16 = 0x08;
const CHANNEL_RESPONSE: u16 = 0x09;
const DATA: u16 = 0x0A;
const CONSENT_FIELD: u16 = 0x10;

type Ws = WebSocketStream<TlsStream<TcpStream>>;

/// Sequência do MS-TSGU 3.3.5 (handshake, túnel, autorização e canal), um pacote por mensagem.
async fn tunnel(mut ws: Ws, mode: Mode, seen: Arc<Mutex<Seen>>) {
    expect(&mut ws, HANDSHAKE_REQUEST).await;
    // Sem erro, versão 1.0, sem autenticação estendida.
    send(&mut ws, HANDSHAKE_RESPONSE, &[0, 0, 0, 0, 1, 0, 0, 0, 0, 0]).await;
    expect(&mut ws, TUNNEL_CREATE).await;
    if let Mode::Consent = mode {
        let message: Vec<u8> = "Aceite o termo de uso"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut payload = vec![0, 0, 0, 0, 0, 0];
        payload.extend(CONSENT_FIELD.to_le_bytes());
        payload.extend([0, 0]);
        payload.extend(
            u16::try_from(message.len())
                .expect("termo curto")
                .to_le_bytes(),
        );
        payload.extend(message);
        send(&mut ws, TUNNEL_RESPONSE, &payload).await;
        return;
    }
    send(&mut ws, TUNNEL_RESPONSE, &[0; 10]).await;
    expect(&mut ws, TUNNEL_AUTH).await;
    send(&mut ws, TUNNEL_AUTH_RESPONSE, &[0; 8]).await;
    let channel = expect(&mut ws, CHANNEL_CREATE).await;
    let port = u16::from_le_bytes([channel[2], channel[3]]);
    let name_len = usize::from(u16::from_le_bytes([channel[6], channel[7]]));
    let units: Vec<u16> = channel[8..8 + name_len - 2]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|unit| u16::from_le_bytes(*unit))
        .collect();
    let name = String::from_utf16(&units).expect("nome do host em UTF-16");
    lock(&seen).channel = Some((name, port));
    send(&mut ws, CHANNEL_RESPONSE, &[0; 8]).await;

    let Mode::Relay(target) = mode else {
        return;
    };
    let (mut from_host, mut to_host) = TcpStream::connect(target)
        .await
        .expect("servidor RDP de teste")
        .into_split();
    let (mut to_client, mut from_client) = ws.split();
    let upstream = async move {
        while let Some(Ok(message)) = from_client.next().await {
            let Message::Binary(packet) = message else {
                continue;
            };
            if u16::from_le_bytes([packet[0], packet[1]]) != DATA {
                continue;
            }
            let len = usize::from(u16::from_le_bytes([packet[8], packet[9]]));
            if to_host.write_all(&packet[10..10 + len]).await.is_err() {
                return;
            }
        }
    };
    let downstream = async move {
        let mut buf = vec![0u8; 16 * 1024];
        while let Ok(n @ 1..) = from_host.read(&mut buf).await {
            let mut payload = u16::try_from(n)
                .expect("buffer de 16 KiB")
                .to_le_bytes()
                .to_vec();
            payload.extend_from_slice(&buf[..n]);
            if to_client
                .send(Message::Binary(packet(DATA, &payload).into()))
                .await
                .is_err()
            {
                return;
            }
        }
    };
    tokio::select! {
        () = upstream => {}
        () = downstream => {}
    }
}

fn packet(ty: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = ty.to_le_bytes().to_vec();
    packet.extend([0, 0]);
    packet.extend(
        u32::try_from(8 + payload.len())
            .expect("pacote pequeno")
            .to_le_bytes(),
    );
    packet.extend_from_slice(payload);
    packet
}

async fn send(ws: &mut Ws, ty: u16, payload: &[u8]) {
    ws.send(Message::Binary(packet(ty, payload).into()))
        .await
        .expect("pacote ao cliente");
}

async fn expect(ws: &mut Ws, ty: u16) -> Vec<u8> {
    loop {
        let message = ws
            .next()
            .await
            .expect("pacote do cliente")
            .expect("mensagem WebSocket");
        let Message::Binary(packet) = message else {
            continue;
        };
        assert_eq!(u16::from_le_bytes([packet[0], packet[1]]), ty);
        return packet[8..].to_vec();
    }
}
