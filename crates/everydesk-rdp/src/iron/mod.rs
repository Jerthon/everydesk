//! Motor IronRDP (Rust puro, ADR-002). O ironrdp-session 0.11 não tem cliente RDPGFX/AVC: os
//! quadros chegam como bitmap/RemoteFX, o que atende Windows; KRdp e GRD exigem o pipeline gráfico.

mod audio;
mod gateway;
mod session;
mod tls;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use everydesk_core::{ReasonCode, SessionMode};
use ironrdp_connector::credssp::{CredsspProcessGenerator, CredsspSequence};
use ironrdp_connector::sspi::credssp::{ClientState, NStatusCode};
use ironrdp_connector::sspi::generator::GeneratorState;
use ironrdp_connector::{
    BitmapConfig, ClientConnector, ClientConnectorState, Config, ConnectionResult, ConnectorError,
    ConnectorErrorKind, DesktopSize, ServerName, sspi,
};
use ironrdp_core::WriteBuf;
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_pdu::gcc::{ConnectionType, KeyboardType};
use ironrdp_pdu::nego::NegoRequestData;
use ironrdp_pdu::rdp::capability_sets::{
    BitmapCodecs, MajorPlatformType, RailSupportLevel, client_codecs_capabilities,
};
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_rdpsnd::client::Rdpsnd;
use ironrdp_tokio::{
    FramedWrite as _, TokioFramed, connect_begin, mark_as_upgraded, single_sequence_step,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::either::Either;
use zeroize::Zeroize as _;

use crate::{
    CertContext, CertTarget, CertVerdict, ChannelId, ChannelSet, ChannelState, ConnectError,
    ConnectRequest, EngineCallbacks, EngineStage, RdpEngine, SessionHandle,
};

#[derive(Debug, Default, Clone, Copy)]
pub struct IronRdpEngine;

impl IronRdpEngine {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl RdpEngine for IronRdpEngine {
    fn name(&self) -> &'static str {
        "ironrdp"
    }

    fn supports_microphone(&self) -> bool {
        audio::AVAILABLE
    }

    async fn connect(
        &self,
        req: ConnectRequest,
        cb: Arc<dyn EngineCallbacks>,
    ) -> Result<Box<dyn SessionHandle>, ConnectError> {
        connect(req, cb).await
    }
}

/// O caminho até o host: TCP direto ou o túnel do RD Gateway.
type Transport = Either<TcpStream, gateway::Tunnel>;

async fn connect(
    req: ConnectRequest,
    cb: Arc<dyn EngineCallbacks>,
) -> Result<Box<dyn SessionHandle>, ConnectError> {
    let limit = req.connect_timeout;
    let host = bare_host(&req.host);

    // Com gateway configurado, a rota é sempre por ele: cair para conexão direta violaria a política do perfil.
    let (transport, client_addr): (Transport, SocketAddr) = match &req.gateway {
        Some(gw) => {
            let (tunnel, client_addr) = gateway::open(&req, gw, cb.as_ref()).await?;
            cb.on_stage(EngineStage::Gateway);
            (Either::Right(tunnel), client_addr)
        }
        None => {
            let tcp = within(limit, open_tcp(host, req.port)).await?;
            let client_addr = tcp.local_addr().map_err(network_error)?;
            (Either::Left(tcp), client_addr)
        }
    };
    let mut connector = ClientConnector::new(build_config(&req), client_addr);
    let controls = audio::Controls::default();
    if plays_sound(&req) {
        connector.attach_static_channel(audio::sound(Arc::clone(&cb), &controls));
    }
    let (packets, microphone) = mpsc::channel(audio::QUEUED_PACKETS);
    let records = records_microphone(&req);
    if req.channels.disp || records {
        let mut dynamic = DrdynvcClient::new();
        if req.channels.disp {
            let disp_cb = Arc::clone(&cb);
            dynamic.attach_dynamic_channel(DisplayControlClient::new(move |_caps| {
                disp_cb.on_channel_state(ChannelId::Disp, ChannelState::Negotiated);
                Ok(Vec::new())
            }));
        }
        if records {
            dynamic.attach_dynamic_channel(audio::microphone(Arc::clone(&cb), &controls, packets));
        }
        connector.attach_static_channel(dynamic);
    }

    let mut framed = TokioFramed::new(transport);
    let should_upgrade = within(limit, async {
        connect_begin(&mut framed, &mut connector)
            .await
            .map_err(negotiation_error)
    })
    .await?;
    cb.on_stage(EngineStage::Transport);

    let (tls_stream, presented) =
        within(limit, tls::handshake(framed.into_inner_no_leftover(), host)).await?;
    let ctx = CertContext {
        target: CertTarget::Host,
        server_name: req.host.clone(),
        port: req.port,
    };
    if let CertVerdict::Reject(code) = cb.verify_certificate(&presented.peer, &ctx).await {
        let mut tls_stream = tls_stream;
        // Encerramento educado; o servidor não recebeu nada além do handshake.
        let _ = tls_stream.shutdown().await;
        return Err(ConnectError::CertificateRejected(code));
    }
    cb.on_stage(EngineStage::Tls);

    let _upgraded = mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed = TokioFramed::new(tls_stream);
    within(
        limit,
        credssp(
            &mut connector,
            &mut framed,
            ServerName::new(host),
            presented.server_public_key,
        ),
    )
    .await?;
    scrub_password(&mut connector);
    cb.on_stage(EngineStage::Nla);

    let result = within(limit, finish_connection(&mut connector, &mut framed)).await?;
    let size = result.desktop_size;
    crate::event::check_desktop_size(size.width.into(), size.height.into())
        .map_err(ConnectError::Protocol)?;
    let sound_joined = result
        .static_channels
        .get_channel_id_by_type::<Rdpsnd>()
        .is_some();
    report_initial_channels(req.channels, sound_joined, cb.as_ref());
    cb.on_stage(EngineStage::Channels);

    let session = session::start(
        result,
        framed,
        Arc::clone(&cb),
        req.channels,
        controls,
        microphone,
    );
    cb.on_stage(EngineStage::Active);
    Ok(Box::new(session))
}

async fn within<T>(
    limit: Duration,
    fut: impl Future<Output = Result<T, ConnectError>>,
) -> Result<T, ConnectError> {
    tokio::time::timeout(limit, fut)
        .await
        .map_err(|_| ConnectError::Timeout)?
}

fn bare_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

async fn open_tcp(host: &str, port: u16) -> Result<TcpStream, ConnectError> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| ConnectError::Resolve(e.to_string()))?
        .collect();
    let mut last_error = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => {
                // Sem Nagle o input sai na hora; se falhar, só a latência piora.
                let _ = stream.set_nodelay(true);
                detect_silent_loss(&stream);
                return Ok(stream);
            }
            Err(e) => last_error = Some(e),
        }
    }
    Err(match last_error {
        Some(e) => network_error(e),
        None => ConnectError::Resolve("nenhum endereço para o host".to_owned()),
    })
}

/// Rede que some sem RST (troca de Wi-Fi, VPN, NAT) deixava a sessão ociosa congelada sem fim, sem
/// queda para o núcleo reconectar. Prazos iguais aos padrões do libfreerdp no outro motor.
fn detect_silent_loss(stream: &TcpStream) {
    let socket = socket2::SockRef::from(stream);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(5))
        .with_interval(Duration::from_secs(2))
        .with_retries(3);
    // Se o sistema recusar, a sessão só fica como antes, sem a detecção.
    let _ = socket.set_tcp_keepalive(&keepalive);
    // O keepalive só age com a conexão ociosa: um toque na tela já sem rede deixaria o dado em retransmissão
    // segurando a sessão congelada por minutos. Vale também no Android, onde este motor é o único.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let _ = socket.set_tcp_user_timeout(Some(Duration::from_secs(9)));
}

fn network_error(error: io::Error) -> ConnectError {
    ConnectError::Network(error.to_string())
}

fn plays_sound(req: &ConnectRequest) -> bool {
    audio::AVAILABLE && req.channels.rdpsnd
}

fn records_microphone(req: &ConnectRequest) -> bool {
    audio::AVAILABLE && req.channels.audin
}

fn build_config(req: &ConnectRequest) -> Config {
    let (domain, user) = req.credentials.identity.rdp_fields();
    let color_depth = u32::from(req.knobs.color_depth);
    // Sem RDPGFX no IronRDP, a preferência de codec do perfil vira RemoteFX (32 bpp) ou bitmap.
    let codecs = if color_depth == 32 {
        client_codecs_capabilities(&[])
    } else {
        client_codecs_capabilities(&["remotefx:off"])
    }
    .unwrap_or_else(|_| BitmapCodecs(Vec::new()));

    Config {
        desktop_size: DesktopSize {
            width: req.desktop.width,
            height: req.desktop.height,
        },
        monitor_layout: None,
        desktop_scale_factor: u32::from(req.desktop.scale_percent),
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: Some(device_scale(req.desktop.scale_percent)),
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_standard_rdp_security: false,
        // NLA obrigatório: nada de rebaixar em silêncio para TLS (SEC-11), salvo o perfil de login pela senha
        // da conta, que aceita TLS com a credencial no Client Info.
        enable_tls: req.allow_tls_login,
        enable_credssp: true,
        credentials: ironrdp_connector::Credentials::UsernamePassword {
            username: user.to_owned(),
            password: req.credentials.password.as_str().to_owned(),
        },
        domain: domain.map(str::to_owned),
        client_build: 0,
        client_name: req.client_name.clone(),
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0,
        connection_type: ConnectionType::NotUsed,
        ime_file_name: String::new(),
        bitmap: Some(BitmapConfig {
            lossy_compression: color_depth < 32,
            color_depth,
            codecs,
        }),
        dig_product_id: req
            .mode
            .map(SessionMode::connection_request)
            .unwrap_or_default(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
        platform: platform(),
        hardware_id: None,
        // Por padrão o IronRDP mandaria o nome da conta em claro no X.224, antes do TLS.
        request_data: Some(NegoRequestData::cookie(String::new())),
        autologon: false,
        enable_audio_playback: plays_sound(req),
        // Sem isto o Windows nem abre o canal do microfone.
        enable_audio_capture: records_microphone(req),
        performance_flags: performance_flags(req),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        compression_type: None,
        // O cursor vai para a UI como cursor do sistema; desenhado no quadro, chegaria com a rede.
        enable_server_pointer: true,
        pointer_software_rendering: false,
        multitransport_flags: None,
        // Sem cliente EGFX registrado, anunciar o pipeline gráfico deixaria a tela em branco.
        support_dyn_vc_gfx_protocol: false,
    }
}

/// Fator de dispositivo aceito pelo MS-RDPBCGR (100, 140 ou 180).
const fn device_scale(scale_percent: u16) -> u32 {
    match scale_percent {
        0..=139 => 100,
        140..=179 => 140,
        _ => 180,
    }
}

fn performance_flags(req: &ConnectRequest) -> PerformanceFlags {
    let mut flags = PerformanceFlags::default();
    if let Some(disable) = req.knobs.disable_wallpaper {
        flags.set(PerformanceFlags::DISABLE_WALLPAPER, disable);
    }
    if let Some(disable) = req.knobs.disable_animations {
        flags.set(
            PerformanceFlags::DISABLE_MENUANIMATIONS | PerformanceFlags::DISABLE_FULLWINDOWDRAG,
            disable,
        );
    }
    flags
}

const fn platform() -> MajorPlatformType {
    if cfg!(windows) {
        MajorPlatformType::WINDOWS
    } else if cfg!(target_os = "macos") {
        MajorPlatformType::MACINTOSH
    } else if cfg!(target_os = "ios") {
        MajorPlatformType::IOS
    } else if cfg!(target_os = "android") {
        MajorPlatformType::ANDROID
    } else {
        MajorPlatformType::UNIX
    }
}

fn negotiation_error(error: ConnectorError) -> ConnectError {
    match error.kind() {
        ConnectorErrorKind::Negotiation(failure) => ConnectError::Negotiation(failure.to_string()),
        _ => protocol_or_network(error),
    }
}

fn protocol_or_network(error: ConnectorError) -> ConnectError {
    if let Some(io_error) = io_source(&error) {
        return network_error(io::Error::new(io_error.kind(), io_error.to_string()));
    }
    ConnectError::Protocol(error.to_string())
}

fn io_source(error: &ConnectorError) -> Option<&io::Error> {
    let mut source = std::error::Error::source(error);
    while let Some(current) = source {
        if let Some(io_error) = current.downcast_ref::<io::Error>() {
            return Some(io_error);
        }
        source = current.source();
    }
    None
}

/// Igual ao `connect_finalize` do ironrdp-async, mas parando após o CredSSP para apagar a senha
/// antes do resto da sequência (que clona o `Config` para a sessão inteira).
async fn credssp<S>(
    connector: &mut ClientConnector,
    framed: &mut TokioFramed<S>,
    server_name: ServerName,
    server_public_key: Vec<u8>,
) -> Result<(), ConnectError>
where
    S: AsyncRead + AsyncWrite + Send + Sync + Unpin,
{
    let selected_protocol = match connector.state {
        ClientConnectorState::Credssp { selected_protocol } => selected_protocol,
        _ => {
            return Err(ConnectError::Negotiation(
                "o servidor não negociou NLA (CredSSP)".to_owned(),
            ));
        }
    };
    let (mut sequence, mut ts_request) = CredsspSequence::init(
        connector.config.credentials.clone(),
        connector.config.domain.as_deref(),
        selected_protocol,
        server_name,
        server_public_key,
        None,
    )
    .map_err(auth_error)?;

    let mut buf = WriteBuf::new();
    loop {
        let client_state = {
            let mut generator = sequence.process_ts_request(ts_request);
            resolve_without_network(&mut generator)
        }
        .map_err(auth_error)?;
        buf.clear();
        let written = sequence
            .handle_process_result(client_state, &mut buf)
            .map_err(auth_error)?;
        if let Some(len) = written.size() {
            framed
                .write_all(&buf.filled()[..len])
                .await
                .map_err(credssp_io_error)?;
        }
        let Some(hint) = sequence.next_pdu_hint() else {
            break;
        };
        let pdu = framed.read_by_hint(hint).await.map_err(credssp_io_error)?;
        match sequence.decode_server_message(&pdu).map_err(auth_error)? {
            Some(next) => ts_request = next,
            None => break,
        }
    }
    connector.mark_credssp_as_done();
    Ok(())
}

fn resolve_without_network(
    generator: &mut CredsspProcessGenerator<'_>,
) -> Result<ClientState, ConnectorError> {
    let mut state = generator.start();
    loop {
        match state {
            GeneratorState::Suspended(_) => {
                // Só NTLM: Kerberos exigiria acesso ao KDC, que este motor não implementa.
                state = generator.resume(Err(sspi::Error::new(
                    sspi::ErrorKind::NoAuthenticatingAuthority,
                    "Kerberos indisponível no motor IronRDP",
                )));
            }
            GeneratorState::Completed(result) => {
                return result
                    .map_err(|e| ConnectorError::new("CredSSP", ConnectorErrorKind::Credssp(e)));
            }
        }
    }
}

/// Servidores costumam derrubar a conexão ao recusar a senha; tratar isso como queda de rede
/// faria a reconexão automática insistir numa credencial errada.
fn credssp_io_error(error: io::Error) -> ConnectError {
    match error.kind() {
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset => {
            ConnectError::Auth(ReasonCode::AuthFailed)
        }
        _ => network_error(error),
    }
}

/// O Windows sem o direito de logon remoto para a conta, e o servidor próprio com a senha da conta ainda
/// não confirmada.
const LOGON_TYPE_NOT_GRANTED: u32 = 0xC000_015B;

fn auth_error(error: ConnectorError) -> ConnectError {
    match error.kind() {
        ConnectorErrorKind::AccessDenied => ConnectError::Auth(ReasonCode::AuthAccountRestricted),
        ConnectorErrorKind::Credssp(e)
            if e.nstatus.is_some_and(|s| s.0 == LOGON_TYPE_NOT_GRANTED) =>
        {
            ConnectError::Auth(ReasonCode::AuthRemoteLogonNotGranted)
        }
        ConnectorErrorKind::Credssp(e) if e.nstatus.is_some_and(is_account_restriction) => {
            ConnectError::Auth(ReasonCode::AuthAccountRestricted)
        }
        ConnectorErrorKind::Credssp(_) => ConnectError::Auth(ReasonCode::AuthFailed),
        _ => protocol_or_network(error),
    }
}

fn is_account_restriction(status: NStatusCode) -> bool {
    const ACCOUNT_LOCKED_OUT: u32 = 0xC000_0234;
    const ACCOUNT_EXPIRED: u32 = 0xC000_0193;
    const PASSWORD_MUST_CHANGE: u32 = 0xC000_0224;
    [
        NStatusCode::ACCOUNT_RESTRICTION,
        NStatusCode::INVALID_LOGON_HOURS,
        NStatusCode::INVALID_WORKSTATION,
        NStatusCode::PASSWORD_EXPIRED,
        NStatusCode::ACCOUNT_DISABLED,
    ]
    .contains(&status)
        || [ACCOUNT_LOCKED_OUT, ACCOUNT_EXPIRED, PASSWORD_MUST_CHANGE].contains(&status.0)
}

fn scrub_password(connector: &mut ClientConnector) {
    if let ironrdp_connector::Credentials::UsernamePassword { password, .. } =
        &mut connector.config.credentials
    {
        password.zeroize();
    }
}

async fn finish_connection<S>(
    connector: &mut ClientConnector,
    framed: &mut TokioFramed<S>,
) -> Result<ConnectionResult, ConnectError>
where
    S: AsyncRead + AsyncWrite + Send + Sync + Unpin,
{
    let mut buf = WriteBuf::new();
    while !matches!(connector.state, ClientConnectorState::Connected { .. }) {
        single_sequence_step(framed, connector, &mut buf)
            .await
            .map_err(protocol_or_network)?;
    }
    match std::mem::take(&mut connector.state) {
        ClientConnectorState::Connected { result } => Ok(result),
        _ => Err(ConnectError::Protocol(
            "sequência de conexão terminou em estado inesperado".to_owned(),
        )),
    }
}

fn report_initial_channels(channels: ChannelSet, sound_joined: bool, cb: &dyn EngineCallbacks) {
    for channel in channels.iter() {
        let state = match channel {
            // O DisplayControl só conta como negociado quando o servidor manda as capacidades; o som, quando
            // manda os formatos; o microfone, quando um programa do host grava.
            ChannelId::Disp => ChannelState::Negotiating,
            ChannelId::Rdpsnd if audio::AVAILABLE && !sound_joined => ChannelState::RefusedByServer,
            ChannelId::Rdpsnd | ChannelId::Audin if audio::AVAILABLE => ChannelState::Negotiating,
            ChannelId::Rdpgfx
            | ChannelId::Rdpsnd
            | ChannelId::Audin
            | ChannelId::Cliprdr
            | ChannelId::Camera => ChannelState::UnsupportedByEngine,
        };
        cb.on_channel_state(channel, state);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tcp_notices_a_network_that_vanished_without_reset() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = open_tcp("127.0.0.1", port).await.unwrap();
        let socket = socket2::SockRef::from(&stream);
        assert!(socket.keepalive().unwrap());
        assert_eq!(socket.tcp_keepalive_time().unwrap(), Duration::from_secs(5));
        assert_eq!(
            socket.tcp_keepalive_interval().unwrap(),
            Duration::from_secs(2)
        );
        assert_eq!(socket.tcp_keepalive_retries().unwrap(), 3);
        assert_eq!(
            socket.tcp_user_timeout().unwrap(),
            Some(Duration::from_secs(9))
        );
    }
}
