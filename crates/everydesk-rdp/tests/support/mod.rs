//! Servidor RDP de teste (subprocesso, ver `everydesk_rdp::testing`) e gravador de callbacks,
//! compartilhados pelos testes de loopback dos motores. Nenhum servidor RDP do sistema é tocado.
#![allow(dead_code)]

use std::fs;
use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use everydesk_core::{Identity, ReasonCode};
#[allow(unused_imports)]
pub use everydesk_rdp::testing::{TEST_PASSWORD as PASSWORD, TEST_USER as USER, TestServer};
use everydesk_rdp::testing::{TestServerOptions, attach, rdpd_binary, spawn_test_server};
use everydesk_rdp::{
    CertContext, CertTarget, CertVerdict, ChannelId, ChannelState, ClipboardDirections,
    ConnectRequest, Credentials, DisconnectReason, EngineCallbacks, EngineMetrics, EngineStage,
    FrameUpdate, PeerCertificate, RemoteCursor,
};
use md4::Digest as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::Instant;
use zeroize::Zeroizing;

/// Valores padrão do `rdp-test-server`.
pub const SERVER_SIZE: (u16, u16) = (320, 200);
/// BGRA do bloco que o servidor desenha em (16, 16).
pub const BLOCK: [u8; 4] = [0x20, 0x60, 0xC0, 0xFF];
pub const BLOCK_ORIGIN: (u16, u16) = (16, 16);
pub const BLOCK_SIZE: u16 = 32;
/// Biblioteca do H.264 que não existe: o servidor fica no caminho clássico, e os testes de pixel não
/// dependem da compressão.
pub const NO_H264: &str = "libnaoexiste-everydesk.so.8";
/// A libopenh264 do sistema, pelo SONAME que o servidor carrega em produção.
pub const SYSTEM_H264: &str = "libopenh264.so.8";

pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("trava envenenada por outro teste")
}

pub fn spawn_server(resize_to: Option<(u16, u16)>) -> TestServer {
    spawn_test_server(&TestServerOptions {
        resize_to,
        ..TestServerOptions::default()
    })
}

/// Pouco acima do teto de pixels dos motores (8192²), e ainda assim só 269 MB se algum aceitar.
pub const OVERSIZED: (u16, u16) = (8200, 8200);

pub fn spawn_sized_server(size: (u16, u16)) -> TestServer {
    spawn_test_server(&TestServerOptions {
        size: Some(size),
        ..TestServerOptions::default()
    })
}

/// Recusada pelo motor, a área de trabalho grande demais nunca chega à UI.
pub fn assert_no_oversized_frame(recorder: &Recorder) {
    assert!(
        lock(&recorder.frames)
            .iter()
            .all(|f| (f.surface_width, f.surface_height) != OVERSIZED)
    );
}

/// Servidor com a sequência de cursores do `--pointer` (ver `test_pointer` no `rdp-test-server`).
/// O `ironrdp-server` 0.13 descarta atualização sem corpo: não há como testar o ponteiro escondido
/// e o padrão do protocolo contra ele.
pub fn spawn_pointer_server() -> TestServer {
    spawn_test_server(&TestServerOptions {
        pointer: true,
        ..TestServerOptions::default()
    })
}

/// Cursor novo, o transparente com que o servidor esconde o cursor e o primeiro de novo pelo cache,
/// como o motor entrega à UI. A imagem é a do servidor de teste: 8×6, ponto quente em (2, 3), linha
/// de cima vermelha opaca e o resto verde com metade da opacidade, já de cima para baixo e sem alfa
/// pré-multiplicado.
pub fn assert_test_pointer_sequence(cursors: &[RemoteCursor]) {
    let [first, hidden, cached] = cursors else {
        panic!("esperados 3 cursores: {cursors:?}");
    };
    let RemoteCursor::Image(image) = first else {
        panic!("primeiro cursor sem imagem: {first:?}");
    };
    assert_eq!((image.width, image.height), (8, 6));
    assert_eq!((image.hotspot_x, image.hotspot_y), (2, 3));
    let row = 8 * 4;
    for x in 0..8 {
        assert_eq!(
            image.pixels[x * 4..x * 4 + 4],
            [0x00, 0x00, 0xFF, 0xFF],
            "linha de cima"
        );
        let last = 5 * row + x * 4;
        assert_eq!(
            image.pixels[last..last + 4],
            [0x00, 0xFF, 0x00, 0x80],
            "corpo"
        );
    }
    let RemoteCursor::Image(hidden) = hidden else {
        panic!("o servidor esconde com ponteiro transparente: {hidden:?}");
    };
    assert!(hidden.is_invisible());
    assert_eq!(cached, first, "o ponteiro em cache é a mesma imagem");
}

#[derive(Default)]
pub struct Recorder {
    pub pinned: Option<String>,
    /// Impressão aceita para o RD Gateway, separada da do host.
    pub pinned_gateway: Option<String>,
    pub events: Mutex<Vec<String>>,
    pub presented: Mutex<Option<PeerCertificate>>,
    pub frames: Mutex<Vec<FrameUpdate>>,
    pub metrics: Mutex<Vec<EngineMetrics>>,
    pub disconnect: Mutex<Option<DisconnectReason>>,
    pub clipboard: Mutex<Vec<String>>,
    pub cursors: Mutex<Vec<RemoteCursor>>,
}

#[async_trait]
impl EngineCallbacks for Recorder {
    async fn verify_certificate(&self, cert: &PeerCertificate, ctx: &CertContext) -> CertVerdict {
        let pinned = match ctx.target {
            CertTarget::Host => {
                lock(&self.events).push("cert".to_owned());
                *lock(&self.presented) = Some(cert.clone());
                &self.pinned
            }
            CertTarget::Gateway => {
                lock(&self.events).push("gateway-cert".to_owned());
                &self.pinned_gateway
            }
        };
        // Simula a política de fixação: só a impressão conhecida passa.
        if pinned.as_deref() == Some(cert.sha256.as_str()) {
            CertVerdict::Accept
        } else {
            CertVerdict::Reject(ReasonCode::CertPinMismatch)
        }
    }

    fn on_stage(&self, stage: EngineStage) {
        lock(&self.events).push(format!("{stage:?}"));
    }

    fn on_frame(&self, update: FrameUpdate) {
        lock(&self.frames).push(update);
    }

    fn on_channel_state(&self, channel: ChannelId, state: ChannelState) {
        lock(&self.events).push(format!("{channel}={state:?}"));
    }

    fn on_sound(&self, playing: bool) {
        lock(&self.events).push(format!("sound={playing}"));
    }

    fn on_metrics(&self, metrics: EngineMetrics) {
        lock(&self.metrics).push(metrics);
    }

    fn on_clipboard_text(&self, text: String) {
        lock(&self.clipboard).push(text);
    }

    fn on_cursor(&self, cursor: RemoteCursor) {
        lock(&self.cursors).push(cursor);
    }

    fn on_disconnect(&self, reason: DisconnectReason) {
        *lock(&self.disconnect) = Some(reason);
    }
}

pub fn request(host: &str, port: u16, password: &str) -> ConnectRequest {
    request_as(USER, host, port, password)
}

pub fn request_as(user: &str, host: &str, port: u16, password: &str) -> ConnectRequest {
    let creds = Credentials::new(
        Identity::parse(user).expect("identidade válida"),
        Zeroizing::new(password.to_owned()),
    );
    let mut req = ConnectRequest::new(host, port, creds);
    req.connect_timeout = Duration::from_secs(10 * u64::from(slow_factor()));
    req
}

/// Textos da área de transferência como passam pelo CLIPRDR, com CRLF; na sessão vão com LF.
pub const HOST_TEXT: &str = "Área de transferência da sessão\r\nsegunda linha ✓";
pub const CLIENT_TEXT: &str = "Texto do cliente\r\ncom acentuação ✓";

pub fn with_clipboard(mut req: ConnectRequest) -> ConnectRequest {
    req.channels.cliprdr = true;
    req.clipboard = ClipboardDirections {
        client_to_host: true,
        host_to_client: true,
    };
    req
}

/// Pedaços dos textos da área de transferência: nenhum pode ir ao log.
pub fn assert_no_clipboard_text(log: &str) {
    for piece in ["segunda linha", "acentuação", "✓"] {
        assert!(
            !log.contains(piece),
            "conteúdo da área de transferência no log"
        );
    }
}

pub async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..200 * slow_factor() {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("tempo esgotado esperando: {what}");
}

/// Rede com `delay` em cada sentido entre o cliente e o servidor: a porta em que o cliente conecta.
pub async fn slow_network(server: SocketAddr, delay: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("porta");
    let addr = listener.local_addr().expect("porta");
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let server = TcpStream::connect(server).await.expect("servidor");
            let (from_client, to_client) = client.into_split();
            let (from_server, to_server) = server.into_split();
            tokio::spawn(delayed(from_client, to_server, delay));
            tokio::spawn(delayed(from_server, to_client, delay));
        }
    });
    addr
}

async fn delayed(mut from: OwnedReadHalf, mut to: OwnedWriteHalf, delay: Duration) {
    let (queue, mut due) = mpsc::unbounded_channel();
    let read = async move {
        let mut buf = vec![0; 64 * 1024];
        while let Ok(len @ 1..) = from.read(&mut buf).await {
            if queue
                .send((Instant::now() + delay, buf[..len].to_vec()))
                .is_err()
            {
                break;
            }
        }
    };
    let write = async move {
        while let Some((at, bytes)) = due.recv().await {
            tokio::time::sleep_until(at).await;
            if to.write_all(&bytes).await.is_err() {
                break;
            }
        }
    };
    tokio::join!(read, write);
}

/// Pixel BGRA (x, y) reconstruído a partir das regiões sujas recebidas.
pub fn pixel_at(frames: &[FrameUpdate], x: u16, y: u16) -> Option<[u8; 4]> {
    frames.iter().rev().find_map(|frame| {
        frame.regions.iter().find_map(|region| {
            let r = region.rect;
            if x < r.x || y < r.y || x >= r.right() || y >= r.bottom() {
                return None;
            }
            let offset = (usize::from(y - r.y) * usize::from(r.width) + usize::from(x - r.x)) * 4;
            region.pixels.get(offset..offset + 4)?.try_into().ok()
        })
    })
}

/// Multiplicador de prazos para rodar sob valgrind (`EVERYDESK_TEST_SLOW=20`), que deixa o
/// handshake TLS/NTLM dezenas de vezes mais lento.
pub fn slow_factor() -> u32 {
    std::env::var("EVERYDESK_TEST_SLOW")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
        .max(1)
}

/// `everydesk-rdpd --test-mode` com a conta `USER`. Certificado, chave, hash NT, pilha PAM e log
/// ficam num diretório temporário. A pilha `everydesk-rdp` usa o `pam_exec`, que confere usuário,
/// `PAM_RHOST` e a senha delegada contra a "senha do sistema"; o log fica em `trace` para os testes
/// conferirem que nada sensível vaza.
pub struct Rdpd {
    pub server: TestServer,
    dir: tempfile::TempDir,
}

impl Rdpd {
    pub fn log(&self) -> String {
        fs::read_to_string(self.dir.path().join("rdpd.log")).unwrap_or_default()
    }

    /// Troca de senha como o sistema e o agente fariam: PAM e hash NT juntos, sem reiniciar.
    pub fn set_password(&self, password: &str) {
        self.set_system_password(password);
        self.set_nla_password(password);
    }

    /// Senha que a pilha PAM aceita.
    pub fn set_system_password(&self, password: &str) {
        write_private(&self.dir.path().join("senha-do-sistema"), password);
    }

    /// Senha do hash NT que o servidor usa no NLA.
    pub fn set_nla_password(&self, password: &str) {
        write_private(
            &self.dir.path().join("nt-hash"),
            &hex::encode(nt_hash(password)),
        );
    }

    /// Conta bloqueada: a fase `account` recusa mesmo com a senha certa.
    pub fn block_account(&self) {
        write_pam_stack(self.dir.path(), "pam_deny.so");
    }
}

/// Uma porta só, com o modo de `--mode`.
const ONE_PORT: &str = "127.0.0.1:0";

pub fn spawn_rdpd(password: &str) -> Rdpd {
    launch_rdpd(password, None, "pattern", ONE_PORT, "shared", NO_H264, None)
}

/// Com a libopenh264 do sistema: a tela vai em H.264 pelo canal gráfico quando o cliente aceita.
pub fn spawn_rdpd_h264(password: &str) -> Rdpd {
    launch_rdpd(
        password,
        None,
        "pattern",
        ONE_PORT,
        "shared",
        SYSTEM_H264,
        None,
    )
}

/// Tela e entrada reais pelo portal da sessão em que o teste roda (KWin aninhado, `lab/nested-kwin`),
/// com o agente do barramento `bus_address`. O PipeWire do laboratório é o do usuário: o agente falso
/// precisa negar som e microfone, ou o servidor gravaria o som da máquina e criaria nele a fonte virtual.
pub fn spawn_rdpd_on_portal(password: &str, bus_address: &str) -> Rdpd {
    launch_rdpd(
        password,
        Some(bus_address),
        "portal",
        ONE_PORT,
        "shared",
        NO_H264,
        None,
    )
}

/// Como em produção: sem `--nt-hash-file`, o NLA é conferido pelo agente servido no barramento
/// `bus_address`, que o servidor usa no lugar do barramento de sistema.
pub fn spawn_rdpd_with_agent(password: &str, bus_address: &str) -> Rdpd {
    launch_rdpd(
        password,
        Some(bus_address),
        "pattern",
        ONE_PORT,
        "shared",
        NO_H264,
        None,
    )
}

/// Modo privado: o agente, o logind e o display manager são os falsos do barramento `bus_address`.
pub fn spawn_rdpd_private(password: &str, bus_address: &str) -> Rdpd {
    launch_rdpd(
        password,
        Some(bus_address),
        "pattern",
        ONE_PORT,
        "private",
        NO_H264,
        None,
    )
}

/// Os dois endpoints da conta no mesmo servidor (T-198): `ports[0]` compartilhado, `ports[1]` privado,
/// com o agente, o logind e o display manager falsos do barramento `bus_address`.
pub fn spawn_rdpd_shared_and_private(password: &str, bus_address: &str) -> Rdpd {
    launch_rdpd(
        password,
        Some(bus_address),
        "pattern",
        "127.0.0.1:0=shared,127.0.0.1:0=private",
        "shared",
        NO_H264,
        None,
    )
}

/// Um endpoint com os dois modos (T-255): o privado para quem não pede modo, o compartilhado para quem o
/// pede, com o agente, o logind e o display manager falsos do barramento `bus_address`.
pub fn spawn_rdpd_both_modes(password: &str, bus_address: &str) -> Rdpd {
    launch_rdpd(
        password,
        Some(bus_address),
        "pattern",
        "127.0.0.1:0=private+shared",
        "shared",
        NO_H264,
        None,
    )
}

/// Modo privado com o monitor virtual do portal da sessão em que o teste roda (KWin aninhado), e com o
/// agente, o logind e o display manager falsos do barramento `bus_address`.
pub fn spawn_rdpd_private_on_portal(password: &str, bus_address: &str) -> Rdpd {
    launch_rdpd(
        password,
        Some(bus_address),
        "portal",
        ONE_PORT,
        "private",
        NO_H264,
        None,
    )
}

/// Com a keytab do `TERMSRV` do laboratório do KDC (`lab/kdc/kdc.sh`): o servidor oferece o Kerberos e
/// confere o ticket ele mesmo, como o agentd.
pub fn spawn_rdpd_kerberos(password: &str, keytab: &Path) -> Rdpd {
    launch_rdpd(
        password,
        None,
        "pattern",
        ONE_PORT,
        "shared",
        NO_H264,
        Some(keytab),
    )
}

/// Modo privado numa sessão do GNOME, com o agente, o logind e o display manager falsos do barramento
/// `bus_address`.
pub fn spawn_rdpd_private_in_gnome(password: &str, bus_address: &str) -> Rdpd {
    let (mut command, dir) = rdpd_command(
        password,
        Some(bus_address),
        "pattern",
        ONE_PORT,
        "private",
        NO_H264,
        None,
    );
    command.env("XDG_CURRENT_DESKTOP", "GNOME");
    start_rdpd(command, dir)
}

fn launch_rdpd(
    password: &str,
    agent_bus: Option<&str>,
    display: &str,
    listen: &str,
    mode: &str,
    h264: &str,
    keytab: Option<&Path>,
) -> Rdpd {
    let (command, dir) = rdpd_command(password, agent_bus, display, listen, mode, h264, keytab);
    start_rdpd(command, dir)
}

fn rdpd_command(
    password: &str,
    agent_bus: Option<&str>,
    display: &str,
    listen: &str,
    mode: &str,
    h264: &str,
    keytab: Option<&Path>,
) -> (Command, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("diretório temporário");
    let key = rcgen::KeyPair::generate().expect("chave TLS");
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .expect("parâmetros do certificado")
        .self_signed(&key)
        .expect("certificado autoassinado");
    let path = |name: &str| -> PathBuf { dir.path().join(name) };
    fs::write(path("rdpd.crt"), cert.pem()).expect("gravar certificado");
    write_private(&path("rdpd.key"), &key.serialize_pem());
    write_private(&path("nt-hash"), &hex::encode(nt_hash(password)));
    write_private(&path("senha-do-sistema"), password);
    let script = path("confere.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\n[ \"$PAM_USER\" = {USER} ] && [ \"$PAM_RHOST\" = 127.0.0.1 ] && \
             [ \"$(tr -d '\\000')\" = \"$(cat '{}')\" ]\n",
            path("senha-do-sistema").display()
        ),
    )
    .expect("gravar script do pam_exec");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).expect("script executável");
    fs::create_dir(path("pam")).expect("diretório da pilha PAM");
    write_pam_stack(dir.path(), "pam_permit.so");
    let mut command = Command::new(rdpd_binary());
    command
        .args(["--listen", listen, "--user", USER, "--test-mode"])
        .args(["--display", display, "--mode", mode])
        .arg("--cert")
        .arg(path("rdpd.crt"))
        .arg("--key")
        .arg(path("rdpd.key"))
        .arg("--pam-confdir")
        .arg(path("pam"))
        .args(["--h264-library", h264]);
    match agent_bus {
        None => command.arg("--nt-hash-file").arg(path("nt-hash")),
        Some(address) => command.env("DBUS_SYSTEM_BUS_ADDRESS", address),
    };
    if let Some(keytab) = keytab {
        command.arg("--termsrv-keytab-file").arg(keytab);
    }
    // A tela de teste faz as vezes do monitor virtual do KWin; com o portal vale o desktop da sessão em
    // que o teste roda.
    if display == "pattern" {
        command.env("XDG_CURRENT_DESKTOP", "KDE");
    }
    (command, dir)
}

fn start_rdpd(mut command: Command, dir: tempfile::TempDir) -> Rdpd {
    let log = fs::File::create(dir.path().join("rdpd.log")).expect("arquivo de log");
    let child = command
        .env("EVERYDESK_RDPD_LOG", "trace")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(log)
        .spawn()
        .expect("iniciar everydesk-rdpd");
    Rdpd {
        server: attach(child),
        dir,
    }
}

/// `dbus-daemon` do teste, no lugar do barramento de sistema da máquina.
pub struct PrivateBus {
    child: Child,
    pub address: String,
    _dir: tempfile::TempDir,
}

impl PrivateBus {
    /// `None` sem `dbus-daemon` instalado: o teste se pula.
    pub fn start() -> Option<Self> {
        let dir = tempfile::tempdir().ok()?;
        let config = dir.path().join("bus.conf");
        fs::write(
            &config,
            format!(
                r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:dir={}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
  </policy>
</busconfig>"#,
                dir.path().display()
            ),
        )
        .ok()?;
        let mut child = Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut line = String::new();
        BufReader::new(child.stdout.take()?)
            .read_line(&mut line)
            .ok()?;
        Some(Self {
            child,
            address: line.trim().to_owned(),
            _dir: dir,
        })
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// agentd falso: confere o NLA com o hash que o teste definir, conta os pedidos e guarda os eventos do
/// servidor.
#[derive(Clone, Default)]
pub struct FakeAgent {
    pub hash: Arc<Mutex<Option<[u8; 16]>>>,
    pub requests: Arc<AtomicUsize>,
    /// Consultas à política dos canais: o servidor só pergunta por conexão que passou do CredSSP.
    pub policy: Arc<AtomicUsize>,
    /// `(kind, remote)` na ordem de chegada.
    pub events: Arc<Mutex<Vec<(String, String)>>>,
    /// Nome único de quem mandou o último evento, a quem o agente pede encerramentos.
    pub server: Arc<Mutex<Option<String>>>,
    /// Canais que a política nega (`clipboard_client_to_host`, `audio_out`...); os outros saem
    /// liberados.
    pub denied: Arc<Mutex<Vec<&'static str>>>,
}

/// Endereços das conexões que o servidor contou ao agente como autenticadas, na ordem.
pub fn authenticated(agent: &FakeAgent) -> Vec<String> {
    lock(&agent.events)
        .iter()
        .filter(|(kind, _)| kind.starts_with("authenticated"))
        .map(|(_, remote)| remote.clone())
        .collect()
}

impl FakeAgent {
    pub fn with_password(password: &str) -> Self {
        let agent = Self::default();
        *lock(&agent.hash) = Some(nt_hash(password));
        agent
    }

    pub fn kinds(&self) -> Vec<String> {
        lock(&self.events)
            .iter()
            .map(|(kind, _)| kind.clone())
            .collect()
    }

    /// Como o agentd: sinal só para o servidor; `remote` vazio derruba todas as conexões.
    pub async fn terminate(&self, conn: &zbus::Connection, remote: &str, reason: &str) {
        Self::rdpd_terminate(&self.emitter(conn), remote, reason)
            .await
            .expect("pedido de encerramento");
    }

    /// Autorização do modo privado, como o agentd manda depois de decidir pela conexão.
    pub async fn handoff(&self, conn: &zbus::Connection, remote: &str) {
        Self::rdpd_handoff(&self.emitter(conn), remote)
            .await
            .expect("autorização do modo privado");
    }

    fn emitter<'a>(&self, conn: &'a zbus::Connection) -> zbus::object_server::SignalEmitter<'a> {
        let server = lock(&self.server)
            .clone()
            .expect("o servidor ainda não falou com o agente");
        zbus::object_server::SignalEmitter::new(conn, AGENT_PATH)
            .expect("caminho do agente")
            .set_destination(zbus::names::BusName::try_from(server).expect("nome único"))
    }
}

const AGENT_PATH: &str = "/org/everydesk/Agent1";

/// Os erros do `NtlmVerify` do agentd.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.everydesk.Agent1.Error")]
pub enum NtlmError {
    #[zbus(error)]
    ZBus(zbus::Error),
    LogonNotGranted(String),
}

impl From<zbus::fdo::Error> for NtlmError {
    fn from(error: zbus::fdo::Error) -> Self {
        Self::ZBus(error.into())
    }
}

#[zbus::interface(name = "org.everydesk.Agent1")]
impl FakeAgent {
    /// Como o agentd: o hash não sai daqui, volta só a chave da sessão NTLM.
    fn ntlm_verify(
        &self,
        user: &str,
        domain: &str,
        server_challenge: Vec<u8>,
        nt_response: Vec<u8>,
    ) -> Result<Vec<u8>, NtlmError> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        let hash = lock(&self.hash).ok_or_else(|| {
            NtlmError::LogonNotGranted("senha da conta ainda não confirmada".into())
        })?;
        let challenge: [u8; 8] = server_challenge
            .as_slice()
            .try_into()
            .map_err(|_| zbus::fdo::Error::InvalidArgs("o desafio NTLM tem 8 bytes".into()))?;
        everydesk_pam_client::ntlm_v2_session_key(&hash, user, domain, &challenge, &nt_response)
            .map(|key| key.to_vec())
            .ok_or_else(|| zbus::fdo::Error::AuthFailed("resposta NTLM não confere".into()).into())
    }

    fn rdpd_channels(&self) -> std::collections::HashMap<String, bool> {
        self.policy.fetch_add(1, Ordering::SeqCst);
        let denied = lock(&self.denied);
        [
            "clipboard_client_to_host",
            "clipboard_host_to_client",
            "audio_out",
            "microphone_in",
            "camera_in",
        ]
        .into_iter()
        .map(|name| (name.to_owned(), !denied.contains(&name)))
        .collect()
    }

    fn rdpd_event(
        &self,
        #[zbus(header)] header: zbus::message::Header<'_>,
        kind: String,
        remote: String,
    ) {
        *lock(&self.server) = header.sender().map(ToString::to_string);
        lock(&self.events).push((kind, remote));
    }

    #[zbus(signal)]
    async fn rdpd_terminate(
        emitter: &zbus::object_server::SignalEmitter<'_>,
        remote: &str,
        reason: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn rdpd_handoff(
        emitter: &zbus::object_server::SignalEmitter<'_>,
        remote: &str,
    ) -> zbus::Result<()>;
}

pub async fn serve_agent(bus: &PrivateBus, agent: FakeAgent) -> zbus::Connection {
    zbus::connection::Builder::address(bus.address.as_str())
        .name("org.everydesk.Agent1")
        .serve_at(AGENT_PATH, agent)
        .build()
        .await
        .expect("agente falso no barramento privado")
}

/// logind e display manager falsos: o seat0 mostra a sessão do titular (o UID do teste, o mesmo do
/// servidor) até alguém pedir a tela de login.
#[derive(Clone, Default)]
pub struct FakeSeat {
    pub on_greeter: Arc<AtomicBool>,
    /// Telas de login novas: `SwitchToGreeter`, ou `CreateTransientDisplay` no GDM.
    pub switches: Arc<AtomicUsize>,
    /// Sessão da tela de login no seat0, mesmo fora da tela (como a que o GDM deixa depois de um
    /// "Trocar usuário").
    pub greeter_open: Arc<AtomicBool>,
    /// `Activate` na sessão da tela de login que já estava aberta.
    pub activations: Arc<AtomicUsize>,
}

const OWNER_SESSION: &str = "/org/freedesktop/login1/session/titular";
const GREETER_SESSION: &str = "/org/freedesktop/login1/session/greeter";
/// Conta da tela de login, como a `plasmalogin`, a `sddm` ou a `gdm`.
const GREETER_UID: u32 = 977;

impl FakeSeat {
    pub fn switches(&self) -> usize {
        self.switches.load(Ordering::SeqCst)
    }

    pub fn activations(&self) -> usize {
        self.activations.load(Ordering::SeqCst)
    }

    fn open_greeter(&self) {
        self.switches.fetch_add(1, Ordering::SeqCst);
        self.greeter_open.store(true, Ordering::SeqCst);
        self.on_greeter.store(true, Ordering::SeqCst);
    }
}

struct LoginSeat(FakeSeat);

#[zbus::interface(name = "org.freedesktop.login1.Seat")]
impl LoginSeat {
    #[zbus(property)]
    fn active_session(&self) -> (String, zbus::OwnedObjectPath) {
        let (id, path) = if self.0.on_greeter.load(Ordering::SeqCst) {
            ("c1", GREETER_SESSION)
        } else {
            ("2", OWNER_SESSION)
        };
        (id.to_owned(), object_path(path))
    }

    #[zbus(property)]
    fn sessions(&self) -> Vec<(String, zbus::OwnedObjectPath)> {
        let mut sessions = vec![("2".to_owned(), object_path(OWNER_SESSION))];
        if self.0.greeter_open.load(Ordering::SeqCst) {
            sessions.push(("c1".to_owned(), object_path(GREETER_SESSION)));
        }
        sessions
    }
}

struct LoginSession {
    uid: u32,
    greeter: bool,
    seat: FakeSeat,
}

#[zbus::interface(name = "org.freedesktop.login1.Session")]
impl LoginSession {
    #[zbus(property)]
    fn user(&self) -> (u32, zbus::OwnedObjectPath) {
        (
            self.uid,
            object_path(&format!("/org/freedesktop/login1/user/_{}", self.uid)),
        )
    }

    #[zbus(property)]
    fn class(&self) -> &str {
        if self.greeter { "greeter" } else { "user" }
    }

    #[zbus(property)]
    fn state(&self) -> &str {
        if self.seat.on_greeter.load(Ordering::SeqCst) == self.greeter {
            "active"
        } else {
            "online"
        }
    }

    fn activate(&self) {
        self.seat.activations.fetch_add(1, Ordering::SeqCst);
        self.seat.on_greeter.store(self.greeter, Ordering::SeqCst);
    }
}

struct DisplayManagerSeat(FakeSeat);

#[zbus::interface(name = "org.freedesktop.DisplayManager.Seat")]
impl DisplayManagerSeat {
    fn switch_to_greeter(&self) {
        self.0.open_greeter();
    }
}

struct GdmDisplayFactory(FakeSeat);

#[zbus::interface(name = "org.gnome.DisplayManager.LocalDisplayFactory")]
impl GdmDisplayFactory {
    fn create_transient_display(&self) -> zbus::OwnedObjectPath {
        self.0.open_greeter();
        object_path("/org/gnome/DisplayManager/Displays/2")
    }
}

fn object_path(path: &str) -> zbus::OwnedObjectPath {
    zbus::OwnedObjectPath::try_from(path.to_owned()).expect("caminho de objeto")
}

/// Plasma Login ou SDDM, com `org.freedesktop.DisplayManager`.
pub async fn serve_seat(bus: &PrivateBus, seat: FakeSeat) -> zbus::Connection {
    login1(bus, &seat)
        .name("org.freedesktop.DisplayManager")
        .serve_at(
            "/org/freedesktop/DisplayManager/Seat0",
            DisplayManagerSeat(seat),
        )
        .build()
        .await
        .expect("logind e display manager falsos no barramento privado")
}

/// GDM, só com `org.gnome.DisplayManager`.
pub async fn serve_gdm_seat(bus: &PrivateBus, seat: FakeSeat) -> zbus::Connection {
    login1(bus, &seat)
        .name("org.gnome.DisplayManager")
        .serve_at(
            "/org/gnome/DisplayManager/LocalDisplayFactory",
            GdmDisplayFactory(seat),
        )
        .build()
        .await
        .expect("logind e GDM falsos no barramento privado")
}

fn login1(bus: &PrivateBus, seat: &FakeSeat) -> zbus::connection::Builder<'static> {
    // Arquivo novo pertence ao UID efetivo do processo, e o servidor roda com o mesmo.
    let owner = tempfile::tempfile()
        .and_then(|f| f.metadata())
        .expect("arquivo temporário")
        .uid();
    let session = |uid, greeter| LoginSession {
        uid,
        greeter,
        seat: seat.clone(),
    };
    zbus::connection::Builder::address(bus.address.as_str())
        .name("org.freedesktop.login1")
        .serve_at(
            "/org/freedesktop/login1/seat/seat0",
            LoginSeat(seat.clone()),
        )
        .serve_at(OWNER_SESSION, session(owner, false))
        .serve_at(GREETER_SESSION, session(GREETER_UID, true))
}

/// Pilha `everydesk-rdp` do teste; a libpam relê o arquivo a cada conferência. Senha errada cai no
/// `pam_deny` (`PAM_AUTH_ERR`, como no `pam_unix`): o `pam_exec` sozinho devolveria erro de sistema.
fn write_pam_stack(dir: &Path, account_module: &str) {
    fs::write(
        dir.join("pam").join("everydesk-rdp"),
        format!(
            "auth [success=1 default=ignore] pam_exec.so expose_authtok quiet {}\n\
             auth requisite pam_deny.so\n\
             auth required pam_permit.so\n\
             account required {account_module}\n",
            dir.join("confere.sh").display()
        ),
    )
    .expect("gravar pilha PAM");
}

/// MD4 da senha em UTF-16LE, o que o `pam_everydesk` calcula para o servidor próprio.
pub fn nt_hash(password: &str) -> [u8; 16] {
    let utf16: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&md4::Md4::digest(&utf16));
    hash
}

/// Nem a senha, nem o hash NT (em hex ou como bytes), nem as mensagens do CredSSP, que levam a
/// resposta NTLMv2 e permitem quebrar a senha offline.
pub fn assert_no_secrets(log: &str, password: &str) {
    assert!(
        log.contains("TRACE"),
        "log do servidor sem nível trace: o teste não confere nada"
    );
    let hash = nt_hash(password);
    let forbidden = [
        ("a senha", password.to_owned()),
        ("o hash NT em hex", hex::encode(hash)),
        ("o hash NT em hex maiúsculo", hex::encode_upper(hash)),
        ("o hash NT como bytes", format!("{hash:?}")),
        ("tokens NTLM do CredSSP", "nego_tokens".to_owned()),
        ("credenciais delegadas do CredSSP", "auth_info".to_owned()),
    ];
    for (what, needle) in forbidden {
        assert!(!log.contains(&needle), "log do servidor contém {what}");
    }
}

fn write_private(path: &Path, content: &str) {
    fs::write(path, content).expect("gravar arquivo privado");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("permissão 0600");
}
