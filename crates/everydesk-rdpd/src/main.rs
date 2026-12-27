//! `everydesk-rdpd`: servidor RDP próprio do EveryDesk (ADR-027, SPEC §6.18).
//!
//! Só aceita NLA, conferido pelo agentd com o hash NT da senha da conta do titular: o servidor não tem
//! a senha nem o hash, recebe só a chave da sessão NTLM (T-193). Cliente que pede só TLS ou RDP Security recebe falha de
//! negociação: não há rebaixamento. Depois do NLA, a senha delegada pelo CredSSP passa pelo PAM do
//! titular antes de qualquer quadro. A tela e a entrada são as da sessão do titular, pelo portal e
//! pelo PipeWire (feature `capture`). No modo privado o primeiro quadro espera a autorização do agente e
//! a sessão sair da tela física (`curtain`). Cada porta tem o seu modo: a unit da conta escuta nas portas
//! de todos os endpoints dela (T-198). Cada conexão aceita vai a uma frente de rede trancada, que faz a
//! TLS e o CredSSP; este processo só recebe o fluxo em claro do cliente já conferido (`front`, T-196).

mod agent;
mod camera;
#[cfg(feature = "capture")]
mod capture;
mod clipboard;
mod config;
mod connections;
mod credentials;
mod curtain;
#[cfg(feature = "capture")]
mod desktop;
mod front;
#[cfg(feature = "capture")]
mod keymap;
#[cfg(feature = "capture")]
mod kscreen;
mod microphone;
mod pam;
mod pattern;
#[cfg(feature = "capture")]
mod portal;
#[cfg(feature = "capture")]
mod sink;
mod sound;
mod tls;
mod update;

use std::cell::RefCell;
use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{BufRead as _, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use anyhow::{Context as _, anyhow, bail};
use bytes::BytesMut;
use everydesk_rdpd::gfx;
use everydesk_rdpd::limit::{Claim, ConnectionRate, FailureLimit, Origin, Pending};
use futures_util::future::OptionFuture;
use ironrdp_pdu::rdp::capability_sets::BitmapCodecs;
use ironrdp_pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode};
use ironrdp_pdu::x224::{X224, X224Data};
use ironrdp_pdu::{decode, mcs};
use ironrdp_server::{
    CliprdrServerFactory, GfxServerFactory, KerberosVerifier, NtlmVerifier, RdpServer,
    SoundServerFactory,
};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, watch};

use crate::agent::{AgentLink, Channels, Event, Request, Termination};
use crate::config::{Display, Listener, Mode, Options};
use crate::connections::{Connections, Stage};
use crate::credentials::{TicketVerifier, Verifier};
use crate::pam::Verdict;

/// Prazo para autenticar. Folgado porque o mstsc pode parar no aviso de certificado no meio do
/// caminho; a conexão muda cai antes, no prazo do handshake da frente, e a parada depois dele cede a
/// vaga quando elas acabam (`Pending`).
const AUTH_DEADLINE: Duration = Duration::from_secs(60);
/// Pausa depois de um `accept` que falhou: sem descritor ou sem memória, tentar de novo na hora só gira.
const ACCEPT_PAUSE: Duration = Duration::from_millis(250);

/// Linha para quem iniciou o processo (testes). Saída fechada significa que ele já foi embora.
pub fn announce(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [flag, session] = args.as_slice()
        && flag == "--front"
    {
        return front::main(session);
    }
    let options = config::parse(args)?;
    init_logging();

    if options.display == Display::Portal && !cfg!(feature = "capture") {
        bail!("compilado sem a feature capture: só serve ao modo de teste com --display pattern");
    }
    let identity = tls::Identity::load(&options.cert, &options.key)?;
    let verifier = match &options.nt_hash_file {
        Some(path) => {
            // O arquivo é relido a cada conexão; conferir agora só antecipa a falha de configuração.
            credentials::read_hash_file(path)?;
            Verifier::File(path.clone())
        }
        // Sem conferir agora: quem ainda não confirmou a senha passa a entrar assim que confirmar.
        None => Verifier::Agent,
    };
    // Kerberos só para quem pode usá-lo: conta de domínio, que não tem hash NT, ou o modo de teste com a
    // keytab. Para a conta local, o servidor nem o oferece, e o Windows segue no NTLM (T-191).
    let kerberos = match &options.termsrv_keytab_file {
        Some(path) => {
            credentials::read_keytab_file(path)?;
            Some(TicketVerifier::File {
                keytab: path.clone(),
                owner: options.user.clone(),
            })
        }
        None if matches!(verifier, Verifier::Agent)
            && credentials::is_domain_account(rustix::process::getuid().as_raw()) =>
        {
            Some(TicketVerifier::Agent)
        }
        None => None,
    };
    let mut listeners = Vec::with_capacity(options.listen.len());
    for wanted in &options.listen {
        let listener = bind(wanted.addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        tracing::info!(%addr, mode = ?wanted.mode, both = wanted.both, user = %options.user, kerberos = kerberos.is_some(), "servidor RDP escutando (só NLA)");
        listeners.push((listener, *wanted));
    }
    if options.test_mode {
        // Sem a entrada padrão, quem nos criou morreu: encerrar evita servidor órfão.
        std::thread::spawn(|| {
            for line in std::io::stdin().lock().lines() {
                if line.is_err() {
                    break;
                }
            }
            std::process::exit(0);
        });
        let ports: Vec<String> = listeners
            .iter()
            .map(|(l, _)| l.local_addr().map(|a| a.port().to_string()))
            .collect::<Result<_, _>>()?;
        announce(&format!(
            "READY port={} ports={} sha256={}",
            ports[0],
            ports.join(","),
            identity.fingerprint
        ));
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let local = tokio::task::LocalSet::new();
    local.block_on(
        &runtime,
        serve(listeners, identity, options, verifier, kerberos),
    )
}

/// `[::]` atende IPv4 e IPv6, como o servidor RDP do Windows, mesmo com `net.ipv6.bindv6only=1`; em
/// máquina sem IPv6, "todas as interfaces" fica só no IPv4.
fn bind(addr: SocketAddr) -> anyhow::Result<std::net::TcpListener> {
    use socket2::{Domain, Socket, Type};
    let listen = |addr: SocketAddr| -> std::io::Result<std::net::TcpListener> {
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
        if addr.is_ipv6() {
            socket.set_only_v6(false)?;
        }
        socket.set_reuse_address(true)?;
        socket.bind(&addr.into())?;
        socket.listen(128)?;
        Ok(socket.into())
    };
    match listen(addr) {
        Err(e)
            if addr.ip() == Ipv6Addr::UNSPECIFIED && e.kind() != std::io::ErrorKind::AddrInUse =>
        {
            let v4 = SocketAddr::from((Ipv4Addr::UNSPECIFIED, addr.port()));
            tracing::info!(error = %e, "sem IPv6; escutando só no IPv4");
            listen(v4).with_context(|| format!("escutar em {v4}"))
        }
        other => other.with_context(|| format!("escutar em {addr}")),
    }
}

/// `EVERYDESK_RDPD_LOG` escolhe o nível, com tetos. O CredSSP e o sspi ficam sempre em `info`: em
/// `debug` eles registram as mensagens NTLM inteiras, e a resposta NTLMv2 no journal permite quebrar a
/// senha da conta offline. O `ironrdp-server` fica em `debug`: em `trace` ele registra cada evento
/// inteiro, com as ondas de som, os quadros e o conteúdo da área de transferência. O `ironrdp-rdpeai`
/// também: em `trace` ele registra cada PDU, com o som do microfone.
fn init_logging() {
    use tracing::level_filters::LevelFilter;
    use tracing_subscriber::filter::{EnvFilter, FilterExt as _, Targets};
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;
    use tracing_subscriber::{Layer as _, fmt};

    let chosen = EnvFilter::try_from_env("EVERYDESK_RDPD_LOG").unwrap_or_else(|_| "info".into());
    let capped = Targets::new()
        .with_default(LevelFilter::TRACE)
        .with_target("sspi", LevelFilter::INFO)
        .with_target("ironrdp_acceptor::credssp", LevelFilter::INFO)
        .with_target("ironrdp_server", LevelFilter::DEBUG)
        .with_target("ironrdp_rdpeai", LevelFilter::DEBUG);
    tracing_subscriber::registry()
        .with(
            fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(false)
                .with_filter(chosen.and(capped)),
        )
        .init();
}

/// O que as tarefas das conexões compartilham, todas na mesma thread.
struct Shared {
    identity: tls::Identity,
    acceptor: ironrdp_server::tokio_rustls::TlsAcceptor,
    options: Options,
    verifier: Arc<Verifier>,
    kerberos: Option<Arc<TicketVerifier>>,
    limit: RefCell<FailureLimit>,
    rate: RefCell<ConnectionRate>,
    /// Uma conferência de senha por vez, de todas as conexões.
    turn: tokio::sync::Mutex<()>,
    pending: RefCell<Pending>,
    /// Endereços remotos no ar. O agente identifica a conexão só por ele (`Request`), e o mesmo IP:porta
    /// pode chegar a duas portas daqui.
    peers: RefCell<HashSet<SocketAddr>>,
    connections: RefCell<Connections>,
    /// Só quando o agente confere o NLA; com o hash em arquivo (teste), ninguém escuta.
    agent: Option<AgentLink>,
    /// Tamanho do monitor físico na última captura do modo compartilhado. O monitor virtual do privado
    /// nasce no tamanho de cada cliente.
    #[cfg(feature = "capture")]
    last_size: desktop::LastSize,
    /// Fora do KDE, a liberação do portal guardada (T-192).
    #[cfg(feature = "capture")]
    restore: Option<Arc<portal::Restore>>,
}

impl Shared {
    fn report(&self, event: Event) {
        if let Some(agent) = &self.agent {
            agent.report(event);
        }
    }
}

async fn serve(
    listeners: Vec<(std::net::TcpListener, Listener)>,
    identity: tls::Identity,
    options: Options,
    verifier: Verifier,
    kerberos: Option<TicketVerifier>,
) -> anyhow::Result<()> {
    let (agent, requests) = match verifier {
        Verifier::Agent => {
            let (link, requests) = agent::spawn();
            (Some(link), Some(requests))
        }
        Verifier::File(_) => (None, None),
    };
    #[cfg(feature = "capture")]
    let restore = (options.display == Display::Portal)
        .then(|| portal::Restore::for_session(&options.cert))
        .flatten();
    let shared = Rc::new(Shared {
        acceptor: identity.acceptor()?,
        identity,
        options,
        verifier: Arc::new(verifier),
        kerberos: kerberos.map(Arc::new),
        limit: RefCell::default(),
        rate: RefCell::default(),
        turn: tokio::sync::Mutex::new(()),
        pending: RefCell::new(Pending::new(front::HANDSHAKE_DEADLINE)),
        peers: RefCell::default(),
        connections: RefCell::default(),
        agent,
        #[cfg(feature = "capture")]
        last_size: Arc::new(std::sync::Mutex::new(desktop::Activation::INITIAL)),
        #[cfg(feature = "capture")]
        restore,
    });
    // O monitor virtual do modo privado só existe no KDE, que libera pela pré-autorização.
    #[cfg(feature = "capture")]
    if let Some(restore) = &shared.restore
        && restore.is_missing()
        && listeners
            .iter()
            .any(|(_, wanted)| wanted.offers(Mode::Shared))
    {
        tokio::task::spawn_local(portal::authorize(Arc::clone(restore)));
    }
    if let Some(mut requests) = requests {
        let shared = Rc::clone(&shared);
        tokio::task::spawn_local(async move {
            while let Some(request) = requests.recv().await {
                let mut connections = shared.connections.borrow_mut();
                match request {
                    Request::Terminate(Termination { remote, reason }) => {
                        let ended = connections.terminate(remote, reason);
                        tracing::info!(?remote, ended, "encerramento pedido pelo agente");
                    }
                    Request::Handoff(remote) => {
                        let cleared = connections.hand_off(remote);
                        tracing::info!(%remote, cleared, "modo privado autorizado pelo agente");
                    }
                }
            }
        });
    }
    // Só sob o systemd, que o sobe de novo; no modo de teste, quem o iniciou espera por este processo.
    if !shared.options.test_mode
        && std::env::var_os("INVOCATION_ID").is_some()
        && let Some(binary) = update::Binary::running()
    {
        let shared = Rc::clone(&shared);
        tokio::task::spawn_local(async move {
            update::replaced_while_idle(binary, || shared.peers.borrow().is_empty()).await;
            tracing::info!(
                "binário trocado por uma atualização; o servidor reinicia na versão nova"
            );
            std::process::exit(update::EXIT_CODE);
        });
    }
    let mut accepting = tokio::task::JoinSet::new();
    for (listener, wanted) in listeners {
        accepting.spawn_local(accept(Rc::clone(&shared), listener, wanted));
    }
    while let Some(ended) = accepting.join_next().await {
        ended??;
    }
    Ok(())
}

async fn accept(
    shared: Rc<Shared>,
    listener: std::net::TcpListener,
    wanted: Listener,
) -> anyhow::Result<()> {
    let addr = listener.local_addr()?;
    let listener = TcpListener::from_std(listener)?;
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                // Encerrar levaria junto as sessões no ar e as outras portas.
                tracing::warn!(%addr, error = %e, "conexão não aceita");
                tokio::time::sleep(ACCEPT_PAUSE).await;
                continue;
            }
        };
        // Com `[::]`, o IPv4 chega como `::ffff:a.b.c.d`: na forma canônica, o limite, o PAM e o agente
        // veem o mesmo endereço que o observador de TCP do agente.
        let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
        let origin = Origin::of(peer.ip());
        if let Some(wait) = shared.limit.borrow().blocked(origin, Instant::now()) {
            tracing::debug!(%peer, wait_s = wait.as_secs(), "origem em espera por falhas seguidas; conexão recusada");
            continue;
        }
        // Em `debug`: quem enche as vagas encheria também o journal.
        if !shared.rate.borrow_mut().admit(origin, Instant::now()) {
            tracing::debug!(%peer, "conexão recusada: conexões demais da origem no último minuto");
            continue;
        }
        // Antes da vaga, que pode custar a de uma conexão parada.
        let Some(remote) = Remote::claim(&shared, peer) else {
            tracing::debug!(%peer, "conexão recusada: o mesmo endereço remoto já está no ar");
            continue;
        };
        let Some(slot) = Slot::take(&shared, origin) else {
            tracing::debug!(%peer, "conexão recusada: sem vaga para quem ainda não autenticou");
            continue;
        };
        tokio::task::spawn_local(connection(
            Rc::clone(&shared),
            stream,
            remote,
            slot,
            Listener { addr, ..wanted },
        ));
    }
}

/// Vaga de quem ainda não autenticou; solta ao autenticar ou ao cair.
struct Slot {
    shared: Rc<Shared>,
    claim: Claim,
}

impl Slot {
    fn take(shared: &Rc<Shared>, origin: Origin) -> Option<Self> {
        let claim = shared.pending.borrow_mut().take(origin, Instant::now())?;
        Some(Self {
            shared: Rc::clone(shared),
            claim,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.shared.pending.borrow_mut().release(&self.claim);
    }
}

/// Endereço remoto da conexão, único entre as do processo enquanto ela existir.
struct Remote {
    shared: Rc<Shared>,
    peer: SocketAddr,
}

impl Remote {
    fn claim(shared: &Rc<Shared>, peer: SocketAddr) -> Option<Self> {
        shared.peers.borrow_mut().insert(peer).then(|| Self {
            shared: Rc::clone(shared),
            peer,
        })
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        self.shared.peers.borrow_mut().remove(&self.peer);
    }
}

async fn connection(
    shared: Rc<Shared>,
    stream: TcpStream,
    remote: Remote,
    slot: Slot,
    listener: Listener,
) {
    let peer = remote.peer;
    tracing::info!(%peer, port = listener.addr.port(), mode = ?listener.mode, both = listener.both, "conexão recebida");
    shared.report(Event::Connected(peer));
    let _ended = Ended {
        shared: &shared,
        peer,
    };
    if run(&shared, stream, peer, slot, listener).await == End::Failed
        && let Some(wait) = shared
            .limit
            .borrow_mut()
            .failed(Origin::of(peer.ip()), Instant::now())
    {
        tracing::warn!(origin = %Origin::of(peer.ip()), wait_s = wait.as_secs(), "falhas seguidas sem autenticar; origem em espera");
    }
}

/// O fim da conexão chega ao agente também quando a tarefa dela entra em pânico num decodificador do
/// IronRDP (T-195 achou um): o pânico fica na tarefa, mas o agente seguiria com a conexão no ar.
struct Ended<'a> {
    shared: &'a Shared,
    peer: SocketAddr,
}

impl Drop for Ended<'_> {
    fn drop(&mut self) {
        self.shared.report(Event::Disconnected(self.peer));
    }
}

/// Como a conexão terminou, para o limite de falhas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Authenticated,
    /// Senha recusada no CredSSP ou no PAM, TLS concluída sem tentar senha, ou vaga ocupada até um dos
    /// prazos ou até ser cedida: o que adivinhar senha ou trancar a porta produz. A senha recusada na conferência conta lá,
    /// na hora (`front::Refused::counted`), e não aqui.
    Failed,
    /// Saiu antes do handshake TLS (sondagem de protocolo, pedido sem NLA) ou depois do CredSSP, antes do
    /// PAM: contar seria pôr em espera quem não errou.
    Left,
}

async fn run(
    shared: &Shared,
    stream: TcpStream,
    peer: SocketAddr,
    slot: Slot,
    listener: Listener,
) -> End {
    let options = &shared.options;
    // O padrão da porta até o cliente dizer o modo dele, depois do CredSSP.
    let mode = listener.mode;
    let deadline = tokio::time::Instant::now() + AUTH_DEADLINE;
    let abort = Rc::new(Notify::new());
    let (stage_sender, stage) = watch::channel(Stage::Waiting);
    let registered = Registered {
        connections: &shared.connections,
        id: shared
            .connections
            .borrow_mut()
            .add(peer, mode, Rc::clone(&abort), stage_sender),
    };
    let id = registered.id;
    let backing = front::Backing {
        identity: &shared.identity,
        owner: &options.user,
        verifier: &shared.verifier,
        kerberos: shared.kerberos.as_deref(),
        limit: &shared.limit,
        turn: &shared.turn,
        origin: Origin::of(peer.ip()),
        quiet: &slot.claim.quiet,
    };
    // A política dos canais, a prova do H.264 e o servidor da conexão só depois do CredSSP: quem não
    // passa da frente não chega ao agente nem à biblioteca.
    let outcome = tokio::select! {
        outcome = front::run(&backing, stream, peer) => outcome,
        () = tokio::time::sleep_until(deadline) => {
            tracing::warn!(%peer, "sem autenticação no prazo; conexão cortada");
            return End::Failed;
        }
        () = slot.claim.evicted.notified() => {
            tracing::warn!(%peer, "parada depois do handshake TLS com as vagas cheias; a vaga foi para outra conexão");
            return End::Failed;
        }
        () = abort.notified() => Ok(front::Outcome::Left),
    };
    let handoff = match outcome {
        Ok(front::Outcome::Authenticated(handoff)) => handoff,
        Ok(front::Outcome::Left) => {
            log_end(peer, &Ok(()));
            return End::Left;
        }
        Err(e) => {
            return if log_end(peer, &Err(e)) {
                End::Failed
            } else {
                End::Left
            };
        }
    };
    let front::Handoff {
        link: mut client,
        resumed,
        mut front,
    } = *handoff;
    let read = tokio::select! {
        read = tokio::time::timeout_at(deadline, connect_initial(&mut client)) => read,
        () = abort.notified() => return End::Left,
    };
    let (first, requested) = match read {
        Ok(Ok(read)) => read,
        Ok(Err(e)) => {
            tracing::info!(%peer, error = %e, "conexão encerrada antes do MCS Connect Initial");
            return End::Left;
        }
        Err(_) => {
            tracing::warn!(%peer, "sem o MCS Connect Initial no prazo; conexão cortada");
            return End::Failed;
        }
    };
    let wanted = listener.mode_for(requested);
    match wanted {
        // Recusada só depois da conta conferida, como a do outro modo: antes disso o aviso não chega ao
        // cliente. Até lá ela segue no padrão da porta, com a tela no portão.
        None => tracing::warn!(
            %peer,
            port = listener.addr.port(),
            ?requested,
            "o cliente pediu um modo que esta porta não oferece; a conexão será recusada"
        ),
        Some(mode) if requested.is_some() => {
            tracing::info!(%peer, ?mode, "modo pedido pelo cliente")
        }
        Some(_) => {}
    }
    let mode = wanted.unwrap_or(listener.mode);
    shared.connections.borrow_mut().set_mode(id, mode);
    // Com o hash em arquivo (modo de teste) não há agente nem política.
    let channels = match shared.agent {
        Some(_) => agent::channels().await,
        None => Channels::ALL,
    };
    tracing::info!(%peer, ?channels, "canais liberados pela política");
    let (clipboard_factory, clipboard_events) = clipboard::channel(channels.clipboard).unzip();
    let (verdict_sender, mut verdict) = watch::channel(Verdict::Pending);
    let (failure_sender, mut failures) = mpsc::unbounded_channel();
    let gate = curtain::Gate::new(mode, stage, failure_sender, shared.agent.is_some());
    let (released_sender, released) = watch::channel(false);
    let (sound_factory, rate) = sound::negotiation();
    let suppressed = Arc::new(AtomicBool::new(false));
    let (gfx_factory, link) = h264(&options.h264_libraries, &suppressed).await;
    let gfx_written = gfx_factory.is_some().then(|| link.written());
    let builder = RdpServer::builder()
        .with_addr(listener.addr)
        .with_hybrid(shared.acceptor.clone(), shared.identity.public_key.clone());
    #[cfg(feature = "capture")]
    let (builder, desktop) = match options.display {
        Display::Portal => {
            let last_size = match mode {
                Mode::Shared => Arc::clone(&shared.last_size),
                Mode::Private => Arc::new(std::sync::Mutex::new(desktop::Activation::INITIAL)),
            };
            let (display, input, handle) = desktop::for_connection(
                last_size,
                mode,
                clipboard_events.is_some(),
                shared.restore.clone(),
            );
            (
                builder
                    .with_input_handler(input)
                    .with_display_handler(gfx::Gfx::new(
                        curtain::Gated::new(display, gate, released_sender),
                        link,
                    ))
                    // O monitor virtual nasce no tamanho do cliente (T-190).
                    .with_honor_client_desktop_size(mode == Mode::Private),
                Some(handle),
            )
        }
        Display::Pattern => (
            builder
                .with_input_handler(pattern::TestPattern::default())
                .with_display_handler(gfx::Gfx::new(
                    curtain::Gated::new(pattern::TestPattern::default(), gate, released_sender),
                    link,
                )),
            None,
        ),
    };
    #[cfg(feature = "capture")]
    let (source, listener, camera_listener) = match options.display {
        Display::Portal => (
            sound::Source::Session(mode),
            microphone::Listener::Session,
            camera::Listener::Session,
        ),
        Display::Pattern => (
            sound::Source::Tone,
            microphone::Listener::Test,
            camera::Listener::Test,
        ),
    };
    #[cfg(feature = "capture")]
    let clipboard_source = match &desktop {
        Some(handle) => clipboard::Source::Session(handle.portal()),
        None => clipboard::Source::Test,
    };
    #[cfg(not(feature = "capture"))]
    let builder = builder
        .with_input_handler(pattern::TestPattern::default())
        .with_display_handler(gfx::Gfx::new(
            curtain::Gated::new(pattern::TestPattern::default(), gate, released_sender),
            link,
        ));
    #[cfg(not(feature = "capture"))]
    let (source, listener, camera_listener) = (
        sound::Source::Tone,
        microphone::Listener::Test,
        camera::Listener::Test,
    );
    #[cfg(not(feature = "capture"))]
    let clipboard_source = clipboard::Source::Test;
    let mut clipboard_link = clipboard_events.map(|events| (clipboard_source, events));
    let mut server = builder
        .with_display_suppressed_handle(suppressed)
        .with_bitmap_codecs(codecs(options.display))
        .with_gfx_factory(gfx_factory.map(|f| Box::new(f) as Box<dyn GfxServerFactory>))
        .with_egfx_written(gfx_written)
        .with_sound_factory(
            channels
                .audio_out
                .then(|| Box::new(sound_factory) as Box<dyn SoundServerFactory>),
        )
        .with_cliprdr_factory(
            clipboard_factory.map(|f| Box::new(f) as Box<dyn CliprdrServerFactory>),
        )
        .with_credential_validator(Some(Arc::new(pam::PamValidator::new(
            &options.user,
            peer.ip(),
            options.pam_confdir.clone(),
            verdict_sender,
        ))))
        .with_ntlm_verifier(Arc::clone(&shared.verifier) as Arc<dyn NtlmVerifier>)
        .with_kerberos_verifier(
            shared
                .kerberos
                .clone()
                .map(|kerberos| kerberos as Arc<dyn KerberosVerifier>),
        )
        .build();
    // Da credencial, o CredSSP usa só a conta: a resposta do cliente é conferida pelo verificador.
    server.set_credentials(Some(ironrdp_server::Credentials {
        username: options.user.clone(),
        password: String::new(),
        domain: None,
    }));
    let events = server.event_sender().clone();
    shared.connections.borrow_mut().attach(id, events.clone());
    let mut slot = Some(slot);
    let mut speaker = None;
    let mut microphone = None;
    let mut camera = None;
    let mut clipboard = None;
    let mut authenticated = false;
    let mut timed_out = false;
    let outcome = {
        let connection = async {
            let ended = server.run_authenticated(client, resumed, first).await;
            // Daqui em diante ela não segura a vez do outro modo (`Connections::authenticated`).
            shared.connections.borrow_mut().ending(id);
            // Fechado o lado da sessão, a frente leva ao cliente o que veio por último (o motivo da
            // queda) e o `close_notify`, e sai; derrubá-la antes cortaria isso.
            let _ = tokio::time::timeout(front::GRACE, front.wait()).await;
            ended
        };
        tokio::pin!(connection);
        let deadline = tokio::time::sleep_until(deadline);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                outcome = &mut connection => break outcome,
                Ok(()) = verdict.changed(), if !authenticated => {
                    if *verdict.borrow_and_update() != Verdict::Accepted {
                        continue;
                    }
                    authenticated = true;
                    // A vaga é de quem ainda não autenticou.
                    drop(slot.take());
                    shared.limit.borrow_mut().succeeded(Origin::of(peer.ip()));
                    if wanted.is_none() {
                        tracing::info!(%peer, "conexão recusada: o modo pedido não é desta porta");
                        shared.connections.borrow_mut().refuse(id);
                        continue;
                    }
                    let Some(replaced) = shared.connections.borrow_mut().authenticated(id) else {
                        // Nem o agente fica sabendo: ela cai sem chegar à sessão.
                        tracing::info!(%peer, ?mode, "conexão recusada: a sessão está no ar pelo outro modo");
                        continue;
                    };
                    if replaced > 0 {
                        tracing::info!(%peer, replaced, "nova conexão assumiu a sessão");
                    }
                    (speaker, microphone) = tokio::join!(
                        OptionFuture::from(channels.audio_out.then(|| {
                            sound::Speaker::start(source, released.clone(), rate.clone(), events.clone())
                        })),
                        OptionFuture::from(channels.microphone_in.then(|| {
                            microphone::Microphone::start(listener, released.clone(), events.clone())
                        })),
                    );
                    camera = channels.camera_in.then(|| {
                        camera::Camera::start(
                            camera_listener,
                            released.clone(),
                            events.clone(),
                            options.h264_libraries.clone(),
                        )
                    });
                    if let Some((source, from_client)) = clipboard_link.take() {
                        clipboard = Some(clipboard::Clipboard::start(
                            source,
                            channels.clipboard,
                            released.clone(),
                            events.clone(),
                            from_client,
                        ));
                    }
                    shared.report(Event::Authenticated(peer, mode));
                }
                Some(()) = failures.recv() => {
                    let denied = ErrorInfo::ProtocolIndependentCode(
                        ProtocolIndependentCode::ServerDeniedConnection,
                    );
                    shared.connections.borrow_mut().terminate_id(id, denied);
                }
                () = &mut deadline, if !authenticated => {
                    tracing::warn!(%peer, "sem autenticação no prazo; conexão cortada");
                    timed_out = true;
                    break Ok(());
                }
                () = abort.notified() => break Ok(()),
            }
        }
    };
    drop(registered);
    drop((speaker, microphone, camera, clipboard));
    // Descartar o servidor fecha a fila de entrada; o portal solta as teclas presas e fecha.
    drop(server);
    #[cfg(feature = "capture")]
    if let Some(desktop) = desktop {
        desktop.stop().await;
    }
    let refused = log_end(peer, &outcome);
    if authenticated {
        End::Authenticated
    } else if refused || timed_out || *verdict.borrow() == Verdict::Refused {
        End::Failed
    } else {
        End::Left
    }
}

/// O primeiro pacote depois do CredSSP, inteiro, e o pedido de modo que vem nele, no `clientDigProductId`
/// do MCS Connect Initial (T-255). O acceptor recebe o pacote de novo e confere tudo: o que não se entende
/// aqui é só um cliente que não pediu modo.
async fn connect_initial<S: AsyncRead + Unpin>(
    link: &mut S,
) -> std::io::Result<(BytesMut, Option<Option<Mode>>)> {
    let mut first = BytesMut::zeroed(TPKT_HEADER);
    link.read_exact(&mut first).await?;
    // TPKT: versão 3, um byte reservado e o tamanho com o cabeçalho.
    let len = usize::from(u16::from_be_bytes([first[2], first[3]]));
    if first[0] != 3 || len <= TPKT_HEADER {
        return Ok((first, None));
    }
    first.resize(len, 0);
    link.read_exact(&mut first[TPKT_HEADER..]).await?;
    let product_id = decode::<X224<X224Data<'_>>>(&first)
        .ok()
        .and_then(|x224| decode::<mcs::ConnectInitial>(x224.0.data.as_ref()).ok())
        .and_then(|initial| {
            initial
                .conference_create_request
                .into_gcc_blocks()
                .core
                .optional_data
                .dig_product_id
        });
    Ok((first, product_id.as_deref().and_then(Mode::requested)))
}

const TPKT_HEADER: usize = 4;

/// A conexão sai do registro junto com a tarefa dela, também no pânico de um decodificador: uma
/// autenticada esquecida lá deixaria a do outro modo recusada até o servidor reiniciar.
struct Registered<'a> {
    connections: &'a RefCell<Connections>,
    id: u64,
}

impl Drop for Registered<'_> {
    fn drop(&mut self) {
        self.connections.borrow_mut().remove(self.id);
    }
}

/// Devolve se foi recusa que ainda não entrou no limite de falhas: as da conferência entram na hora
/// (`front::Refused::counted`).
fn log_end(peer: SocketAddr, outcome: &anyhow::Result<()>) -> bool {
    match outcome {
        Ok(()) => {
            tracing::info!(%peer, "conexão encerrada");
            false
        }
        Err(e) => {
            tracing::warn!(%peer, error = format!("{e:#}"), "conexão encerrada com erro");
            e.chain()
                .filter_map(|cause| cause.downcast_ref::<front::Refused>())
                .any(|refusal| !refusal.counted)
        }
    }
}

/// O canal gráfico só é oferecido com o H.264 utilizável, na primeira biblioteca que codifica. Sem
/// nenhuma (ausente, `noopenh264`, versão de ABI não conferida) o cliente fica no caminho de antes, sem
/// canal aberto à toa; o elo ainda leva o SuppressOutput à tela clássica. A prova é por conexão para
/// valer a biblioteca instalada depois que o servidor subiu.
async fn h264(
    libraries: &[OsString],
    suppressed: &Arc<AtomicBool>,
) -> (Option<gfx::Factory>, gfx::Link) {
    let candidates = libraries.to_vec();
    // Carregar a biblioteca lê disco: fora do laço das conexões.
    let found = tokio::task::spawn_blocking(move || {
        let mut failures = Vec::new();
        for library in candidates {
            match everydesk_h264::Encoder::open(&library, 64, 64) {
                Ok(_) => return Ok(library),
                Err(e) => failures.push(format!("{e:#}")),
            }
        }
        Err(anyhow!("{}", failures.join("; ")))
    })
    .await
    .map_err(anyhow::Error::from)
    .flatten();
    match found {
        Ok(library) => {
            let (factory, link) = gfx::channel(library, Arc::clone(suppressed));
            (Some(factory), link)
        }
        Err(e) => {
            tracing::info!(
                error = format!("{e:#}"),
                "sem H.264; a tela vai em RemoteFX"
            );
            (None, gfx::classic(Arc::clone(suppressed)))
        }
    }
}

/// RemoteFX para a tela real, comparada e codificada por blocos. A tela sintética dos testes segue sem
/// codec, como o `rdp-test-server`, para os testes de pixel não dependerem da compressão.
fn codecs(display: Display) -> BitmapCodecs {
    match display {
        Display::Portal => {
            ironrdp_pdu::rdp::capability_sets::server_codecs_capabilities(&["remotefx:on"])
                .unwrap_or_else(|e| {
                    tracing::warn!(error = %e, "RemoteFX indisponível; quadros sem compressão");
                    BitmapCodecs(Vec::new())
                })
        }
        Display::Pattern => BitmapCodecs(Vec::new()),
    }
}
