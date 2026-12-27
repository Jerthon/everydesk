//! Frente de rede (T-196, SPEC §6.18): processo à parte, um por conexão, que faz a negociação X.224, a
//! TLS e o CredSSP e depois só repassa o fluxo em claro ao processo da sessão. Trancada antes de ler o
//! cliente (`sandbox`), ela não abre arquivo nem cria socket: não chega ao `$HOME`, ao portal nem ao
//! agentd. A chave TLS, o hash NT e a keytab ficam no processo da sessão, que assina o handshake e faz as
//! conferências por ela, uma de cada por conexão, sem confiar no que ela diz.

mod link;
mod sandbox;

use std::cell::{Cell, RefCell};
use std::fmt;
use std::io::{self, Write as _};
use std::mem;
use std::net::SocketAddr;
use std::os::fd::{AsFd as _, OwnedFd};
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use everydesk_rdpd::limit::{FailureLimit, Origin};
use ironrdp_pdu::nego::SecurityProtocol;
use ironrdp_server::{
    Credentials, KerberosVerifier, LogonNotGranted, NtlmRequest, NtlmVerification, NtlmVerifier,
    Resumed, TicketVerification,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpStream, UnixStream};
use tokio::process::{Child, Command};
use tracing::Instrument as _;
use zeroize::Zeroizing;

use self::link::{Hello, ToFront, ToSession, Verdict};
use crate::credentials::{TicketVerifier, Verifier};
use crate::tls::{self, Identity};

/// Da conexão à assinatura do handshake TLS: um cliente de verdade chega lá em poucas idas e voltas. Quem
/// abre a conexão e não fala nada cai aqui, e a queda conta no limite de falhas. Parada por esse tempo
/// depois da assinatura, sem chegar à conferência, a conexão cede a vaga quando elas acabam (`Pending`).
pub const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
/// O que espera envio entre o processo da sessão e a frente: com o buffer padrão (~200 KiB), numa rede
/// lenta a tela chegaria segundos atrasada.
const SESSION_SEND_BUFFER: usize = 64 * 1024;
/// Bloco do repasse: o `copy` do tokio lê de 8 KiB, e um quadro H.264 viraria muitos registros TLS.
const RELAY_CHUNK: usize = 64 * 1024;
/// Depois do `close_notify`, quanto a frente espera o cliente fechar, como o servidor esperava.
const LINGER: Duration = Duration::from_secs(2);
/// Quanto o processo da sessão espera a frente sair sozinha antes de derrubá-la: ela ainda leva ao
/// cliente o que a sessão escreveu por último, como o motivo da queda.
pub const GRACE: Duration = Duration::from_secs(LINGER.as_secs() + 1);
const LOG_ENV: &str = "EVERYDESK_RDPD_LOG";

/// Recusa que conta no limite de falhas: senha errada no CredSSP, TLS concluída sem tentar senha, prazo do
/// handshake estourado ou frente que saiu do combinado. `counted`: já contou na hora da conferência.
#[derive(Debug)]
pub struct Refused {
    reason: &'static str,
    pub counted: bool,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason)
    }
}

impl std::error::Error for Refused {}

/// Como a frente terminou, visto do processo da sessão.
pub enum Outcome {
    /// CredSSP terminado e conferido.
    Authenticated(Box<Handoff>),
    /// O cliente saiu sem tentar senha: aviso do certificado, pedido sem NLA, conferência impossível.
    Left,
}

/// O fluxo em claro, o que o acceptor precisa para continuar e a frente, que segue repassando até o fim
/// da conexão.
pub struct Handoff {
    pub link: UnixStream,
    pub resumed: Resumed,
    pub front: Child,
}

/// O que o processo da sessão empresta às frentes.
pub struct Backing<'a> {
    pub identity: &'a Identity,
    pub owner: &'a str,
    pub verifier: &'a Verifier,
    pub kerberos: Option<&'a TicketVerifier>,
    /// O limite de falhas e a vez de conferir, de todas as conexões, e a origem desta.
    pub limit: &'a RefCell<FailureLimit>,
    pub turn: &'a tokio::sync::Mutex<()>,
    pub origin: Origin,
    /// Da vaga da conexão (`limit::Claim`): desde quando ela espera a conferência com o handshake
    /// assinado.
    pub quiet: &'a Cell<Option<Instant>>,
}

impl Backing<'_> {
    /// Uma conferência por vez no processo, e a origem que entrou em espera nem chega a ela: conexões
    /// simultâneas da mesma origem não passam das tentativas grátis. A recusa conta na hora, ainda com a
    /// vez, para a conferência seguinte já ver a espera. Antes da vez, o atraso pelas falhas de todas as
    /// origens.
    async fn verify<T>(
        &self,
        exchange: &mut Exchange,
        check: impl Future<Output = io::Result<Option<T>>>,
    ) -> Verdict<T> {
        let delay = self.limit.borrow_mut().delay(Instant::now());
        tokio::time::sleep(delay).await;
        let _turn = self.turn.lock().await;
        let blocked = self.limit.borrow().blocked(self.origin, Instant::now());
        let result = match blocked {
            Some(_) => Ok(None),
            None => check.await,
        };
        let verdict = exchange.verdict(result);
        if exchange.refused && !mem::replace(&mut exchange.counted, true) {
            let wait = self.limit.borrow_mut().failed(self.origin, Instant::now());
            if let Some(wait) = wait {
                tracing::warn!(origin = %self.origin, wait_s = wait.as_secs(), "falhas seguidas sem autenticar; origem em espera");
            }
        }
        verdict
    }
}

/// O que a frente já pediu: uma assinatura e uma conferência de cada, como uma conexão precisa.
#[derive(Default)]
struct Exchange {
    signed: bool,
    ntlm: bool,
    kerberos: bool,
    verified: bool,
    refused: bool,
    /// A recusa já entrou no limite de falhas.
    counted: bool,
}

impl Exchange {
    fn verdict<T>(&mut self, result: io::Result<Option<T>>) -> Verdict<T> {
        match result {
            Ok(Some(value)) => {
                self.verified = true;
                Verdict::Accepted(value)
            }
            Ok(None) => {
                self.refused = true;
                Verdict::Refused
            }
            // Sem senha conferida, não conta como tentativa.
            Err(e) if LogonNotGranted::is(&e) => Verdict::NotGranted,
            Err(e) => Verdict::Failed(e.to_string()),
        }
    }

    /// Como conta no limite a conexão que terminou sem autenticar. `claimed`: a frente diz que a senha foi
    /// recusada; ela não apaga uma recusa que o processo da sessão viu. Quem conclui a TLS e sai sem tentar
    /// senha também conta: o aviso do certificado recusado uma vez cabe nas tentativas grátis, e quem segura
    /// a vaga depois do handshake não.
    fn ending(&self, claimed: bool) -> anyhow::Result<Outcome> {
        if self.counted {
            Err(Refused {
                reason: "senha recusada no CredSSP",
                counted: true,
            }
            .into())
        } else if claimed || self.refused {
            Err(refused("senha recusada no CredSSP"))
        } else if self.signed && !self.ntlm && !self.kerberos {
            Err(refused("TLS concluída sem tentar senha"))
        } else {
            Ok(Outcome::Left)
        }
    }
}

fn refused(reason: &'static str) -> anyhow::Error {
    Refused {
        reason,
        counted: false,
    }
    .into()
}

/// O processo da sessão só assina o que um handshake TLS assina, para a frente não levar a chave do
/// servidor a outro uso: o CertificateVerify do TLS 1.3 e, no TLS 1.2, os dois aleatórios com os
/// parâmetros do ECDHE nas curvas que o `ring` oferece.
fn is_handshake_signature(message: &[u8]) -> bool {
    const TLS13: &[u8] = b"TLS 1.3, server CertificateVerify\0";
    if let Some(hash) = message
        .strip_prefix(&[0x20; 64][..])
        .and_then(|rest| rest.strip_prefix(TLS13))
    {
        return matches!(hash.len(), 32 | 48);
    }
    match message.get(64..) {
        Some([0x03, 0x00, 0x1d, 32, point @ ..]) => point.len() == 32,
        Some([0x03, 0x00, 0x17, 65, 0x04, point @ ..]) => point.len() == 64,
        Some([0x03, 0x00, 0x18, 97, 0x04, point @ ..]) => point.len() == 96,
        _ => false,
    }
}

/// Antes de a conexão ir para a frente. Sem Nagle, a entrada e os quadros pequenos não esperam. Com o
/// keepalive e o prazo de confirmação, cliente que sumiu da rede cai em cerca de um minuto sem segurar a
/// sessão. O teto do que espera envio no kernel deixa o quadro novo sair sem uma fila velha na frente.
fn tune(stream: &TcpStream) -> io::Result<()> {
    let socket = socket2::SockRef::from(stream);
    socket.set_tcp_nodelay(true)?;
    socket.set_tcp_keepalive(
        &socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(30))
            .with_interval(Duration::from_secs(10))
            .with_retries(3),
    )?;
    socket.set_tcp_user_timeout(Some(Duration::from_secs(60)))?;
    socket.set_tcp_notsent_lowat(128 * 1024)
}

/// O lado do processo da sessão: entrega a conexão a uma frente nova e atende os pedidos dela até o fim
/// do CredSSP.
pub async fn run(
    backing: &Backing<'_>,
    stream: TcpStream,
    peer: SocketAddr,
) -> anyhow::Result<Outcome> {
    if let Err(e) = tune(&stream) {
        tracing::debug!(%peer, error = %e, "ajuste do socket TCP");
    }
    let (session_end, front_end) =
        std::os::unix::net::UnixStream::pair().context("par de sockets da frente")?;
    rustix::net::sockopt::set_socket_send_buffer_size(&session_end, SESSION_SEND_BUFFER)?;
    let tcp = OwnedFd::from(stream.into_std()?);
    link::send_fd(&session_end, tcp.as_fd()).context("conexão para a frente")?;
    drop(tcp);
    let hello = Hello {
        peer: peer.to_string(),
        owner: backing.owner.to_owned(),
        kerberos: backing.kerberos.is_some(),
        public_key: backing.identity.public_key.clone(),
        algorithm: backing.identity.algorithm(),
        schemes: backing.identity.schemes(),
        certs: backing.identity.certs(),
    };
    // Com o socket recém-criado, o começo cabe inteiro no buffer: a escrita não espera a frente.
    (&session_end).write_all(&ToFront::Hello(hello).encode())?;
    session_end.set_nonblocking(true)?;
    let mut link = UnixStream::from_std(session_end)?;
    // `/proc/self/exe` é o binário que está rodando, mesmo que a atualização já o tenha trocado.
    let mut front = Command::new("/proc/self/exe")
        .arg0("everydesk-rdpd")
        .arg("--front")
        .arg(std::process::id().to_string())
        .env_clear()
        .envs(std::env::var_os(LOG_ENV).map(|level| (LOG_ENV, level)))
        .stdin(Stdio::from(OwnedFd::from(front_end)))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .context("frente de rede")?;

    let mut exchange = Exchange::default();
    match attend(backing, &mut link, &mut exchange).await? {
        Attended::Authenticated(resumed) => Ok(Outcome::Authenticated(Box::new(Handoff {
            link,
            resumed,
            front,
        }))),
        Attended::Ended { claimed } => {
            let _ = tokio::time::timeout(GRACE, front.wait()).await;
            exchange.ending(claimed)
        }
    }
}

/// Como o CredSSP terminou na frente, depois das conferências do processo da sessão.
enum Attended {
    Authenticated(Resumed),
    /// `claimed`: a frente diz que a senha foi recusada.
    Ended {
        claimed: bool,
    },
}

/// Atende os pedidos da frente até o fim do CredSSP. A frente que sai do combinado é recusada: o erro é
/// `Refused`, e quem chama a derruba.
async fn attend(
    backing: &Backing<'_>,
    link: &mut UnixStream,
    exchange: &mut Exchange,
) -> anyhow::Result<Attended> {
    let handshake = tokio::time::Instant::now() + HANDSHAKE_DEADLINE;
    loop {
        let read = link::read_async(link);
        let frame = if exchange.signed {
            read.await?
        } else {
            match tokio::time::timeout_at(handshake, read).await {
                Ok(frame) => frame?,
                Err(_) => return Err(refused("handshake TLS sem progresso no prazo")),
            }
        };
        let Some(frame) = frame else {
            return Err(refused("frente encerrada sem dizer como"));
        };
        let message =
            ToSession::decode(&frame).map_err(|_| refused("mensagem da frente fora do formato"))?;
        let answer = match message {
            ToSession::Sign { scheme, message } => {
                if mem::replace(&mut exchange.signed, true) || !is_handshake_signature(&message) {
                    return Err(refused("assinatura além do handshake"));
                }
                backing.quiet.set(Some(Instant::now()));
                ToFront::Signature(backing.identity.sign(scheme, &message).unwrap_or_default())
            }
            ToSession::Ntlm(request) => {
                if mem::replace(&mut exchange.ntlm, true) {
                    return Err(refused("segunda conferência do NTLM"));
                }
                backing.quiet.set(None);
                let check = backing.verifier.verify(&request);
                ToFront::NtlmKey(backing.verify(exchange, check).await)
            }
            ToSession::Kerberos(token) => {
                let Some(kerberos) = backing.kerberos else {
                    return Err(refused("Kerberos que não foi oferecido"));
                };
                if mem::replace(&mut exchange.kerberos, true) {
                    return Err(refused("segunda conferência do Kerberos"));
                }
                backing.quiet.set(None);
                ToFront::TicketPart(backing.verify(exchange, kerberos.verify(&token)).await)
            }
            ToSession::Authenticated {
                requested_protocol,
                protocol,
                user,
                domain,
                mut password,
            } => {
                // A senha delegada ainda passa pelo PAM; sem conferência, nem isso.
                if !exchange.verified {
                    return Err(refused("CredSSP sem conferência"));
                }
                let protocol = SecurityProtocol::from_bits_retain(protocol);
                let requested_protocol = SecurityProtocol::from_bits_retain(requested_protocol);
                if ![SecurityProtocol::HYBRID, SecurityProtocol::HYBRID_EX].contains(&protocol)
                    || !requested_protocol.contains(protocol)
                {
                    return Err(refused("protocolo que o servidor não oferece"));
                }
                return Ok(Attended::Authenticated(Resumed {
                    requested_protocol,
                    protocol,
                    credentials: Credentials {
                        username: user,
                        password: mem::take(&mut *password),
                        domain,
                    },
                }));
            }
            ToSession::Ended { refused: claimed } => return Ok(Attended::Ended { claimed }),
        };
        link.write_all(&answer.encode()).await?;
    }
}

/// O socket com o processo da sessão, do lado da frente: um pedido e uma resposta por vez. Bloqueante
/// de propósito: a frente atende uma conexão só, e a assinatura da TLS é pedida de dentro do handshake,
/// onde não há `await`.
#[derive(Debug)]
struct Control(Mutex<std::os::unix::net::UnixStream>);

impl Control {
    fn send(&self, message: &ToSession) -> io::Result<()> {
        let mut link = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        link.write_all(&message.encode())
    }

    fn call(&self, request: &ToSession) -> io::Result<ToFront> {
        let mut link = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        link.write_all(&request.encode())?;
        ToFront::decode(&link::read_sync(&mut *link)?)
    }
}

fn unexpected() -> io::Error {
    io::Error::other("resposta do processo da sessão fora de ordem")
}

impl tls::RemoteSigner for Control {
    fn sign(&self, scheme: u16, message: &[u8]) -> Option<Vec<u8>> {
        let request = ToSession::Sign {
            scheme,
            message: message.to_vec(),
        };
        match self.call(&request) {
            Ok(ToFront::Signature(signature)) if !signature.is_empty() => Some(signature),
            _ => None,
        }
    }
}

fn verdict<T>(verdict: Verdict<T>) -> io::Result<Option<T>> {
    match verdict {
        Verdict::Accepted(value) => Ok(Some(value)),
        Verdict::Refused => Ok(None),
        Verdict::Failed(reason) => Err(io::Error::other(reason)),
        Verdict::NotGranted => Err(LogonNotGranted.into()),
    }
}

impl NtlmVerifier for Control {
    fn verify<'a>(&'a self, request: &'a NtlmRequest) -> NtlmVerification<'a> {
        Box::pin(async move {
            match self.call(&ToSession::Ntlm(request.clone()))? {
                ToFront::NtlmKey(answer) => verdict(answer),
                _ => Err(unexpected()),
            }
        })
    }
}

impl KerberosVerifier for Control {
    fn verify<'a>(&'a self, token: &'a [u8]) -> TicketVerification<'a> {
        Box::pin(async move {
            match self.call(&ToSession::Kerberos(token.to_vec()))? {
                ToFront::TicketPart(answer) => verdict(answer),
                _ => Err(unexpected()),
            }
        })
    }
}

/// Recusa no CredSSP: senha errada, conta que não é a do titular ou mensagem que o `sspi` não aceita.
/// Cliente que só fecha a conexão no meio não chega ao `sspi`.
fn refused_by_credssp(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<sspi::Error>().is_some())
}

/// A frente, que o `main` chama com `--front <pid do processo da sessão>`.
pub fn main(session: &str) -> anyhow::Result<()> {
    // Antes de abrir qualquer coisa: acima do 2, tudo é herança do processo da sessão.
    sandbox::close_inherited().context("descritores herdados")?;
    let session: i32 = session.parse().context("pid do processo da sessão")?;
    // Sem o processo da sessão, ninguém confere nem recebe a conexão: a frente vai junto.
    rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;
    if rustix::process::getppid().map(|pid| pid.as_raw_nonzero().get()) != Some(session) {
        bail!("o processo da sessão já saiu");
    }
    // Executada por `/proc/self/exe`, ela se chamaria `exe`; com o nome do servidor, o último recurso
    // do fail-closed do agente também a acha.
    rustix::thread::set_name(c"everydesk-rdpd")?;
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    crate::init_logging();

    let link = std::os::unix::net::UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    let tcp = std::net::TcpStream::from(link::receive_fd(&link).context("conexão do cliente")?);
    let ToFront::Hello(hello) = ToFront::decode(&link::read_sync(&mut &link)?)? else {
        bail!("o processo da sessão não começou pelo Hello");
    };
    // Antes da tranca: o runtime abre um par de sockets para os sinais.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let landlock = sandbox::enter().context("tranca da frente")?;
    let span = tracing::info_span!("frente", peer = %hello.peer);
    span.in_scope(|| tracing::debug!(?landlock, "frente trancada"));
    runtime.block_on(serve(hello, tcp, link).instrument(span))
}

async fn serve(
    hello: Hello,
    tcp: std::net::TcpStream,
    link: std::os::unix::net::UnixStream,
) -> anyhow::Result<()> {
    // O mesmo socket leva o fluxo em claro depois do CredSSP.
    let relay_link = link.try_clone()?;
    let control = Arc::new(Control(Mutex::new(link)));
    tcp.set_nonblocking(true)?;
    let tcp = TcpStream::from_std(tcp)?;
    let acceptor = tls::remote_acceptor(
        hello.certs,
        hello.algorithm,
        &hello.schemes,
        Arc::clone(&control) as Arc<dyn tls::RemoteSigner>,
    )?;
    let kerberos = hello
        .kerberos
        .then_some(control.as_ref() as &dyn KerberosVerifier);
    let result = ironrdp_server::authenticate(
        tcp,
        &acceptor,
        hello.public_key,
        &hello.owner,
        control.as_ref(),
        kerberos,
    )
    .await;
    let refused = match result {
        Ok(Some(authenticated)) => {
            let Resumed {
                requested_protocol,
                protocol,
                mut credentials,
            } = authenticated.resumed;
            control.send(&ToSession::Authenticated {
                requested_protocol: requested_protocol.bits(),
                protocol: protocol.bits(),
                user: mem::take(&mut credentials.username),
                domain: credentials.domain.take(),
                password: Zeroizing::new(mem::take(&mut credentials.password)),
            })?;
            relay_link.set_nonblocking(true)?;
            let mut link = UnixStream::from_std(relay_link)?;
            link.write_all(&authenticated.leftover).await?;
            relay(authenticated.stream, link).await;
            return Ok(());
        }
        Ok(None) => false,
        Err(e) => {
            let refused = refused_by_credssp(&e);
            tracing::warn!(
                error = format!("{e:#}"),
                refused,
                "conexão encerrada antes da sessão"
            );
            refused
        }
    };
    control.send(&ToSession::Ended { refused })?;
    Ok(())
}

/// Depois do CredSSP a frente só repassa. O fim de um lado fecha o outro; quando a sessão termina, a
/// frente manda o `close_notify` e espera o cliente fechar: fechar com dados dele por ler manda RST, e o
/// RST apaga do lado dele o motivo da queda.
async fn relay(tls: impl AsyncRead + AsyncWrite, link: UnixStream) {
    let (from_client, to_client) = tokio::io::split(tls);
    let (from_session, to_session) = link.into_split();
    let upstream = pump(from_client, to_session);
    let downstream = pump(from_session, to_client);
    tokio::pin!(upstream, downstream);
    tokio::select! {
        () = &mut upstream => downstream.await,
        () = &mut downstream => {
            let _ = tokio::time::timeout(LINGER, upstream).await;
        }
    }
}

/// Esvazia a cada bloco: na TLS, o que foi escrito pode ficar no `rustls` até o `flush`, e o quadro
/// esperaria o próximo.
async fn pump(mut from: impl AsyncRead + Unpin, mut to: impl AsyncWrite + Unpin) {
    let mut chunk = vec![0; RELAY_CHUNK];
    while let Ok(read @ 1..) = from.read(&mut chunk).await {
        if to.write_all(&chunk[..read]).await.is_err() || to.flush().await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    /// O NTLMv2 do MS-NLMP 4.2.4 (usuário "User", domínio "Domain", senha "Password"), o mesmo do teste do
    /// `everydesk-pam-client`.
    const HASH: &str = "a4f49c406510bdcab6824ee7c30fd852";
    const CHALLENGE: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    const SESSION_KEY: [u8; 16] = [
        0x8d, 0xe4, 0x0c, 0xca, 0xdb, 0xc1, 0x4a, 0x82, 0xf1, 0x5c, 0xb0, 0xad, 0x0d, 0xe9, 0x5c,
        0xa3,
    ];

    fn utf16le(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn ntlm(right: bool) -> ToSession {
        let mut nt_response = vec![
            0x68, 0xcd, 0x0a, 0xb8, 0x51, 0xe5, 0x1c, 0x96, 0xaa, 0xbc, 0x92, 0x7b, 0xeb, 0xef,
            0x6a, 0x1c,
        ];
        nt_response.extend([0x01, 0x01, 0, 0, 0, 0, 0, 0]);
        nt_response.extend([0; 8]);
        nt_response.extend([0xaa; 8]);
        nt_response.extend([0; 4]);
        nt_response.extend([0x02, 0x00, 0x0c, 0x00]);
        nt_response.extend(utf16le("Domain"));
        nt_response.extend([0x01, 0x00, 0x0c, 0x00]);
        nt_response.extend(utf16le("Server"));
        nt_response.extend([0; 8]);
        if !right {
            nt_response[0] ^= 1;
        }
        ToSession::Ntlm(NtlmRequest {
            user: "User".to_owned(),
            domain: "Domain".to_owned(),
            server_challenge: CHALLENGE,
            nt_response,
        })
    }

    fn authenticated(requested: SecurityProtocol, protocol: SecurityProtocol) -> ToSession {
        ToSession::Authenticated {
            requested_protocol: requested.bits(),
            protocol: protocol.bits(),
            user: "User".to_owned(),
            domain: Some("Domain".to_owned()),
            password: Zeroizing::new("Password".to_owned()),
        }
    }

    fn hybrid() -> ToSession {
        let offered = SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX;
        authenticated(offered, SecurityProtocol::HYBRID_EX)
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        identity: Identity,
        verifier: Verifier,
        kerberos: TicketVerifier,
        limit: RefCell<FailureLimit>,
        turn: tokio::sync::Mutex<()>,
        quiet: Cell<Option<Instant>>,
    }

    const ORIGIN: &str = "10.0.0.7";

    fn origin() -> Origin {
        Origin::of(ORIGIN.parse().unwrap())
    }

    /// O CertificateVerify do TLS 1.3 com o hash SHA-256 do transcript.
    fn certificate_verify() -> Vec<u8> {
        let mut message = vec![0x20; 64];
        message.extend(b"TLS 1.3, server CertificateVerify\0");
        message.extend([0xab; 32]);
        message
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let (cert, key, _) = tls::tests::write_pair(dir.path(), 0o600);
            let hash = dir.path().join("hash");
            fs::write(&hash, HASH).unwrap();
            fs::set_permissions(&hash, fs::Permissions::from_mode(0o600)).unwrap();
            Self {
                identity: Identity::load(&cert, &key).unwrap(),
                verifier: Verifier::File(hash),
                // Keytab que não existe: a conferência falha, sem recusa nem aceite.
                kerberos: TicketVerifier::File {
                    keytab: dir.path().join("sem-keytab"),
                    owner: "User".to_owned(),
                },
                _dir: dir,
                limit: RefCell::default(),
                turn: tokio::sync::Mutex::new(()),
                quiet: Cell::default(),
            }
        }

        fn backing(&self, kerberos: bool) -> Backing<'_> {
            Backing {
                identity: &self.identity,
                owner: "User",
                verifier: &self.verifier,
                kerberos: kerberos.then_some(&self.kerberos),
                limit: &self.limit,
                turn: &self.turn,
                origin: origin(),
                quiet: &self.quiet,
            }
        }

        fn sign(&self, message: Vec<u8>) -> ToSession {
            ToSession::Sign {
                scheme: self.identity.schemes()[0],
                message,
            }
        }
    }

    /// Uma frente de mentira manda `messages`, esperando a resposta dos pedidos, enquanto o processo da
    /// sessão a atende. Ela some quando acabam as mensagens; ele, quando decide.
    async fn talk(
        backing: &Backing<'_>,
        messages: Vec<ToSession>,
    ) -> (anyhow::Result<Attended>, Vec<ToFront>, Exchange) {
        let (session, mut front) = UnixStream::pair().unwrap();
        let front = async move {
            let mut answers = Vec::new();
            for message in messages {
                let asks = matches!(
                    message,
                    ToSession::Sign { .. } | ToSession::Ntlm(_) | ToSession::Kerberos(_)
                );
                if front.write_all(&message.encode()).await.is_err() {
                    break;
                }
                if asks {
                    let Ok(Some(frame)) = link::read_async(&mut front).await else {
                        break;
                    };
                    answers.push(ToFront::decode(&frame).unwrap());
                }
            }
            answers
        };
        let session = async move {
            let mut session = session;
            let mut exchange = Exchange::default();
            let result = attend(backing, &mut session, &mut exchange).await;
            (result, exchange)
        };
        let ((result, exchange), answers) = tokio::join!(session, front);
        (result, answers, exchange)
    }

    fn is_refused(result: &anyhow::Result<Attended>) -> bool {
        result.as_ref().is_err_and(|e| e.is::<Refused>())
    }

    #[tokio::test]
    async fn honest_front_hands_over_after_one_verification() {
        let fixture = Fixture::new();
        let messages = vec![fixture.sign(certificate_verify()), ntlm(true), hybrid()];
        let (result, answers, _) = talk(&fixture.backing(false), messages).await;

        assert!(matches!(&answers[0], ToFront::Signature(signature) if !signature.is_empty()));
        assert!(
            matches!(&answers[1], ToFront::NtlmKey(Verdict::Accepted(key)) if *key == SESSION_KEY)
        );
        let Ok(Attended::Authenticated(resumed)) = result else {
            panic!("a frente honesta entrega a conexão: {:?}", result.err());
        };
        assert_eq!(resumed.protocol, SecurityProtocol::HYBRID_EX);
        assert_eq!(resumed.credentials.username, "User");
        assert_eq!(resumed.credentials.domain.as_deref(), Some("Domain"));
        assert_eq!(resumed.credentials.password, "Password");
    }

    #[tokio::test]
    async fn front_must_verify_before_handing_over() {
        let fixture = Fixture::new();
        let (result, _, _) = talk(&fixture.backing(false), vec![hybrid()]).await;
        assert!(is_refused(&result));

        let (result, answers, _) = talk(&fixture.backing(false), vec![ntlm(false), hybrid()]).await;
        assert!(matches!(answers[..], [ToFront::NtlmKey(Verdict::Refused)]));
        assert!(is_refused(&result));

        let token = ToSession::Kerberos(b"AP-REQ".to_vec());
        let (result, answers, _) = talk(&fixture.backing(true), vec![token, hybrid()]).await;
        assert!(matches!(
            answers[..],
            [ToFront::TicketPart(Verdict::Failed(_))]
        ));
        assert!(is_refused(&result));
    }

    /// A conta que não entra pelo NLA chega à frente como tal, para o cliente saber o que falta, e não
    /// conta como senha errada.
    #[test]
    fn account_not_granted_crosses_the_link_without_counting() {
        let mut exchange = Exchange::default();
        let answer = exchange.verdict::<[u8; 16]>(Err(LogonNotGranted.into()));
        assert!(matches!(answer, Verdict::NotGranted));
        assert!(!exchange.refused && !exchange.verified);
        assert!(matches!(verdict(answer), Err(e) if LogonNotGranted::is(&e)));
        let other = exchange.verdict::<[u8; 16]>(Err(io::Error::other("agente fora do ar")));
        assert!(matches!(verdict(other), Err(e) if !LogonNotGranted::is(&e)));
    }

    /// Uma conferência por conexão: frente tomada não testa senhas além do que o limite de falhas conta.
    #[tokio::test]
    async fn front_gets_one_of_each_per_connection() {
        let fixture = Fixture::new();
        let sign = || fixture.sign(certificate_verify());
        let kerberos = || ToSession::Kerberos(b"AP-REQ".to_vec());
        let cases = [
            (false, vec![sign(), sign()], 1),
            (
                false,
                vec![fixture.sign(b"um certificado qualquer".to_vec())],
                0,
            ),
            (false, vec![ntlm(false), ntlm(true)], 1),
            (false, vec![kerberos()], 0),
            (true, vec![kerberos(), kerberos()], 1),
        ];
        for (offered, messages, answered) in cases {
            let (result, answers, _) = talk(&fixture.backing(offered), messages).await;
            assert!(is_refused(&result));
            assert_eq!(answers.len(), answered);
        }
    }

    /// A recusa vista pelo processo da sessão conta uma vez, na hora; a que a frente diz, e a TLS concluída
    /// sem tentar senha, contam no fim. Só sai sem contar quem nem chegou ao handshake.
    #[tokio::test]
    async fn front_cannot_hide_a_refused_password() {
        let fixture = Fixture::new();
        let ended = |refused| ToSession::Ended { refused };
        let sign = || fixture.sign(certificate_verify());
        let cases = [
            (vec![ntlm(false), ended(false)], Some(true)),
            (vec![ended(true)], Some(false)),
            (vec![sign(), ended(false)], Some(false)),
            (vec![ended(false)], None),
        ];
        for (messages, counted) in cases {
            let (result, _, exchange) = talk(&fixture.backing(false), messages).await;
            let Ok(Attended::Ended { claimed }) = result else {
                panic!("a frente terminou pelo Ended");
            };
            let ending = exchange.ending(claimed);
            let refusal = ending
                .as_ref()
                .err()
                .and_then(|e| e.downcast_ref::<Refused>());
            assert_eq!(refusal.map(|r| r.counted), counted);
        }
    }

    /// Conexões simultâneas da mesma origem: a que confere depois da quarta falha já vê a espera e é recusada
    /// sem chegar ao verificador, mesmo com a senha certa.
    #[tokio::test]
    async fn origin_on_hold_is_refused_without_verification() {
        let fixture = Fixture::new();
        for _ in 0..4 {
            let (_, answers, exchange) = talk(&fixture.backing(false), vec![ntlm(false)]).await;
            assert!(matches!(answers[..], [ToFront::NtlmKey(Verdict::Refused)]));
            assert!(exchange.counted);
        }
        assert!(
            fixture
                .limit
                .borrow()
                .blocked(origin(), Instant::now())
                .is_some()
        );
        let (_, answers, _) = talk(&fixture.backing(false), vec![ntlm(true)]).await;
        assert!(matches!(answers[..], [ToFront::NtlmKey(Verdict::Refused)]));
        fixture.limit.borrow_mut().succeeded(origin());
        let (_, answers, _) = talk(&fixture.backing(false), vec![ntlm(true)]).await;
        assert!(matches!(
            answers[..],
            [ToFront::NtlmKey(Verdict::Accepted(_))]
        ));
    }

    /// A espera depois da assinatura fica marcada na vaga (`limit::Pending`) até a conferência.
    #[tokio::test]
    async fn quiet_after_the_signature_is_marked_until_the_verification() {
        let fixture = Fixture::new();
        let sign = || fixture.sign(certificate_verify());
        let (_, answers, _) = talk(&fixture.backing(false), vec![sign()]).await;
        assert!(matches!(answers[..], [ToFront::Signature(_)]));
        assert!(fixture.quiet.get().is_some());
        let (_, answers, _) = talk(&fixture.backing(false), vec![sign(), ntlm(true)]).await;
        assert!(matches!(answers[1], ToFront::NtlmKey(Verdict::Accepted(_))));
        assert!(fixture.quiet.get().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn silent_front_is_cut_at_the_handshake_deadline() {
        let fixture = Fixture::new();
        let (mut session, _front) = UnixStream::pair().unwrap();
        let started = tokio::time::Instant::now();
        let result = attend(
            &fixture.backing(false),
            &mut session,
            &mut Exchange::default(),
        )
        .await;
        assert!(is_refused(&result));
        let waited = started.elapsed();
        assert!(waited >= HANDSHAKE_DEADLINE && waited < HANDSHAKE_DEADLINE * 2);
    }

    #[test]
    fn only_handshake_shapes_are_signed() {
        let randoms = [0x5a; 64];
        let tls12 = |params: &[u8]| [&randoms[..], params].concat();
        let mut p256 = vec![0x03, 0x00, 0x17, 65, 0x04];
        p256.extend([1; 64]);
        let mut x25519 = vec![0x03, 0x00, 0x1d, 32];
        x25519.extend([2; 32]);
        let mut sha384 = certificate_verify();
        sha384.extend([0xab; 16]);
        for good in [certificate_verify(), sha384, tls12(&x25519), tls12(&p256)] {
            assert!(is_handshake_signature(&good));
        }
        let mut short = certificate_verify();
        short.pop();
        let mut long_point = tls12(&x25519);
        long_point.push(0);
        for bad in [
            short,
            long_point,
            b"um certificado qualquer".to_vec(),
            vec![0x20; 200],
        ] {
            assert!(!is_handshake_signature(&bad));
        }
    }

    #[tokio::test]
    async fn handover_needs_a_protocol_the_server_offers() {
        let fixture = Fixture::new();
        let both = SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX;
        for (requested, protocol) in [
            (SecurityProtocol::SSL, SecurityProtocol::SSL),
            (SecurityProtocol::HYBRID, SecurityProtocol::HYBRID_EX),
            (both, both),
        ] {
            let messages = vec![ntlm(true), authenticated(requested, protocol)];
            let (result, _, _) = talk(&fixture.backing(false), messages).await;
            assert!(is_refused(&result));
        }
    }

    #[tokio::test]
    async fn vanished_or_garbled_front_is_refused() {
        let fixture = Fixture::new();
        let (result, _, _) = talk(&fixture.backing(false), Vec::new()).await;
        assert!(is_refused(&result));

        let (mut session, mut front) = UnixStream::pair().unwrap();
        front.write_all(&[0, 0, 0, 1, 0xff]).await.unwrap();
        let mut exchange = Exchange::default();
        assert!(is_refused(
            &attend(&fixture.backing(false), &mut session, &mut exchange).await
        ));
    }
}
