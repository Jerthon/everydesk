//! Ligação com o agentd pelo barramento de sistema (SPEC §6.18). O servidor conta quem conectou,
//! quem autenticou e quem saiu; o agente correlaciona com o TCP que ele mesmo observa e pode mandar
//! derrubar uma conexão sem parar o servidor. O barramento informa ao agente o UID de quem chama,
//! então o servidor não diz qual conta autenticou: só pode ser a do titular.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use futures_util::StreamExt as _;
use ironrdp_pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode};
use tokio::sync::mpsc;

use crate::clipboard::Directions;
use crate::config::Mode;

#[zbus::proxy(
    interface = "org.everydesk.Agent1",
    default_service = "org.everydesk.Agent1",
    default_path = "/org/everydesk/Agent1"
)]
pub trait Agent1 {
    /// Confere a resposta NTLMv2 com o hash do titular, que não sai do agente, e devolve a
    /// SessionBaseKey. Resposta que não confere: `AuthFailed`; conta que não entra pelo NLA:
    /// `org.everydesk.Agent1.Error.LogonNotGranted`.
    fn ntlm_verify(
        &self,
        user: &str,
        domain: &str,
        server_challenge: &[u8],
        nt_response: &[u8],
    ) -> zbus::fdo::Result<Vec<u8>>;

    /// Confere o ticket Kerberos do cliente (o AP-REQ no envelope do GSS-API) com a keytab do
    /// `TERMSRV`, que não sai do agente, e devolve a parte cifrada do ticket decifrada. Ticket que não
    /// vale ou de outra conta: `AuthFailed`.
    fn kerberos_verify(&self, token: &[u8]) -> zbus::fdo::Result<Vec<u8>>;

    /// O que a política libera a uma conexão nova: chaves `clipboard_client_to_host`,
    /// `clipboard_host_to_client`, `audio_out`, `microphone_in` e `camera_in`.
    fn rdpd_channels(&self) -> zbus::Result<HashMap<String, bool>>;

    /// `kind`: `listening`, `connected`, `authenticated:<MODO>` (o modo que o servidor deu à conexão) ou
    /// `disconnected`; `remote` é `IP:porta`.
    fn rdpd_event(&self, kind: &str, remote: &str) -> zbus::Result<()>;

    /// Unicast do agente: derrubar a conexão de `remote`, ou todas com `remote` vazio.
    #[zbus(signal)]
    fn rdpd_terminate(&self, remote: &str, reason: &str) -> zbus::Result<()>;

    /// Unicast do agente: a conexão de `remote` foi autorizada no modo privado.
    #[zbus(signal)]
    fn rdpd_handoff(&self, remote: &str) -> zbus::Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Listening,
    Connected(SocketAddr),
    Authenticated(SocketAddr, Mode),
    Disconnected(SocketAddr),
}

impl Event {
    fn wire(self) -> (String, String) {
        match self {
            Self::Listening => ("listening".to_owned(), String::new()),
            Self::Connected(peer) => ("connected".to_owned(), peer.to_string()),
            Self::Authenticated(peer, mode) => {
                (format!("authenticated:{}", mode.wire()), peer.to_string())
            }
            Self::Disconnected(peer) => ("disconnected".to_owned(), peer.to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Termination {
    /// `None` derruba todas as conexões.
    pub remote: Option<SocketAddr>,
    pub reason: ErrorInfo,
}

/// Pedidos do agente ao servidor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Terminate(Termination),
    /// Conexão autorizada no modo privado: pode tirar a sessão da tela física.
    Handoff(SocketAddr),
}

fn peer(text: &str) -> Option<SocketAddr> {
    let addr: SocketAddr = text.parse().ok()?;
    Some(SocketAddr::new(addr.ip().to_canonical(), addr.port()))
}

/// O motivo vai ao cliente, que não reconecta sozinho quando o servidor explica a queda.
pub fn termination(remote: &str, reason: &str) -> Option<Termination> {
    let remote = match remote {
        "" => None,
        text => Some(peer(text)?),
    };
    let code = match reason {
        "denied" => ProtocolIndependentCode::ServerDeniedConnection,
        // A pessoa diante do computador retomou a sessão.
        "reclaim" => ProtocolIndependentCode::RpcInitiatedDisconnectByuser,
        "replaced" => ProtocolIndependentCode::DisconnectedByOtherconnection,
        _ => ProtocolIndependentCode::RpcInitiatedDisconnect,
    };
    Some(Termination {
        remote,
        reason: ErrorInfo::ProtocolIndependentCode(code),
    })
}

/// O que a política libera a uma conexão (SPEC §6.18, T-189).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Channels {
    pub clipboard: Directions,
    pub audio_out: bool,
    pub microphone_in: bool,
    pub camera_in: bool,
}

impl Channels {
    /// Modo de teste com o hash em arquivo: sem agente, tudo liberado.
    pub const ALL: Self = Self {
        clipboard: Directions {
            client_to_host: true,
            host_to_client: true,
        },
        audio_out: true,
        microphone_in: true,
        camera_in: true,
    };

    /// Chave que faltar vale como proibida.
    fn from_reply(reply: &HashMap<String, bool>) -> Self {
        let allowed = |name: &str| reply.get(name).copied().unwrap_or(false);
        Self {
            clipboard: Directions {
                client_to_host: allowed("clipboard_client_to_host"),
                host_to_client: allowed("clipboard_host_to_client"),
            },
            audio_out: allowed("audio_out"),
            microphone_in: allowed("microphone_in"),
            camera_in: allowed("camera_in"),
        }
    }
}

/// A cada conexão, antes do handshake: política nova vale na conexão seguinte. Sem resposta, tudo
/// desligado, porque canal só abre com a política dizendo sim.
pub async fn channels() -> Channels {
    let reply = tokio::time::timeout(CALL_TIMEOUT, async {
        let bus = zbus::Connection::system().await?;
        Agent1Proxy::new(&bus).await?.rdpd_channels().await
    })
    .await;
    let error = match reply {
        Ok(Ok(reply)) => return Channels::from_reply(&reply),
        Ok(Err(e)) => e.to_string(),
        Err(_) => "sem resposta no prazo".to_owned(),
    };
    tracing::warn!(
        error,
        "política dos canais indisponível: área de transferência, som e microfone desligados"
    );
    Channels::from_reply(&HashMap::new())
}

/// Os eventos seguem na ordem, numa tarefa própria: agente lento não segura conexão nenhuma.
#[derive(Debug, Clone)]
pub struct AgentLink {
    events: mpsc::Sender<Event>,
}

impl AgentLink {
    /// Com o agente parado, a fila não cresce sem fim; cheia, o evento se perde, e o agente segue com o
    /// TCP que ele mesmo observa.
    pub fn report(&self, event: Event) {
        if self.events.try_send(event).is_err() {
            tracing::debug!(?event, "fila de eventos do agente cheia; evento perdido");
        }
    }
}

const RETRY: Duration = Duration::from_secs(5);
const CALL_TIMEOUT: Duration = Duration::from_secs(2);
const EVENT_QUEUE: usize = 1024;
const AGENT: &str = "org.everydesk.Agent1";
const AGENT_PATH: &str = "/org/everydesk/Agent1";

/// Liga ao agente numa tarefa local; os pedidos dele chegam pelo receptor.
pub fn spawn() -> (AgentLink, mpsc::UnboundedReceiver<Request>) {
    let (events, queue) = mpsc::channel(EVENT_QUEUE);
    let (requests, terminations) = mpsc::unbounded_channel();
    tokio::task::spawn_local(run(queue, requests));
    (AgentLink { events }, terminations)
}

async fn run(mut queue: mpsc::Receiver<Event>, requests: mpsc::UnboundedSender<Request>) {
    loop {
        match session(&mut queue, &requests).await {
            Ok(()) => return,
            Err(e) => {
                tracing::warn!(error = %e, "sem ligação com o agente; nova tentativa");
                tokio::time::sleep(RETRY).await;
            }
        }
    }
}

/// `Ok` quando a fila fecha, isto é, quando o servidor encerra.
async fn session(
    queue: &mut mpsc::Receiver<Event>,
    requests: &mpsc::UnboundedSender<Request>,
) -> zbus::Result<()> {
    let bus = zbus::Connection::system().await?;
    let agent = Agent1Proxy::new(&bus).await?;
    let dbus = zbus::fdo::DBusProxy::new(&bus).await?;
    // Os sinais do agente sem o filtro do proxy: o zbus aceita como troca de dono um `NameOwnerChanged`
    // mandado por qualquer conexão, e o barramento de sistema deixa qualquer usuário mandar sinal a
    // qualquer outro. Outro usuário passaria por dono, mandaria encerrar ou liberar conexões e calaria o
    // agente de verdade. O remetente de cada sinal se confere no próprio barramento.
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface(AGENT)
        .path(AGENT_PATH)
        .build()?;
    let mut signals = zbus::MessageStream::for_match_rule(rule, &bus, None).await?;
    let mut owners = agent.inner().receive_owner_changed().await?;
    send(&agent, Event::Listening).await;
    loop {
        tokio::select! {
            event = queue.recv() => match event {
                Some(event) => send(&agent, event).await,
                None => return Ok(()),
            },
            Some(message) = signals.next() => {
                let Ok(message) = message else { continue };
                if !from_agent(&dbus, &message).await {
                    // Em `debug`: quem forja sinais encheria o journal.
                    tracing::debug!(sender = ?message.header().sender(), "sinal do agente vindo de outra conexão; ignorado");
                    continue;
                }
                if let Some(signal) = RdpdTerminate::from_message(message.clone()) {
                    let Ok(args) = signal.args() else { continue };
                    match termination(args.remote, args.reason) {
                        Some(request) => {
                            let _ = requests.send(Request::Terminate(request));
                        }
                        None => tracing::warn!(remote = args.remote, "pedido de encerramento com endereço inválido"),
                    }
                } else if let Some(signal) = RdpdHandoff::from_message(message) {
                    let Ok(args) = signal.args() else { continue };
                    match peer(args.remote) {
                        Some(remote) => {
                            let _ = requests.send(Request::Handoff(remote));
                        }
                        None => tracing::warn!(remote = args.remote, "autorização do modo privado com endereço inválido"),
                    }
                }
            }
            Some(owner) = owners.next() => {
                // Agente reiniciado: ele não sabe mais a quem pedir o encerramento.
                if owner.is_some() {
                    send(&agent, Event::Listening).await;
                }
            }
        }
    }
}

/// O remetente é o dono atual de `org.everydesk.Agent1`, pelo barramento, que só o agente pode ser.
async fn from_agent(dbus: &zbus::fdo::DBusProxy<'_>, message: &zbus::Message) -> bool {
    let Ok(name) = zbus::names::BusName::try_from(AGENT) else {
        return false;
    };
    let header = message.header();
    let Some(sender) = header.sender() else {
        return false;
    };
    match tokio::time::timeout(CALL_TIMEOUT, dbus.get_name_owner(name)).await {
        Ok(Ok(owner)) => owner.as_str() == sender.as_str(),
        _ => false,
    }
}

async fn send(agent: &Agent1Proxy<'_>, event: Event) {
    let (kind, remote) = event.wire();
    let kind = kind.as_str();
    match tokio::time::timeout(CALL_TIMEOUT, agent.rdpd_event(kind, &remote)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::debug!(kind, error = %e, "agente recusou o evento"),
        Err(_) => tracing::debug!(kind, "agente não respondeu ao evento"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channels_missing_from_the_reply_stay_off() {
        let reply = HashMap::from([
            ("clipboard_host_to_client".to_owned(), true),
            ("audio_out".to_owned(), true),
            ("microphone_in".to_owned(), false),
            ("camera_in".to_owned(), true),
        ]);
        assert_eq!(
            Channels::from_reply(&reply),
            Channels {
                clipboard: Directions {
                    client_to_host: false,
                    host_to_client: true,
                },
                audio_out: true,
                microphone_in: false,
                camera_in: true,
            }
        );
    }

    #[test]
    fn terminations_carry_a_reason_the_client_understands() {
        let one = termination("10.0.0.2:50000", "reclaim").unwrap();
        assert_eq!(one.remote, Some("10.0.0.2:50000".parse().unwrap()));
        assert_eq!(
            one.reason,
            ErrorInfo::ProtocolIndependentCode(
                ProtocolIndependentCode::RpcInitiatedDisconnectByuser
            )
        );
        let all = termination("", "fail_closed").unwrap();
        assert_eq!(all.remote, None);
        assert_eq!(
            all.reason,
            ErrorInfo::ProtocolIndependentCode(ProtocolIndependentCode::RpcInitiatedDisconnect)
        );
        assert_eq!(
            termination("", "denied").unwrap().reason,
            ErrorInfo::ProtocolIndependentCode(ProtocolIndependentCode::ServerDeniedConnection)
        );
        // Outra conexão do titular assumiu a sessão pela decisão do agente.
        assert_eq!(
            termination("[::ffff:10.0.0.2]:50000", "replaced").unwrap(),
            Termination {
                remote: Some("10.0.0.2:50000".parse().unwrap()),
                reason: ErrorInfo::ProtocolIndependentCode(
                    ProtocolIndependentCode::DisconnectedByOtherconnection
                ),
            }
        );
        assert_eq!(termination("10.0.0.2", "denied"), None);
    }

    #[test]
    fn events_on_the_wire() {
        let peer: SocketAddr = "[2001:db8::1]:3390".parse().unwrap();
        assert_eq!(
            Event::Listening.wire(),
            ("listening".to_owned(), String::new())
        );
        assert_eq!(
            Event::Authenticated(peer, Mode::Shared).wire(),
            (
                "authenticated:SHARED_ASSISTANCE".to_owned(),
                "[2001:db8::1]:3390".to_owned()
            )
        );
    }
}
