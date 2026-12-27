//! Adaptador do servidor próprio (`everydesk-rdpd`, ADR-027, SPEC §6.18). O servidor roda na sessão do
//! titular, na unit de usuário `app-org.everydesk.Rdpd.service`, que o agente de sessão configura e
//! controla (`user`) e que escuta nas portas de todos os endpoints da conta, cada uma com o seu modo
//! (T-198). Cada conexão chega ao agente de sistema pelos eventos do próprio servidor
//! (transporte com IP, autenticação, saída), juntos com o que o `/proc/net/tcp` mostra; derrubar o remoto
//! é derrubar só aquela conexão, sem parar o servidor.

pub mod user;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use everydesk_core::backend::{
    BackendError, BackendEvent, BackendEventStream, BackendProbe, ProvisionMaterial, SessionBackend,
};
pub use everydesk_core::backend::{UserSessionBridge, Zeroizing};
use everydesk_core::capability::CapabilityStatus;
use everydesk_core::endpoint::{BindAddress, EndpointSpec};
use everydesk_core::fsm::{TerminateReason, TransportId};
use everydesk_core::mode::{BackendId, CurtainMechanism, Feature, SessionMode, ShareMode};
use everydesk_core::reason::ReasonCode;
use everydesk_probe::net;
use everydesk_probe::sysinfo::pids_named;
use everydesk_probe::transport::{canonical, transport_id};
use futures_util::StreamExt as _;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;

pub const USER_UNIT: &str = "app-org.everydesk.Rdpd.service";
/// `comm` do processo: o fail-closed só derruba ele, nunca aplicativos do titular.
pub const SERVER_BINARY: &str = "everydesk-rdpd";
const INSTALLED_BINARY: &str = "usr/libexec/everydesk/everydesk-rdpd";

const BRIDGE_TIMEOUT: Duration = Duration::from_secs(5);
/// Certificado novo, pré-autorização do portal e talvez o reinício do servidor.
const PROVISION_TIMEOUT: Duration = Duration::from_secs(10);
const PROBE_INTERVAL: Duration = Duration::from_millis(250);
/// O servidor dá 3 s à conexão avisada antes de cortá-la; passado isto, ela é derrubada com ele.
const TERMINATE_DEADLINE: Duration = Duration::from_secs(6);

const KWIN: &str = "usr/bin/kwin_wayland";

/// Plasma Login e SDDM trocam o seat0 pelo `SwitchToGreeter`; com o GDM, o servidor troca como o
/// "Trocar usuário". O modo privado só funciona na sessão do KDE, então com o GDM exige o KWin.
fn seat_switch(root: &Path) -> bool {
    everydesk_probe::display_manager_switches_seat(root)
        || (everydesk_probe::display_manager_name(root).as_deref() == Some("gdm")
            && root.join(KWIN).exists())
}

/// No privado, o servidor tira a sessão da tela física e o remoto a vê num monitor virtual do portal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdpdMode {
    #[default]
    Shared,
    Private,
}

impl RdpdMode {
    /// Valor de `--mode` do servidor.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::Private => "private",
        }
    }
}

/// Porta, endereço e modo de um endpoint na unit da conta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpdListener {
    pub port: u16,
    /// `None`: todas as interfaces, IPv4 e IPv6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    /// O de quem não pede modo.
    #[serde(default)]
    pub mode: RdpdMode,
    /// O outro modo também vale, para o cliente que o pede (T-255). O agente de sessão de antes ignora o
    /// campo e serve só `mode`, que é o privado quando o endpoint oferece os dois.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub both: bool,
}

/// Comandos do agente de sistema para o agente de sessão. As tags não colidem com as do KRdp nem com as
/// do GRD, então o agente de sessão distingue os três pelo próprio JSON. Nenhum leva segredo: o NLA
/// de cada conexão é conferido pelo agente de sistema, com o hash NT que fica com ele.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum RdpdCommand {
    /// Endpoints habilitados da conta, certificado no $HOME do titular e pré-autorização do portal.
    /// Devolve a impressão do certificado.
    RdpdProvision {
        port: u16,
        /// `None`: todas as interfaces, IPv4 e IPv6.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<IpAddr>,
        #[serde(default)]
        mode: RdpdMode,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        both: bool,
        /// Os outros endpoints habilitados da conta: a unit escuta nas portas de todos (T-198). O agente
        /// de sessão de antes ignora o campo e escuta só na primeira.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        others: Vec<RdpdListener>,
    },
    RdpdStart,
    RdpdStop,
    /// Último endpoint do titular removido: servidor parado e certificado, configuração e
    /// pré-autorização apagados. Sem nada disso, não faz nada, o que deixa repetir o comando.
    RdpdRemove,
}

impl RdpdCommand {
    fn provision(first: RdpdListener, others: Vec<RdpdListener>) -> Self {
        Self::RdpdProvision {
            port: first.port,
            address: first.address,
            mode: first.mode,
            both: first.both,
            others,
        }
    }
}

pub async fn send_command(
    bridge: &dyn UserSessionBridge,
    uid: u32,
    command: &RdpdCommand,
    timeout: Duration,
) -> Result<String, BackendError> {
    let json = Zeroizing::new(
        serde_json::to_string(command).map_err(|e| BackendError::Other(e.to_string()))?,
    );
    bridge.send_raw(uid, json, timeout).await
}

/// Pedido de queda ao servidor do titular: sinal unicast `RdpdTerminate` ao nome que o servidor usou
/// nos eventos. Implementado pelo agentd, dono da conexão com o barramento.
#[async_trait]
pub trait RdpdSignals: Send + Sync + std::fmt::Debug {
    /// `remote` `None` derruba todas as conexões; `reason` é `denied`, `reclaim`, `fail_closed`,
    /// `session_gone` ou `replaced`.
    async fn terminate(
        &self,
        server: &str,
        remote: Option<SocketAddr>,
        reason: &str,
    ) -> Result<(), BackendError>;

    /// Conexão de `remote` autorizada no modo privado: sinal unicast `RdpdHandoff`, e o servidor tira a
    /// sessão da tela física antes do primeiro quadro.
    async fn handoff(&self, server: &str, remote: SocketAddr) -> Result<(), BackendError>;
}

/// O que o servidor relata pelo método `RdpdEvent(kind, remote)` do agente; `remote` é `IP:porta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdpdEvent {
    /// Servidor no ar, ou agente reiniciado: o agente passa a saber a quem pedir quedas.
    Listening,
    Connected(SocketAddr),
    /// `authenticated:<MODO>` diz o modo que o servidor deu à conexão (T-255); o servidor de antes manda
    /// só `authenticated`, e vale o modo padrão do endpoint.
    Authenticated(SocketAddr, Option<SessionMode>),
    Disconnected(SocketAddr),
}

impl RdpdEvent {
    pub fn parse(kind: &str, remote: &str) -> Result<Self, String> {
        if kind == "listening" {
            return Ok(Self::Listening);
        }
        let remote = remote
            .parse()
            .map(canonical)
            .map_err(|_| "endereço remoto inválido".to_owned())?;
        if let Some(mode) = kind.strip_prefix("authenticated:") {
            let mode = mode
                .parse::<SessionMode>()
                .ok()
                .filter(|m| m.is_endpoint_mode())
                .ok_or_else(|| "modo desconhecido".to_owned())?;
            return Ok(Self::Authenticated(remote, Some(mode)));
        }
        match kind {
            "connected" => Ok(Self::Connected(remote)),
            "authenticated" => Ok(Self::Authenticated(remote, None)),
            "disconnected" => Ok(Self::Disconnected(remote)),
            _ => Err("evento desconhecido".to_owned()),
        }
    }
}

#[derive(Debug, Clone)]
struct Report {
    port: u16,
    event: RdpdEvent,
    /// Conta do titular; só a autenticação a usa.
    user: String,
}

/// Quedas relatadas que a fusão lembra, para a leitura atrasada do `/proc` não reabrir a conexão.
const CLOSED_MEMORY: usize = 64;

/// Junta o que o servidor relata com o que o `/proc/net/tcp` mostra: cada transporte sobe e desce uma
/// vez, e a autenticação nunca chega antes do transporte, mesmo quando a leitura do `/proc` atrasa.
#[derive(Debug, Default)]
struct Merger {
    up: HashSet<TransportId>,
    closed: VecDeque<TransportId>,
}

impl Merger {
    fn probe(&mut self, event: BackendEvent) -> Option<BackendEvent> {
        match &event {
            BackendEvent::TransportUp { transport, .. } => (!self.closed.contains(transport)
                && self.up.insert(transport.clone()))
            .then_some(event),
            BackendEvent::TransportDown { transport } => self.up.remove(transport).then_some(event),
            _ => Some(event),
        }
    }

    fn report(&mut self, report: &Report) -> Vec<BackendEvent> {
        let port = report.port;
        match report.event {
            RdpdEvent::Listening => Vec::new(),
            RdpdEvent::Connected(remote) => self.server_up(port, remote).into_iter().collect(),
            RdpdEvent::Authenticated(remote, mode) => {
                let mut events: Vec<_> = self.server_up(port, remote).into_iter().collect();
                events.push(BackendEvent::Authenticated {
                    transport: transport_id(port, remote),
                    user: report.user.clone(),
                    mode,
                });
                events
            }
            RdpdEvent::Disconnected(remote) => {
                let transport = transport_id(port, remote);
                if self.closed.len() == CLOSED_MEMORY {
                    self.closed.pop_front();
                }
                self.closed.push_back(transport.clone());
                self.up
                    .remove(&transport)
                    .then_some(BackendEvent::TransportDown { transport })
                    .into_iter()
                    .collect()
            }
        }
    }

    fn server_up(&mut self, port: u16, remote: SocketAddr) -> Option<BackendEvent> {
        let transport = transport_id(port, remote);
        // Mesmo IP:porta de uma conexão já encerrada: é outra conexão.
        self.closed.retain(|t| *t != transport);
        self.up
            .insert(transport.clone())
            .then_some(BackendEvent::TransportUp {
                transport,
                remote: Some(remote),
            })
    }
}

async fn merge(
    mut probe: BackendEventStream,
    mut reports: broadcast::Receiver<Report>,
    tx: mpsc::Sender<BackendEvent>,
) {
    let mut merger = Merger::default();
    loop {
        let events: Vec<BackendEvent> = tokio::select! {
            Some(event) = probe.next() => merger.probe(event).into_iter().collect(),
            report = reports.recv() => match report {
                Ok(report) => merger.report(&report),
                // O `/proc` continua valendo; só a autenticação perdida faz falta, e a fila é folgada.
                Err(broadcast::error::RecvError::Lagged(lost)) => {
                    tracing::warn!(lost, "eventos do servidor próprio perdidos");
                    continue;
                }
                Err(broadcast::error::RecvError::Closed) => return,
            },
            else => return,
        };
        for event in events {
            if tx.send(event).await.is_err() {
                return;
            }
        }
    }
}

/// Transporte `tcp:<porta>:<IP:porta>` do observador de TCP.
fn parse_transport(transport: &TransportId) -> Option<(u16, SocketAddr)> {
    let rest = transport.0.strip_prefix("tcp:")?;
    let (port, remote) = rest.split_once(':')?;
    Some((port.parse().ok()?, remote.parse().ok()?))
}

/// Conexões aceitas pelo servidor do titular: o socket aceito herda o UID do que escuta, então dois
/// titulares na mesma porta, em IPs diferentes, não se confundem.
fn established(root: &Path, port: u16, uid: u32) -> Vec<SocketAddr> {
    net::tcp_sockets(root)
        .map(|entries| {
            net::established_on(&entries, port)
                .into_iter()
                .filter(|e| e.uid == uid)
                .map(|e| canonical(e.remote))
                .collect()
        })
        .unwrap_or_default()
}

/// Conexões estabelecidas na porta, de qualquer UID: a queda relatada por um titular não pode esconder a
/// conexão que o servidor de outro, na mesma porta em outro IP, ainda tem no ar.
fn established_any(root: &Path, port: u16) -> Vec<SocketAddr> {
    net::tcp_sockets(root)
        .map(|entries| {
            net::established_on(&entries, port)
                .into_iter()
                .map(|e| canonical(e.remote))
                .collect()
        })
        .unwrap_or_default()
}

const fn reason_wire(reason: TerminateReason) -> &'static str {
    match reason {
        TerminateReason::Denied(_) => "denied",
        TerminateReason::FailClosed(_) => "fail_closed",
        TerminateReason::Reclaim => "reclaim",
        TerminateReason::SessionGone => "session_gone",
        TerminateReason::Replaced => "replaced",
    }
}

fn account_name(uid: u32) -> String {
    nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
        .ok()
        .flatten()
        .map_or_else(|| uid.to_string(), |u| u.name)
}

/// Último recurso do fail-closed: só o processo do servidor do UID. A unit o sobe de novo.
fn kill_server_processes(root: &Path, uid: u32) -> usize {
    pids_named(root, SERVER_BINARY, uid)
        .into_iter()
        .filter(|pid| {
            nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(*pid),
                nix::sys::signal::Signal::SIGKILL,
            )
            .is_ok()
        })
        .count()
}

/// O modo privado depende da troca do seat0 para a tela de login (`seat_switch`): sem ela, a tela física
/// mostraria a sessão do remoto, e o adaptador recusa em vez de abrir o endpoint.
fn listener(endpoint: &EndpointSpec, seat_switch: bool) -> Result<RdpdListener, BackendError> {
    let rdpd_mode = |mode| match mode {
        SessionMode::SharedAssistance => Ok(RdpdMode::Shared),
        SessionMode::PrivateExisting if seat_switch => Ok(RdpdMode::Private),
        SessionMode::PrivateExisting => {
            Err(BackendError::Unsupported(ReasonCode::PrivModeUnavailable))
        }
        _ => Err(BackendError::Unsupported(
            ReasonCode::BackendModeUnavailable,
        )),
    };
    let mode = rdpd_mode(endpoint.mode)?;
    // O servidor só tem os dois modos: o extra, quando há, é o outro.
    let both = match endpoint.extra_modes.as_slice() {
        [] => false,
        [extra] => rdpd_mode(*extra)? != mode,
        _ => {
            return Err(BackendError::Unsupported(
                ReasonCode::BackendModeUnavailable,
            ));
        }
    };
    let address = match endpoint.bind {
        BindAddress::Any => None,
        BindAddress::Ip(ip) => Some(ip),
    };
    Ok(RdpdListener {
        port: endpoint.port,
        address,
        mode,
        both,
    })
}

#[derive(Debug, Clone, Copy)]
struct Owner {
    uid: u32,
    listener: RdpdListener,
}

#[derive(Debug, Clone)]
struct Server {
    name: String,
    /// As da conta quando o servidor falou com o agente pela última vez.
    ports: Vec<u16>,
}

#[derive(Debug)]
pub struct RdpdBackend {
    root: PathBuf,
    bridge: Arc<dyn UserSessionBridge>,
    signals: Arc<dyn RdpdSignals>,
    /// Endpoints habilitados, por id: a unit da conta escuta nas portas de todos os dela, e o
    /// `/proc/net/tcp` é lido nelas.
    owners: Mutex<HashMap<String, Owner>>,
    /// Por endpoint: o certificado mora no $HOME do titular e só o agente de sessão o lê.
    certificates: Mutex<HashMap<String, String>>,
    /// Por UID: nome único do servidor no barramento e as portas em que escuta.
    servers: Mutex<HashMap<u32, Server>>,
    /// Por UID: uma mudança por vez na unit da conta. Cada comando leva as portas de `owners`, que só muda
    /// com a resposta do agente de sessão; duas juntas fariam valer a lista velha da que chega por último.
    accounts: Mutex<HashMap<u32, Arc<tokio::sync::Mutex<()>>>>,
    ports: watch::Sender<Vec<u16>>,
    reports: broadcast::Sender<Report>,
}

impl RdpdBackend {
    pub fn new(
        root: PathBuf,
        bridge: Arc<dyn UserSessionBridge>,
        signals: Arc<dyn RdpdSignals>,
    ) -> Self {
        let (ports, _) = watch::channel(Vec::new());
        let (reports, _) = broadcast::channel(256);
        Self {
            root,
            bridge,
            signals,
            owners: Mutex::new(HashMap::new()),
            certificates: Mutex::new(HashMap::new()),
            servers: Mutex::new(HashMap::new()),
            accounts: Mutex::new(HashMap::new()),
            ports,
            reports,
        }
    }

    async fn lock_account(&self, uid: u32) -> tokio::sync::OwnedMutexGuard<()> {
        let account = Arc::clone(
            self.accounts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(uid)
                .or_default(),
        );
        account.lock_owned().await
    }

    /// Evento do servidor do titular `uid`, que escuta em `ports`: o agentd conferiu pelo barramento que
    /// o remetente tem esse UID e que essas são as portas dos endpoints habilitados dele. O
    /// `/proc/net/tcp` decide se a conexão existe, e em qual das portas: outro processo do titular não
    /// inventa uma sessão remota nem esconde uma que está no ar. A queda que o `/proc` ainda mostra, com o
    /// UID que for, fica para o observador de TCP, que a vê logo depois.
    pub fn report(
        &self,
        uid: u32,
        ports: &[u16],
        server: &str,
        event: RdpdEvent,
    ) -> Result<(), BackendError> {
        let live = |port| established(&self.root, port, uid);
        let reports: Vec<Report> = match event {
            RdpdEvent::Listening => Vec::new(),
            RdpdEvent::Connected(remote) | RdpdEvent::Authenticated(remote, _) => {
                let port = ports
                    .iter()
                    .copied()
                    .find(|&port| live(port).contains(&remote))
                    .ok_or_else(|| {
                        BackendError::Other(
                            "conexão inexistente nas portas dos endpoints".to_owned(),
                        )
                    })?;
                let user = match event {
                    RdpdEvent::Authenticated(..) => account_name(uid),
                    _ => String::new(),
                };
                vec![Report { port, event, user }]
            }
            // O evento não diz a porta: a fusão só derruba o transporte que subiu, numa delas. O socket
            // de outro titular na mesma porta fica fora de `live`, e a queda dele não é deste servidor.
            RdpdEvent::Disconnected(remote) => ports
                .iter()
                .copied()
                .filter(|&port| !established_any(&self.root, port).contains(&remote))
                .map(|port| Report {
                    port,
                    event,
                    user: String::new(),
                })
                .collect(),
        };
        if let Ok(mut servers) = self.servers.lock() {
            servers.insert(
                uid,
                Server {
                    name: server.to_owned(),
                    ports: ports.to_vec(),
                },
            );
        }
        for report in reports {
            let _ = self.reports.send(report);
        }
        Ok(())
    }

    /// Último endpoint da conta removido: o agente de sessão para o servidor e apaga certificado,
    /// configuração e pré-autorização do portal. Sem nada disso, só confere.
    pub async fn remove_owner(&self, uid: u32) -> Result<(), BackendError> {
        let _account = self.lock_account(uid).await;
        send_command(
            self.bridge.as_ref(),
            uid,
            &RdpdCommand::RdpdRemove,
            BRIDGE_TIMEOUT,
        )
        .await
        .map(drop)
    }

    /// Os endpoints habilitados da conta, de uma vez, antes de reaplicá-los um a um no registro do agente
    /// de sessão: o primeiro provisionamento já leva todas as portas, e a unit no ar não reinicia à toa
    /// quando é o agentd que reiniciou.
    pub fn track<'a>(&self, endpoints: impl IntoIterator<Item = &'a EndpointSpec>) {
        let seat_switch = seat_switch(&self.root);
        for endpoint in endpoints.into_iter().filter(|e| e.enabled) {
            // O que não passa daqui o provisionamento dele também recusa.
            if let (Ok(uid), Ok(listener)) = (owner_uid(endpoint), listener(endpoint, seat_switch))
            {
                self.remember(&endpoint.id, Owner { uid, listener });
            }
        }
    }

    fn remember(&self, id: &str, owner: Owner) {
        if let Ok(mut owners) = self.owners.lock() {
            owners.insert(id.to_owned(), owner);
        }
        self.refresh_ports();
    }

    /// Os endpoints habilitados da conta, menos `except`.
    fn listeners(&self, uid: u32, except: &str) -> Vec<RdpdListener> {
        self.owners
            .lock()
            .map(|owners| {
                owners
                    .iter()
                    .filter(|(id, o)| o.uid == uid && *id != except)
                    .map(|(_, o)| o.listener)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// A impressão vale para todas as portas da conta: a unit serve o mesmo certificado em todas.
    async fn provision_account(
        &self,
        uid: u32,
        endpoint: &str,
        command: &RdpdCommand,
    ) -> Result<(), BackendError> {
        let detail = send_command(self.bridge.as_ref(), uid, command, PROVISION_TIMEOUT).await?;
        // Vai ao CP no heartbeat, que recusa o heartbeat inteiro se a impressão não for SHA-256 hex.
        if detail.len() != 64 || !detail.bytes().all(|b| b.is_ascii_hexdigit()) {
            tracing::warn!(
                endpoint,
                "agente de sessão não devolveu a impressão do certificado do servidor próprio"
            );
            return Ok(());
        }
        let mut ids: Vec<String> = self
            .owners
            .lock()
            .map(|owners| {
                owners
                    .iter()
                    .filter(|(_, o)| o.uid == uid)
                    .map(|(id, _)| id.clone())
                    .collect()
            })
            .unwrap_or_default();
        ids.push(endpoint.to_owned());
        if let Ok(mut certificates) = self.certificates.lock() {
            for id in ids {
                certificates.insert(id, detail.to_ascii_lowercase());
            }
        }
        Ok(())
    }

    fn forget(&self, endpoint: &EndpointSpec) {
        let still_serving = self.owners.lock().is_ok_and(|mut owners| {
            owners.remove(&endpoint.id);
            owners.values().any(|o| Some(o.uid) == endpoint.owner_uid)
        });
        // Servidor parado: um pedido de queda ao nome antigo iria a ninguém, ou a quem o herdou.
        if !still_serving
            && let (Some(uid), Ok(mut servers)) = (endpoint.owner_uid, self.servers.lock())
        {
            servers.remove(&uid);
        }
        self.refresh_ports();
    }

    fn refresh_ports(&self) {
        let ports: Vec<u16> = self
            .owners
            .lock()
            .map(|o| o.values().map(|w| w.listener.port).collect())
            .unwrap_or_default();
        self.ports.send_replace(ports);
    }

    /// Servidores conhecidos e as portas de cada um, por UID: endpoints habilitados e quem já falou com
    /// o agente.
    fn targets(&self) -> BTreeMap<u32, BTreeSet<u16>> {
        let mut targets: BTreeMap<u32, BTreeSet<u16>> = BTreeMap::new();
        if let Ok(servers) = self.servers.lock() {
            for (uid, server) in servers.iter() {
                targets.entry(*uid).or_default().extend(&server.ports);
            }
        }
        if let Ok(owners) = self.owners.lock() {
            for owner in owners.values() {
                targets
                    .entry(owner.uid)
                    .or_default()
                    .insert(owner.listener.port);
            }
        }
        targets
    }

    fn server_name(&self, uid: u32) -> Option<String> {
        self.servers.lock().ok()?.get(&uid).map(|s| s.name.clone())
    }

    /// Conexões que não saíram no prazo derrubam o servidor: o pedido pode ter ido a outro processo
    /// do titular que se passou pelo servidor nos eventos, ou o servidor pode estar travado.
    fn watch_termination(&self, uid: u32, live: Vec<(u16, SocketAddr)>) {
        if live.is_empty() {
            return;
        }
        let root = self.root.clone();
        tokio::spawn(async move {
            tokio::time::sleep(TERMINATE_DEADLINE).await;
            if live
                .iter()
                .any(|(port, remote)| established(&root, *port, uid).contains(remote))
            {
                let killed = kill_server_processes(&root, uid);
                tracing::warn!(
                    uid,
                    killed,
                    "conexão do servidor próprio não saiu no prazo; servidor encerrado à força"
                );
            }
        });
    }
}

#[async_trait]
impl SessionBackend for RdpdBackend {
    fn id(&self) -> BackendId {
        BackendId::Everydesk
    }

    async fn probe(&self) -> BackendProbe {
        let installed = self.root.join(INSTALLED_BINARY).exists();
        let seat_switch = seat_switch(&self.root);
        let private = if seat_switch {
            "Modo privado: com a conexão autorizada pelo agente, o servidor troca o seat0 para a tela de \
             login pelo display manager (SwitchToGreeter no Plasma Login e no SDDM; no GDM, como o \
             \"Trocar usuário\") e mostra a sessão do KDE Plasma num monitor virtual do portal; o \
             agente desbloqueia a sessão depois de verificar a cortina."
        } else {
            "Modo privado indisponível: a troca do seat0 para a tela de login exige Plasma Login, SDDM ou \
             GDM com o KDE Plasma instalado (fora da sessão do KDE, a sessão para de ser desenhada \
             quando sai da tela física)."
        };
        BackendProbe {
            backend: BackendId::Everydesk,
            installed,
            // Vem no mesmo pacote do agente.
            version: installed.then(|| env!("CARGO_PKG_VERSION").to_owned()),
            result: if installed {
                Ok(())
            } else {
                Err(ReasonCode::BackendMissing)
            },
            curtain_mechanism: seat_switch.then_some(CurtainMechanism::SeatSwitch),
            modes: BTreeMap::from([
                (
                    SessionMode::PrivateExisting,
                    if seat_switch {
                        CapabilityStatus::Supported
                    } else {
                        CapabilityStatus::Unsupported {
                            reason: ReasonCode::PrivModeUnavailable,
                        }
                    },
                ),
                (SessionMode::SharedAssistance, CapabilityStatus::Supported),
            ]),
            features: features(),
            transport_nla: Some(true),
            notes: vec![
                "Entra com a senha da conta do titular: NLA com o hash NT que o agente entrega e \
                 conferência da senha pelo PAM antes de qualquer quadro."
                    .to_owned(),
                private.to_owned(),
            ],
        }
    }

    async fn provision(
        &self,
        endpoint: &EndpointSpec,
        _material: &ProvisionMaterial,
    ) -> Result<(), BackendError> {
        let uid = owner_uid(endpoint)?;
        let listener = listener(endpoint, seat_switch(&self.root))?;
        let _account = self.lock_account(uid).await;
        let mut others = self.listeners(uid, &endpoint.id);
        // Desabilitado, ele só gera o certificado: entra na unit apenas quando nenhum outro escuta.
        let first = if endpoint.enabled {
            listener
        } else {
            others.pop().unwrap_or(listener)
        };
        self.provision_account(uid, &endpoint.id, &RdpdCommand::provision(first, others))
            .await?;
        if endpoint.enabled {
            self.remember(&endpoint.id, Owner { uid, listener });
        }
        Ok(())
    }

    /// A unit lê as portas só ao subir, e o agente de sessão a reinicia quando elas mudam: habilitar ou
    /// desabilitar um endpoint derruba a conexão que estiver no ar pela porta de outro da conta.
    async fn set_enabled(
        &self,
        endpoint: &EndpointSpec,
        enabled: bool,
    ) -> Result<(), BackendError> {
        let uid = owner_uid(endpoint)?;
        let _account = self.lock_account(uid).await;
        let mut others = self.listeners(uid, &endpoint.id);
        if enabled {
            let listener = listener(endpoint, seat_switch(&self.root))?;
            self.provision_account(uid, &endpoint.id, &RdpdCommand::provision(listener, others))
                .await?;
            send_command(
                self.bridge.as_ref(),
                uid,
                &RdpdCommand::RdpdStart,
                BRIDGE_TIMEOUT,
            )
            .await?;
            self.remember(&endpoint.id, Owner { uid, listener });
            return Ok(());
        }
        let applied = match others.pop() {
            // A unit continua no ar nas portas dos outros endpoints da conta.
            Some(first) => {
                self.provision_account(uid, &endpoint.id, &RdpdCommand::provision(first, others))
                    .await
            }
            None => send_command(
                self.bridge.as_ref(),
                uid,
                &RdpdCommand::RdpdStop,
                BRIDGE_TIMEOUT,
            )
            .await
            .map(drop),
        };
        match applied {
            Ok(()) => {}
            // Titular fora e servidor parado: a unit só sobe pelo agente de sessão, e no login o agentd
            // reaplica apenas os endpoints habilitados. Com o servidor no ar, a porta seguiria aberta.
            Err(BackendError::NoSessionAgent(_))
                if pids_named(&self.root, SERVER_BINARY, uid).is_empty() => {}
            Err(e) => return Err(e),
        }
        self.forget(endpoint);
        Ok(())
    }

    fn subscribe(&self) -> BackendEventStream {
        let probe = everydesk_probe::transport::spawn(
            self.root.clone(),
            self.ports.subscribe(),
            PROBE_INTERVAL,
        );
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(merge(probe, self.reports.subscribe(), tx));
        Box::pin(ReceiverStream::new(rx))
    }

    async fn terminate_remote(
        &self,
        transport: Option<&TransportId>,
        reason: TerminateReason,
    ) -> Result<(), BackendError> {
        let only = transport
            .map(|t| {
                parse_transport(t)
                    .ok_or_else(|| BackendError::Other(format!("transporte desconhecido: {}", t.0)))
            })
            .transpose()?;
        let mut matched = false;
        let mut failures = Vec::new();
        for (uid, ports) in self.targets() {
            // Titulares na mesma porta em IPs diferentes recebem todos o pedido; cada servidor só derruba
            // a conexão que tem, e a vigia só olha os sockets do próprio UID.
            let (ports, remote) = match only {
                Some((port, remote)) if ports.contains(&port) => {
                    (BTreeSet::from([port]), Some(remote))
                }
                Some(_) => continue,
                None => (ports, None),
            };
            matched = true;
            let live: Vec<(u16, SocketAddr)> = ports
                .into_iter()
                .flat_map(|port| {
                    established(&self.root, port, uid)
                        .into_iter()
                        .filter(|r| remote.is_none_or(|wanted| wanted == *r))
                        .map(move |r| (port, r))
                })
                .collect();
            let sent = match self.server_name(uid) {
                Some(server) => {
                    self.signals
                        .terminate(&server, remote, reason_wire(reason))
                        .await
                }
                None => Err(BackendError::Other(
                    "o servidor ainda não falou com o agente".to_owned(),
                )),
            };
            match sent {
                Ok(()) => self.watch_termination(uid, live),
                Err(_) if live.is_empty() => {}
                Err(e) => {
                    // Sem como pedir a queda, o fail-closed não espera: derruba o servidor.
                    let killed = kill_server_processes(&self.root, uid);
                    tracing::warn!(uid, killed, ?reason, error = %e, "servidor próprio sem ligação com o agente; encerrado à força");
                    if killed == 0 {
                        failures.push(uid);
                    }
                }
            }
        }
        if let Some((port, _)) = only
            && !matched
        {
            return Err(BackendError::Other(format!(
                "nenhum servidor próprio na porta {port}"
            )));
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(BackendError::Other(format!(
                "não foi possível encerrar o servidor próprio dos UIDs {failures:?}"
            )))
        }
    }

    /// Avisa o servidor que tem a conexão; os outros titulares na mesma porta, em outro IP, ignoram.
    async fn engage_curtain(&self, transport: &TransportId) -> Result<(), BackendError> {
        let (port, remote) = parse_transport(transport).ok_or_else(|| {
            BackendError::Other(format!("transporte desconhecido: {}", transport.0))
        })?;
        let servers: Vec<String> = self
            .targets()
            .into_iter()
            .filter(|(_, ports)| ports.contains(&port))
            .filter_map(|(uid, _)| self.server_name(uid))
            .collect();
        if servers.is_empty() {
            return Err(BackendError::Other(format!(
                "nenhum servidor próprio conhecido na porta {port}"
            )));
        }
        for server in servers {
            self.signals.handoff(&server, remote).await?;
        }
        Ok(())
    }

    /// O compartilhamento é o próprio modo do endpoint de assistência; no privado, a tela física fica na
    /// tela de login até a retomada presencial.
    async fn set_share_mode(&self, mode: ShareMode) -> Result<(), BackendError> {
        match mode {
            ShareMode::Private => Ok(()),
            ShareMode::Shared(_) => {
                Err(BackendError::Unsupported(ReasonCode::PrivShareUnsupported))
            }
        }
    }

    fn served_certificate(&self, endpoint: &EndpointSpec) -> Option<String> {
        self.certificates.lock().ok()?.get(&endpoint.id).cloned()
    }
}

/// O compartilhamento é um endpoint à parte (`set_share_mode`). O redimensionamento vale no modo privado, e
/// vários monitores nos dois: um monitor virtual por monitor do cliente, ou todos os monitores físicos (T-190).
fn features() -> BTreeMap<Feature, CapabilityStatus> {
    let share = CapabilityStatus::Unsupported {
        reason: ReasonCode::PrivShareUnsupported,
    };
    BTreeMap::from([
        (Feature::AudioOut, CapabilityStatus::Supported),
        (Feature::AudioIn, CapabilityStatus::Supported),
        (Feature::ClipboardText, CapabilityStatus::Supported),
        (Feature::DynamicResolution, CapabilityStatus::Supported),
        (Feature::Multimonitor, CapabilityStatus::Supported),
        (Feature::SharedAssistanceInPlace, share),
        (Feature::SharedAssistanceReconnect, share),
    ])
}

fn owner_uid(endpoint: &EndpointSpec) -> Result<u32, BackendError> {
    endpoint
        .owner_uid
        .ok_or_else(|| BackendError::Other("o servidor próprio exige owner_uid".to_owned()))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[derive(Debug, Default)]
    struct RecordingBridge {
        provision_reply: Mutex<String>,
        sent: Mutex<Vec<(u32, RdpdCommand)>>,
    }

    #[async_trait]
    impl UserSessionBridge for RecordingBridge {
        async fn send_raw(
            &self,
            uid: u32,
            command_json: Zeroizing<String>,
            _timeout: Duration,
        ) -> Result<String, BackendError> {
            let command: RdpdCommand = serde_json::from_str(&command_json).unwrap();
            let reply = match command {
                RdpdCommand::RdpdProvision { .. } => self.provision_reply.lock().unwrap().clone(),
                _ => String::new(),
            };
            self.sent.lock().unwrap().push((uid, command));
            Ok(reply)
        }
    }

    /// Só responde quando o teste solta: deixa duas mudanças da mesma conta no ar ao mesmo tempo.
    #[derive(Debug)]
    struct GatedBridge {
        sent: Mutex<Vec<RdpdCommand>>,
        gate: tokio::sync::Semaphore,
    }

    #[async_trait]
    impl UserSessionBridge for GatedBridge {
        async fn send_raw(
            &self,
            _uid: u32,
            command_json: Zeroizing<String>,
            _timeout: Duration,
        ) -> Result<String, BackendError> {
            let command = serde_json::from_str(&command_json).unwrap();
            self.sent.lock().unwrap().push(command);
            self.gate.acquire().await.unwrap().forget();
            Ok(String::new())
        }
    }

    type Sent = (String, Option<SocketAddr>, String);

    #[derive(Debug, Default)]
    struct RecordingSignals {
        sent: Mutex<Vec<Sent>>,
    }

    #[async_trait]
    impl RdpdSignals for RecordingSignals {
        async fn terminate(
            &self,
            server: &str,
            remote: Option<SocketAddr>,
            reason: &str,
        ) -> Result<(), BackendError> {
            self.sent
                .lock()
                .unwrap()
                .push((server.to_owned(), remote, reason.to_owned()));
            Ok(())
        }

        async fn handoff(&self, server: &str, remote: SocketAddr) -> Result<(), BackendError> {
            self.sent
                .lock()
                .unwrap()
                .push((server.to_owned(), Some(remote), "handoff".to_owned()));
            Ok(())
        }
    }

    fn endpoint() -> EndpointSpec {
        EndpointSpec {
            id: "assistencia".into(),
            bind: BindAddress::Any,
            port: 3389,
            backend: BackendId::Everydesk,
            mode: SessionMode::SharedAssistance,
            extra_modes: Vec::new(),
            owner_uid: Some(1000),
            explicit_opt_in: true,
            enabled: true,
            system_login: false,
        }
    }

    fn material() -> ProvisionMaterial {
        ProvisionMaterial {
            cert_path: PathBuf::new(),
            key_path: PathBuf::new(),
            transport_username: String::new(),
            transport_password: String::new(),
        }
    }

    /// Linha do `/proc/net/tcp`: endereços em hexadecimal, cada palavra na ordem do host.
    fn tcp_line(local: SocketAddr, remote: SocketAddr, uid: u32) -> String {
        let hex = |addr: SocketAddr| match addr.ip() {
            IpAddr::V4(ip) => format!(
                "{:08X}:{:04X}",
                u32::from_le_bytes(ip.octets()),
                addr.port()
            ),
            IpAddr::V6(_) => unreachable!("só IPv4 nos testes"),
        };
        format!(
            "   0: {} {} 01 00000000:00000000 00:00000000 00000000  {uid}        0 4242 1",
            hex(local),
            hex(remote)
        )
    }

    /// Raiz falsa com as conexões estabelecidas na porta 3389.
    fn root_with(remotes: &[&str]) -> tempfile::TempDir {
        let on_3389: Vec<(u16, &str)> = remotes.iter().map(|r| (3389, *r)).collect();
        root_with_on(&on_3389)
    }

    /// Raiz falsa com as conexões estabelecidas, cada uma na sua porta local.
    fn root_with_on(connections: &[(u16, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("proc/net")).unwrap();
        write_connections(dir.path(), connections);
        dir
    }

    fn write_connections(root: &Path, connections: &[(u16, &str)]) {
        let mut table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n".to_owned();
        for (port, remote) in connections {
            table.push_str(&tcp_line(
                SocketAddr::new([10, 0, 0, 1].into(), *port),
                remote.parse().unwrap(),
                1000,
            ));
            table.push('\n');
        }
        fs::write(root.join("proc/net/tcp"), table).unwrap();
    }

    /// Sockets aceitos `(local, remoto, UID de quem escuta)`, cada titular no seu IP.
    fn write_sockets(root: &Path, sockets: &[(&str, &str, u32)]) {
        let mut table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n".to_owned();
        for (local, remote, uid) in sockets {
            table.push_str(&tcp_line(addr(local), addr(remote), *uid));
            table.push('\n');
        }
        fs::write(root.join("proc/net/tcp"), table).unwrap();
    }

    fn shared(port: u16) -> RdpdListener {
        RdpdListener {
            port,
            address: None,
            mode: RdpdMode::Shared,
            both: false,
        }
    }

    fn owner(port: u16) -> Owner {
        Owner {
            uid: 1000,
            listener: shared(port),
        }
    }

    fn backend(
        root: &Path,
        bridge: Arc<RecordingBridge>,
        signals: Arc<RecordingSignals>,
    ) -> RdpdBackend {
        RdpdBackend::new(root.to_path_buf(), bridge, signals)
    }

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn up(remote: &str) -> BackendEvent {
        BackendEvent::TransportUp {
            transport: transport_id(3389, addr(remote)),
            remote: Some(addr(remote)),
        }
    }

    fn down(remote: &str) -> BackendEvent {
        BackendEvent::TransportDown {
            transport: transport_id(3389, addr(remote)),
        }
    }

    fn report(event: RdpdEvent) -> Report {
        Report {
            port: 3389,
            event,
            user: "maria".into(),
        }
    }

    #[test]
    fn events_on_the_wire() {
        assert_eq!(RdpdEvent::parse("listening", ""), Ok(RdpdEvent::Listening));
        assert_eq!(
            RdpdEvent::parse("authenticated", "[::ffff:10.0.0.2]:50000"),
            Ok(RdpdEvent::Authenticated(addr("10.0.0.2:50000"), None))
        );
        assert_eq!(
            RdpdEvent::parse("authenticated:SHARED_ASSISTANCE", "10.0.0.2:50000"),
            Ok(RdpdEvent::Authenticated(
                addr("10.0.0.2:50000"),
                Some(SessionMode::SharedAssistance)
            ))
        );
        assert!(RdpdEvent::parse("authenticated:AUTO", "10.0.0.2:50000").is_err());
        assert!(RdpdEvent::parse("authenticated:", "10.0.0.2:50000").is_err());
        assert!(RdpdEvent::parse("connected", "10.0.0.2").is_err());
        assert!(RdpdEvent::parse("hijack", "10.0.0.2:50000").is_err());
    }

    #[test]
    fn commands_keep_their_own_tags() {
        let json = serde_json::to_string(&RdpdCommand::RdpdStart).unwrap();
        assert_eq!(json, r#"{"cmd":"rdpd_start"}"#);
        assert!(serde_json::from_str::<RdpdCommand>(r#"{"cmd":"start"}"#).is_err());
        let provision: RdpdCommand =
            serde_json::from_str(r#"{"cmd":"rdpd_provision","port":3389}"#).unwrap();
        assert_eq!(provision, RdpdCommand::provision(shared(3389), vec![]));
        let private = RdpdListener {
            mode: RdpdMode::Private,
            ..shared(3389)
        };
        // Uma porta só sai como antes, e o agente de sessão de antes entende.
        assert_eq!(
            serde_json::to_string(&RdpdCommand::provision(private, vec![])).unwrap(),
            r#"{"cmd":"rdpd_provision","port":3389,"mode":"private"}"#
        );
        assert_eq!(
            serde_json::to_string(&RdpdCommand::provision(private, vec![shared(3388)])).unwrap(),
            r#"{"cmd":"rdpd_provision","port":3389,"mode":"private","others":[{"port":3388,"mode":"shared"}]}"#
        );
        let both = RdpdListener {
            both: true,
            ..private
        };
        assert_eq!(
            serde_json::to_string(&RdpdCommand::provision(both, vec![])).unwrap(),
            r#"{"cmd":"rdpd_provision","port":3389,"mode":"private","both":true}"#
        );
    }

    #[test]
    fn provisioning_plan() {
        assert_eq!(listener(&endpoint(), false).unwrap(), shared(3389));
        let mut bound = endpoint();
        bound.bind = BindAddress::Ip("10.0.0.5".parse().unwrap());
        assert_eq!(
            listener(&bound, false).unwrap(),
            RdpdListener {
                address: Some("10.0.0.5".parse().unwrap()),
                ..shared(3389)
            }
        );
        let mut private = endpoint();
        private.mode = SessionMode::PrivateExisting;
        assert_eq!(
            listener(&private, true).unwrap(),
            RdpdListener {
                mode: RdpdMode::Private,
                ..shared(3389)
            }
        );
        // Sem a troca de seat, a tela física mostraria a sessão do remoto.
        assert!(matches!(
            listener(&private, false),
            Err(BackendError::Unsupported(ReasonCode::PrivModeUnavailable))
        ));
        let mut headless = endpoint();
        headless.mode = SessionMode::VirtualHeadless;
        assert!(listener(&headless, true).is_err());
        // Os dois modos na mesma porta (T-255); o privado continua dependendo da troca de seat.
        private.extra_modes = vec![SessionMode::SharedAssistance];
        assert_eq!(
            listener(&private, true).unwrap(),
            RdpdListener {
                mode: RdpdMode::Private,
                both: true,
                ..shared(3389)
            }
        );
        assert!(matches!(
            listener(&private, false),
            Err(BackendError::Unsupported(ReasonCode::PrivModeUnavailable))
        ));
        private.extra_modes = vec![SessionMode::VirtualHeadless];
        assert!(listener(&private, true).is_err());
    }

    fn with_display_manager(root: &Path, unit: &str) {
        let link = root.join("etc/systemd/system/display-manager.service");
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(format!("/usr/lib/systemd/system/{unit}"), link).unwrap();
    }

    #[tokio::test]
    async fn private_mode_needs_a_display_manager_that_switches_the_seat() {
        let plasma = root_with(&[]);
        with_display_manager(plasma.path(), "plasmalogin.service");
        let probe = backend(plasma.path(), Arc::default(), Arc::default())
            .probe()
            .await;
        assert_eq!(probe.curtain_mechanism, Some(CurtainMechanism::SeatSwitch));
        assert_eq!(
            probe.modes.get(&SessionMode::PrivateExisting),
            Some(&CapabilityStatus::Supported)
        );
        assert_eq!(
            probe.modes.get(&SessionMode::SharedAssistance),
            Some(&CapabilityStatus::Supported)
        );
        assert!(probe.features[&Feature::ClipboardText].is_supported());
        assert!(!probe.features[&Feature::SharedAssistanceInPlace].is_available());
        assert!(!probe.features[&Feature::SharedAssistanceReconnect].is_available());

        // GDM sem o KDE Plasma: o modo privado só funciona na sessão do KDE.
        let gdm = root_with(&[]);
        with_display_manager(gdm.path(), "gdm.service");
        let bridge = Arc::new(RecordingBridge::default());
        let without_kde = backend(gdm.path(), bridge.clone(), Arc::default());
        let probe = without_kde.probe().await;
        assert_eq!(probe.curtain_mechanism, None);
        assert_eq!(
            probe.modes.get(&SessionMode::PrivateExisting),
            Some(&CapabilityStatus::Unsupported {
                reason: ReasonCode::PrivModeUnavailable
            })
        );
        assert_eq!(
            probe.modes.get(&SessionMode::SharedAssistance),
            Some(&CapabilityStatus::Supported)
        );
        let mut private = endpoint();
        private.mode = SessionMode::PrivateExisting;
        assert!(matches!(
            without_kde.provision(&private, &material()).await,
            Err(BackendError::Unsupported(ReasonCode::PrivModeUnavailable))
        ));
        assert!(bridge.sent.lock().unwrap().is_empty());

        // GDM com o KDE Plasma (T-144): o servidor troca o seat0 como o "Trocar usuário".
        let kde_on_gdm = root_with(&[]);
        with_display_manager(kde_on_gdm.path(), "gdm.service");
        let kwin = kde_on_gdm.path().join(KWIN);
        fs::create_dir_all(kwin.parent().unwrap()).unwrap();
        fs::write(&kwin, "").unwrap();
        let probe = backend(kde_on_gdm.path(), Arc::default(), Arc::default())
            .probe()
            .await;
        assert_eq!(probe.curtain_mechanism, Some(CurtainMechanism::SeatSwitch));
        assert_eq!(
            probe.modes.get(&SessionMode::PrivateExisting),
            Some(&CapabilityStatus::Supported)
        );
    }

    #[tokio::test]
    async fn curtain_order_goes_to_the_server_of_that_port() {
        let root = root_with(&["10.0.0.2:50000"]);
        let signals = Arc::new(RecordingSignals::default());
        let backend = backend(root.path(), Arc::default(), signals.clone());
        let transport = transport_id(3389, addr("10.0.0.2:50000"));
        assert!(
            backend.engage_curtain(&transport).await.is_err(),
            "servidor que ainda não falou com o agente não recebe a ordem"
        );
        backend.remember("assistencia", owner(3389));
        backend
            .report(1000, &[3389], ":1.7", RdpdEvent::Listening)
            .unwrap();
        backend.engage_curtain(&transport).await.unwrap();
        assert_eq!(
            *signals.sent.lock().unwrap(),
            [(
                ":1.7".to_owned(),
                Some(addr("10.0.0.2:50000")),
                "handoff".to_owned()
            )]
        );
        assert!(
            backend
                .engage_curtain(&transport_id(3390, addr("10.0.0.2:50000")))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn commands_go_to_the_owner_session_and_the_certificate_is_served() {
        let root = root_with(&[]);
        let fingerprint = "AB".repeat(32);
        let bridge = Arc::new(RecordingBridge {
            provision_reply: Mutex::new(fingerprint.clone()),
            ..Default::default()
        });
        let backend = backend(root.path(), bridge.clone(), Arc::default());
        assert_eq!(backend.served_certificate(&endpoint()), None);
        backend.provision(&endpoint(), &material()).await.unwrap();
        backend.set_enabled(&endpoint(), false).await.unwrap();
        backend.set_enabled(&endpoint(), true).await.unwrap();
        let provision = RdpdCommand::provision(shared(3389), vec![]);
        assert_eq!(
            *bridge.sent.lock().unwrap(),
            [
                (1000, provision.clone()),
                (1000, RdpdCommand::RdpdStop),
                (1000, provision),
                (1000, RdpdCommand::RdpdStart),
            ]
        );
        assert_eq!(
            backend.served_certificate(&endpoint()),
            Some(fingerprint.to_ascii_lowercase())
        );
        assert_eq!(*backend.ports.borrow(), [3389]);
    }

    #[test]
    fn server_and_proc_give_one_up_and_one_down() {
        let mut merger = Merger::default();
        assert_eq!(
            merger.probe(up("10.0.0.2:50000")),
            Some(up("10.0.0.2:50000"))
        );
        assert!(
            merger
                .report(&report(RdpdEvent::Connected(addr("10.0.0.2:50000"))))
                .is_empty()
        );
        assert_eq!(
            merger.report(&report(RdpdEvent::Authenticated(
                addr("10.0.0.2:50000"),
                Some(SessionMode::SharedAssistance)
            ))),
            [BackendEvent::Authenticated {
                transport: transport_id(3389, addr("10.0.0.2:50000")),
                user: "maria".into(),
                mode: Some(SessionMode::SharedAssistance),
            }]
        );
        assert_eq!(
            merger.report(&report(RdpdEvent::Disconnected(addr("10.0.0.2:50000")))),
            [down("10.0.0.2:50000")]
        );
        assert_eq!(merger.probe(down("10.0.0.2:50000")), None);
    }

    #[test]
    fn authentication_never_precedes_the_transport() {
        let mut merger = Merger::default();
        let events = merger.report(&report(RdpdEvent::Authenticated(
            addr("10.0.0.2:50000"),
            None,
        )));
        assert_eq!(events[0], up("10.0.0.2:50000"));
        assert!(matches!(events[1], BackendEvent::Authenticated { .. }));
        assert_eq!(merger.probe(up("10.0.0.2:50000")), None);
    }

    #[test]
    fn late_proc_reading_does_not_revive_a_closed_connection() {
        let mut merger = Merger::default();
        merger.report(&report(RdpdEvent::Connected(addr("10.0.0.2:50000"))));
        merger.report(&report(RdpdEvent::Disconnected(addr("10.0.0.2:50000"))));
        assert_eq!(merger.probe(up("10.0.0.2:50000")), None);
        assert_eq!(merger.probe(down("10.0.0.2:50000")), None);
        // A mesma origem conectando de novo pelo servidor é outra conexão.
        assert_eq!(
            merger.report(&report(RdpdEvent::Connected(addr("10.0.0.2:50000")))),
            [up("10.0.0.2:50000")]
        );
    }

    #[test]
    fn two_transports_from_one_host_are_told_apart() {
        let mut merger = Merger::default();
        merger.probe(up("10.0.0.2:50000"));
        merger.probe(up("10.0.0.2:50001"));
        assert_eq!(
            merger.report(&report(RdpdEvent::Authenticated(
                addr("10.0.0.2:50001"),
                None
            ))),
            [BackendEvent::Authenticated {
                transport: transport_id(3389, addr("10.0.0.2:50001")),
                user: "maria".into(),
                mode: None,
            }]
        );
    }

    #[tokio::test]
    async fn report_needs_the_connection_in_proc_and_reaches_the_stream() {
        let root = root_with(&["10.0.0.2:50000"]);
        let backend = backend(root.path(), Arc::default(), Arc::default());
        let mut events = backend.subscribe();
        assert!(
            backend
                .report(
                    1000,
                    &[3389],
                    ":1.7",
                    RdpdEvent::Authenticated(addr("10.0.0.9:1"), None)
                )
                .is_err(),
            "conexão que o /proc não mostra não vira sessão"
        );
        backend
            .report(
                1000,
                &[3389],
                ":1.7",
                RdpdEvent::Authenticated(addr("10.0.0.2:50000"), None),
            )
            .unwrap();
        assert_eq!(events.next().await, Some(up("10.0.0.2:50000")));
        assert!(matches!(
            events.next().await,
            Some(BackendEvent::Authenticated { .. })
        ));
    }

    #[tokio::test]
    async fn terminate_reaches_only_the_asked_connection() {
        let root = root_with(&["10.0.0.2:50000", "10.0.0.3:50001"]);
        let signals = Arc::new(RecordingSignals::default());
        let backend = backend(root.path(), Arc::default(), signals.clone());
        backend
            .report(1000, &[3389], ":1.7", RdpdEvent::Listening)
            .unwrap();
        backend
            .terminate_remote(
                Some(&transport_id(3389, addr("10.0.0.2:50000"))),
                TerminateReason::Reclaim,
            )
            .await
            .unwrap();
        backend
            .terminate_remote(None, TerminateReason::FailClosed(ReasonCode::BackendError))
            .await
            .unwrap();
        assert_eq!(
            *signals.sent.lock().unwrap(),
            [
                (
                    ":1.7".to_owned(),
                    Some(addr("10.0.0.2:50000")),
                    "reclaim".to_owned()
                ),
                (":1.7".to_owned(), None, "fail_closed".to_owned()),
            ]
        );
        assert!(
            backend
                .terminate_remote(
                    Some(&transport_id(3390, addr("10.0.0.2:50000"))),
                    TerminateReason::Reclaim
                )
                .await
                .is_err(),
            "porta sem servidor próprio"
        );
    }

    #[tokio::test]
    async fn terminate_without_a_known_server_falls_back_to_the_process() {
        let signals = Arc::new(RecordingSignals::default());
        let idle = root_with(&[]);
        let quiet = backend(idle.path(), Arc::default(), signals.clone());
        quiet.remember("assistencia", owner(3389));
        // Sem conexão no ar, não há o que derrubar.
        quiet
            .terminate_remote(None, TerminateReason::Reclaim)
            .await
            .unwrap();
        // Conexão no ar e nenhum processo do servidor na raiz falsa: a falha chega ao broker.
        let live = root_with(&["10.0.0.2:50000"]);
        let busy = backend(live.path(), Arc::default(), signals.clone());
        busy.remember("assistencia", owner(3389));
        assert!(
            busy.terminate_remote(None, TerminateReason::Reclaim)
                .await
                .is_err()
        );
        assert!(signals.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn proc_decides_whether_a_connection_exists() {
        let root = root_with(&["10.0.0.2:50000"]);
        let backend = backend(root.path(), Arc::default(), Arc::default());
        let mut events = backend.subscribe();
        assert!(
            backend
                .report(
                    1001,
                    &[3389],
                    ":1.9",
                    RdpdEvent::Connected(addr("10.0.0.2:50000"))
                )
                .is_err(),
            "socket de outro UID não é conexão deste servidor"
        );
        // Queda que o /proc ainda mostra não esconde a conexão: o observador de TCP a vê sair.
        backend
            .report(
                1000,
                &[3389],
                ":1.7",
                RdpdEvent::Disconnected(addr("10.0.0.2:50000")),
            )
            .unwrap();
        backend
            .report(
                1000,
                &[3389],
                ":1.7",
                RdpdEvent::Disconnected(addr("10.0.0.3:50001")),
            )
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), events.next())
                .await
                .is_err(),
            "nenhuma das duas quedas vira evento: uma está no ar, a outra nunca subiu"
        );
    }

    /// Titulares na mesma porta, em IPs diferentes: o endereço da conexão do outro está no `/proc`, que
    /// todos leem, mas a queda relatada por um não derruba o transporte que o servidor do outro tem no ar.
    #[tokio::test]
    async fn disconnected_from_another_holder_does_not_hide_a_live_connection() {
        let root = root_with(&[]);
        write_sockets(
            root.path(),
            &[
                ("10.0.0.1:3389", "192.0.2.7:50000", 5242),
                ("10.0.0.9:3389", "192.0.2.8:40000", 1000),
            ],
        );
        let backend = backend(root.path(), Arc::default(), Arc::default());
        let mut events = backend.subscribe();
        backend
            .report(
                5242,
                &[3389],
                ":1.5",
                RdpdEvent::Authenticated(addr("192.0.2.7:50000"), None),
            )
            .unwrap();
        assert_eq!(events.next().await, Some(up("192.0.2.7:50000")));
        assert!(matches!(
            events.next().await,
            Some(BackendEvent::Authenticated { .. })
        ));

        backend
            .report(
                1000,
                &[3389],
                ":1.9",
                RdpdEvent::Disconnected(addr("192.0.2.7:50000")),
            )
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), events.next())
                .await
                .is_err(),
            "a conexão do outro titular segue no /proc"
        );

        // Fora do `/proc`, a queda é real e desce, venha o relato de quem vier.
        write_sockets(root.path(), &[("10.0.0.9:3389", "192.0.2.8:40000", 1000)]);
        backend
            .report(
                1000,
                &[3389],
                ":1.9",
                RdpdEvent::Disconnected(addr("192.0.2.7:50000")),
            )
            .unwrap();
        assert_eq!(events.next().await, Some(down("192.0.2.7:50000")));
    }

    #[tokio::test]
    async fn disabling_forgets_the_server_name() {
        let root = root_with(&["10.0.0.2:50000"]);
        let signals = Arc::new(RecordingSignals::default());
        let backend = backend(root.path(), Arc::default(), signals.clone());
        backend.remember("assistencia", owner(3389));
        backend
            .report(1000, &[3389], ":1.7", RdpdEvent::Listening)
            .unwrap();
        backend.set_enabled(&endpoint(), false).await.unwrap();
        assert_eq!(backend.server_name(1000), None);
        assert!(backend.ports.borrow().is_empty());
        backend
            .terminate_remote(None, TerminateReason::Reclaim)
            .await
            .unwrap();
        assert!(signals.sent.lock().unwrap().is_empty());
    }

    /// Titular fora: nenhum agente de sessão responde pela conta.
    #[derive(Debug)]
    struct SessionlessBridge;

    #[async_trait]
    impl UserSessionBridge for SessionlessBridge {
        async fn send_raw(
            &self,
            uid: u32,
            _command_json: Zeroizing<String>,
            _timeout: Duration,
        ) -> Result<String, BackendError> {
            Err(BackendError::NoSessionAgent(uid))
        }
    }

    fn write_process(root: &Path, pid: u32, comm: &str, uid: u32) {
        let dir = root.join(format!("proc/{pid}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
        fs::write(
            dir.join("status"),
            format!("Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn disabling_with_the_owner_logged_out_needs_no_server_running() {
        let root = root_with(&[]);
        let backend = RdpdBackend::new(
            root.path().to_path_buf(),
            Arc::new(SessionlessBridge),
            Arc::new(RecordingSignals::default()),
        );
        let private = EndpointSpec {
            id: "privado".into(),
            port: 3390,
            ..endpoint()
        };
        backend.remember("assistencia", owner(3389));
        backend.remember("privado", owner(3390));
        write_process(root.path(), 41, SERVER_BINARY, 1001);
        write_process(root.path(), 42, SERVER_BINARY, 1000);
        // Servidor no ar sem agente que o reconfigure: a porta continuaria aberta.
        assert!(backend.set_enabled(&endpoint(), false).await.is_err());
        assert_eq!(backend.ports.borrow().len(), 2);

        // Fora do ar ele só sobe pelo agente de sessão, que no login recebe apenas os habilitados.
        fs::remove_dir_all(root.path().join("proc/42")).unwrap();
        backend.set_enabled(&endpoint(), false).await.unwrap();
        assert_eq!(*backend.ports.borrow(), [3390]);
        backend.set_enabled(&private, false).await.unwrap();
        assert!(backend.ports.borrow().is_empty());
    }

    #[test]
    fn transports_parse_back() {
        assert_eq!(
            parse_transport(&transport_id(3389, addr("10.0.0.2:50000"))),
            Some((3389, addr("10.0.0.2:50000")))
        );
        assert_eq!(
            parse_transport(&transport_id(3389, addr("[2001:db8::1]:50000"))),
            Some((3389, addr("[2001:db8::1]:50000")))
        );
        assert_eq!(parse_transport(&TransportId("grd:x".into())), None);
    }

    #[tokio::test]
    async fn share_mode_is_the_endpoint_mode() {
        let root = root_with(&[]);
        let backend = backend(root.path(), Arc::default(), Arc::default());
        assert!(backend.set_share_mode(ShareMode::Private).await.is_ok());
        assert!(matches!(
            backend
                .set_share_mode(ShareMode::Shared(
                    everydesk_core::mode::ShareScope::ViewOnly
                ))
                .await,
            Err(BackendError::Unsupported(ReasonCode::PrivShareUnsupported))
        ));
    }

    fn endpoint_on(id: &str, port: u16, mode: SessionMode) -> EndpointSpec {
        EndpointSpec {
            id: id.into(),
            port,
            mode,
            extra_modes: Vec::new(),
            ..endpoint()
        }
    }

    #[tokio::test]
    async fn every_enabled_endpoint_of_the_account_goes_to_the_unit() {
        let root = root_with(&[]);
        with_display_manager(root.path(), "plasmalogin.service");
        let bridge = Arc::new(RecordingBridge {
            provision_reply: Mutex::new("ab".repeat(32)),
            ..Default::default()
        });
        let backend = backend(root.path(), bridge.clone(), Arc::default());
        let take = || std::mem::take(&mut *bridge.sent.lock().unwrap());
        let assistance = endpoint_on("compartilhado", 3388, SessionMode::SharedAssistance);
        let private = endpoint_on("privado", 3389, SessionMode::PrivateExisting);
        let private_listener = RdpdListener {
            mode: RdpdMode::Private,
            ..shared(3389)
        };
        let mut other_account = endpoint_on("outra-conta", 3390, SessionMode::SharedAssistance);
        other_account.owner_uid = Some(1001);

        backend.provision(&assistance, &material()).await.unwrap();
        backend.set_enabled(&assistance, true).await.unwrap();
        backend
            .provision(&other_account, &material())
            .await
            .unwrap();
        assert_eq!(
            take(),
            [
                (1000, RdpdCommand::provision(shared(3388), vec![])),
                (1000, RdpdCommand::provision(shared(3388), vec![])),
                (1000, RdpdCommand::RdpdStart),
                (1001, RdpdCommand::provision(shared(3390), vec![])),
            ]
        );

        // O segundo da conta leva o primeiro junto, e não o da outra conta.
        backend.provision(&private, &material()).await.unwrap();
        backend.set_enabled(&private, true).await.unwrap();
        let both = RdpdCommand::provision(private_listener, vec![shared(3388)]);
        assert_eq!(
            take(),
            [
                (1000, both.clone()),
                (1000, both),
                (1000, RdpdCommand::RdpdStart)
            ]
        );
        let mut ports = backend.ports.borrow().clone();
        ports.sort_unstable();
        assert_eq!(ports, [3388, 3389, 3390]);

        // Desabilitado, ele só gera o certificado e fica fora da unit. O certificado é um só na conta.
        *bridge.provision_reply.lock().unwrap() = "cd".repeat(32);
        let mut idle = endpoint_on("parado", 3391, SessionMode::SharedAssistance);
        idle.enabled = false;
        backend.provision(&idle, &material()).await.unwrap();
        let sent = take();
        let [(1000, RdpdCommand::RdpdProvision { port, others, .. })] = sent.as_slice() else {
            panic!("{sent:?}");
        };
        let mut served: Vec<u16> = others.iter().map(|l| l.port).chain([*port]).collect();
        served.sort_unstable();
        assert_eq!(served, [3388, 3389]);
        for endpoint in [&assistance, &private, &idle] {
            assert_eq!(backend.served_certificate(endpoint), Some("cd".repeat(32)));
        }
        assert_eq!(
            backend.served_certificate(&other_account),
            Some("ab".repeat(32))
        );

        // Desabilitar um não para a unit: ela volta só na porta do outro.
        backend.set_enabled(&assistance, false).await.unwrap();
        assert_eq!(
            take(),
            [(1000, RdpdCommand::provision(private_listener, vec![]))]
        );
        backend.set_enabled(&private, false).await.unwrap();
        assert_eq!(take(), [(1000, RdpdCommand::RdpdStop)]);
        assert_eq!(*backend.ports.borrow(), [3390]);
    }

    /// Desabilitar um endpoint e habilitar outro da mesma conta ao mesmo tempo: o segundo comando só sai
    /// com a resposta do primeiro e leva as portas de depois dele, sem a do endpoint desabilitado.
    #[tokio::test]
    async fn changes_to_one_account_reach_its_session_one_at_a_time() {
        let root = root_with(&[]);
        let bridge = Arc::new(GatedBridge {
            sent: Mutex::default(),
            gate: tokio::sync::Semaphore::new(0),
        });
        let backend = RdpdBackend::new(
            root.path().to_path_buf(),
            bridge.clone(),
            Arc::new(RecordingSignals::default()),
        );
        let leaving = endpoint_on("saindo", 3389, SessionMode::SharedAssistance);
        let arriving = endpoint_on("chegando", 3390, SessionMode::SharedAssistance);
        backend.remember(&leaving.id, owner(3389));
        backend.remember("ficando", owner(3388));
        let release = async {
            tokio::task::yield_now().await;
            bridge.gate.add_permits(8);
        };
        let (disabled, enabled, ()) = tokio::join!(
            backend.set_enabled(&leaving, false),
            backend.set_enabled(&arriving, true),
            release
        );
        disabled.unwrap();
        enabled.unwrap();
        let served: Vec<Vec<u16>> = bridge
            .sent
            .lock()
            .unwrap()
            .iter()
            .filter_map(|command| match command {
                RdpdCommand::RdpdProvision { port, others, .. } => {
                    let mut ports: Vec<u16> =
                        others.iter().map(|l| l.port).chain([*port]).collect();
                    ports.sort_unstable();
                    Some(ports)
                }
                _ => None,
            })
            .collect();
        assert_eq!(served, [vec![3388], vec![3388, 3390]]);
        let mut ports = backend.ports.borrow().clone();
        ports.sort_unstable();
        assert_eq!(ports, [3388, 3390]);
    }

    #[tokio::test]
    async fn each_connection_is_reported_on_its_own_port() {
        let root = root_with_on(&[(3388, "10.0.0.2:50000"), (3389, "10.0.0.3:50001")]);
        let backend = backend(root.path(), Arc::default(), Arc::default());
        let mut events = backend.subscribe();
        let ports = [3388, 3389];
        let on = |port, remote| BackendEvent::TransportUp {
            transport: transport_id(port, addr(remote)),
            remote: Some(addr(remote)),
        };
        backend
            .report(
                1000,
                &ports,
                ":1.7",
                RdpdEvent::Connected(addr("10.0.0.3:50001")),
            )
            .unwrap();
        assert_eq!(events.next().await, Some(on(3389, "10.0.0.3:50001")));
        backend
            .report(
                1000,
                &ports,
                ":1.7",
                RdpdEvent::Authenticated(addr("10.0.0.2:50000"), None),
            )
            .unwrap();
        assert_eq!(events.next().await, Some(on(3388, "10.0.0.2:50000")));
        assert!(matches!(
            events.next().await,
            Some(BackendEvent::Authenticated { transport, .. })
                if transport == transport_id(3388, addr("10.0.0.2:50000"))
        ));
        assert!(
            backend
                .report(
                    1000,
                    &[3389],
                    ":1.7",
                    RdpdEvent::Connected(addr("10.0.0.2:50000"))
                )
                .is_err(),
            "conexão numa porta que não é de endpoint da conta"
        );

        // A queda não diz a porta: só o transporte que estava no ar desce.
        write_connections(root.path(), &[(3389, "10.0.0.3:50001")]);
        backend
            .report(
                1000,
                &ports,
                ":1.7",
                RdpdEvent::Disconnected(addr("10.0.0.2:50000")),
            )
            .unwrap();
        assert_eq!(
            events.next().await,
            Some(BackendEvent::TransportDown {
                transport: transport_id(3388, addr("10.0.0.2:50000"))
            })
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), events.next())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn orders_reach_the_server_through_any_port_of_the_account() {
        let root = root_with_on(&[(3388, "10.0.0.2:50000"), (3389, "10.0.0.3:50001")]);
        let signals = Arc::new(RecordingSignals::default());
        let backend = backend(root.path(), Arc::default(), signals.clone());
        backend.remember("compartilhado", owner(3388));
        backend.remember("privado", owner(3389));
        backend
            .report(1000, &[3388, 3389], ":1.7", RdpdEvent::Listening)
            .unwrap();
        backend
            .terminate_remote(None, TerminateReason::Reclaim)
            .await
            .unwrap();
        backend
            .terminate_remote(
                Some(&transport_id(3388, addr("10.0.0.2:50000"))),
                TerminateReason::Reclaim,
            )
            .await
            .unwrap();
        backend
            .engage_curtain(&transport_id(3389, addr("10.0.0.3:50001")))
            .await
            .unwrap();
        assert_eq!(
            *signals.sent.lock().unwrap(),
            [
                // Um pedido só ao servidor, não um por porta.
                (":1.7".to_owned(), None, "reclaim".to_owned()),
                (
                    ":1.7".to_owned(),
                    Some(addr("10.0.0.2:50000")),
                    "reclaim".to_owned()
                ),
                (
                    ":1.7".to_owned(),
                    Some(addr("10.0.0.3:50001")),
                    "handoff".to_owned()
                ),
            ]
        );
    }

    #[tokio::test]
    async fn tracked_endpoints_go_in_the_first_provisioning() {
        let root = root_with(&[]);
        let bridge = Arc::new(RecordingBridge::default());
        let backend = backend(root.path(), bridge.clone(), Arc::default());
        let assistance = endpoint_on("compartilhado", 3388, SessionMode::SharedAssistance);
        let mut idle = endpoint_on("parado", 3390, SessionMode::SharedAssistance);
        idle.enabled = false;
        // Privado sem a troca de seat: o provisionamento dele é recusado, e ele fica fora das portas.
        let private = endpoint_on("privado", 3391, SessionMode::PrivateExisting);
        backend.track([&assistance, &endpoint(), &idle, &private]);
        backend.provision(&assistance, &material()).await.unwrap();
        assert_eq!(
            *bridge.sent.lock().unwrap(),
            [(
                1000,
                RdpdCommand::provision(shared(3388), vec![shared(3389)])
            )]
        );
    }
}
