//! Conexões vivas do servidor. Como no Windows, quem autentica assume a sessão: a conexão autenticada
//! anterior cai com o aviso de que outra conexão entrou, e o cliente dela não reconecta sozinho. No
//! modo privado quem decide a troca é o agente, que reverifica a cortina para a conexão nova, e cada
//! conexão espera a autorização dele antes do primeiro quadro. Cada conexão tem o modo da porta por
//! onde chegou (T-198), e a de outro modo é recusada enquanto houver uma autenticada no ar: a sessão
//! não fica ao mesmo tempo na tela física e fora dela. A do modo compartilhado também espera, antes do
//! primeiro quadro, essa admissão (curtain.rs).

use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use ironrdp_pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode};
use ironrdp_server::ServerEvent;
use tokio::sync::{Notify, mpsc, watch};

use crate::config::Mode;

/// Conexão autenticada que não sai pelo aviso nesse prazo cai à força.
const GRACE: Duration = Duration::from_secs(3);

/// Onde a conexão está para o portão da tela (curtain.rs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Waiting,
    /// No privado, o agente autorizou: a sessão pode sair da tela física. No compartilhado, a conexão
    /// foi admitida.
    Cleared,
    /// A conexão está caindo: não há o que mostrar.
    Ending,
}

struct Live {
    id: u64,
    peer: SocketAddr,
    mode: Mode,
    authenticated: bool,
    /// Do servidor da conexão, que só nasce depois do CredSSP da frente (T-199).
    events: Option<mpsc::UnboundedSender<ServerEvent>>,
    /// Corta a conexão sem aviso: antes da autenticação o servidor ainda não processa eventos.
    abort: Rc<Notify>,
    stage: watch::Sender<Stage>,
}

#[derive(Default)]
pub struct Connections {
    next: u64,
    live: Vec<Live>,
}

impl Connections {
    pub fn add(
        &mut self,
        peer: SocketAddr,
        mode: Mode,
        abort: Rc<Notify>,
        stage: watch::Sender<Stage>,
    ) -> u64 {
        self.next += 1;
        self.live.push(Live {
            id: self.next,
            peer,
            mode,
            authenticated: false,
            events: None,
            abort,
            stage,
        });
        self.next
    }

    /// O modo que o cliente pediu na porta de dois modos (T-255), conhecido só depois do CredSSP: até lá
    /// vale o padrão da porta, e antes da autenticação nenhuma decisão usa o modo.
    pub fn set_mode(&mut self, id: u64, mode: Mode) {
        if let Some(conn) = self.live.iter_mut().find(|c| c.id == id) {
            conn.mode = mode;
        }
    }

    pub fn attach(&mut self, id: u64, events: mpsc::UnboundedSender<ServerEvent>) {
        if let Some(conn) = self.live.iter_mut().find(|c| c.id == id) {
            conn.events = Some(events);
        }
    }

    pub fn remove(&mut self, id: u64) {
        self.live.retain(|c| c.id != id);
    }

    /// Devolve quantas conexões a nova substituiu, ou `None` se ela foi recusada por haver outra, de
    /// outro modo, no ar. A recusa chega ao cliente como conexão negada.
    pub fn authenticated(&mut self, id: u64) -> Option<usize> {
        let mode = self.live.iter().find(|c| c.id == id)?.mode;
        let busy = self.live.iter().any(|c| {
            c.id != id && c.authenticated && c.mode != mode && *c.stage.borrow() != Stage::Ending
        });
        let replaced_reason = ErrorInfo::ProtocolIndependentCode(
            ProtocolIndependentCode::DisconnectedByOtherconnection,
        );
        let denied =
            ErrorInfo::ProtocolIndependentCode(ProtocolIndependentCode::ServerDeniedConnection);
        let mut replaced = 0;
        for conn in &mut self.live {
            if conn.id == id {
                conn.authenticated = true;
                if busy {
                    end(conn, denied);
                } else if mode == Mode::Shared {
                    // O compartilhado não espera o agente.
                    conn.stage.send_replace(Stage::Cleared);
                }
            } else if !busy
                && conn.authenticated
                && mode == Mode::Shared
                && conn.mode == mode
                && *conn.stage.borrow() != Stage::Ending
            {
                end(conn, replaced_reason);
                replaced += 1;
            }
        }
        (!busy).then_some(replaced)
    }

    /// Conta conferida numa conexão que pediu um modo que a porta não oferece (T-255): cai como negada, sem
    /// passar pela cortina nem mexer nas outras.
    pub fn refuse(&mut self, id: u64) {
        if let Some(conn) = self.live.iter_mut().find(|c| c.id == id) {
            conn.authenticated = true;
            end(
                conn,
                ErrorInfo::ProtocolIndependentCode(ProtocolIndependentCode::ServerDeniedConnection),
            );
        }
    }

    /// Autorização do agente no modo privado. Devolve quantas conexões esperavam por ela.
    pub fn hand_off(&mut self, remote: SocketAddr) -> usize {
        let mut cleared = 0;
        for conn in self
            .live
            .iter()
            .filter(|c| c.authenticated && c.peer == remote)
        {
            let waiting = conn.stage.send_if_modified(|stage| {
                let waiting = *stage == Stage::Waiting;
                if waiting {
                    *stage = Stage::Cleared;
                }
                waiting
            });
            cleared += usize::from(waiting);
        }
        cleared
    }

    /// A sessão da conexão acabou, e ela só entrega o que falta ao cliente: sem aviso nem corte.
    pub fn ending(&mut self, id: u64) {
        if let Some(conn) = self.live.iter().find(|c| c.id == id) {
            conn.stage.send_replace(Stage::Ending);
        }
    }

    /// Só esta conexão, que é da porta e do momento em que o pedido nasceu.
    pub fn terminate_id(&mut self, id: u64, reason: ErrorInfo) {
        if let Some(conn) = self.live.iter().find(|c| c.id == id) {
            end(conn, reason);
        }
    }

    /// `remote` `None` derruba todas. Devolve quantas caíram.
    pub fn terminate(&mut self, remote: Option<SocketAddr>, reason: ErrorInfo) -> usize {
        let mut ended = 0;
        for conn in self
            .live
            .iter_mut()
            .filter(|c| remote.is_none_or(|r| r == c.peer))
        {
            end(conn, reason);
            ended += 1;
        }
        ended
    }
}

fn end(conn: &Live, reason: ErrorInfo) {
    // Solta a espera da cortina: o laço do IronRDP volta a processar eventos e entrega o aviso.
    conn.stage.send_replace(Stage::Ending);
    let told = conn.authenticated
        && conn
            .events
            .as_ref()
            .is_some_and(|events| events.send(ServerEvent::Disconnect(reason)).is_ok());
    if !told {
        conn.abort.notify_one();
        return;
    }
    let abort = Rc::clone(&conn.abort);
    tokio::task::spawn_local(async move {
        tokio::time::sleep(GRACE).await;
        abort.notify_one();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Probe {
        events: mpsc::UnboundedReceiver<ServerEvent>,
        abort: Rc<Notify>,
        stage: watch::Receiver<Stage>,
    }

    impl Probe {
        fn disconnect_reason(&mut self) -> Option<ErrorInfo> {
            match self.events.try_recv() {
                Ok(ServerEvent::Disconnect(reason)) => Some(reason),
                _ => None,
            }
        }

        async fn aborted(&self) -> bool {
            tokio::time::timeout(Duration::from_millis(10), self.abort.notified())
                .await
                .is_ok()
        }

        fn stage(&self) -> Stage {
            *self.stage.borrow()
        }
    }

    fn add(conns: &mut Connections, peer: &str) -> (u64, Probe) {
        add_in(conns, peer, Mode::Shared)
    }

    fn add_in(conns: &mut Connections, peer: &str, mode: Mode) -> (u64, Probe) {
        let (tx, events) = mpsc::unbounded_channel();
        let abort = Rc::new(Notify::new());
        let (stage_tx, stage) = watch::channel(Stage::Waiting);
        let id = conns.add(peer.parse().unwrap(), mode, Rc::clone(&abort), stage_tx);
        conns.attach(id, tx);
        (
            id,
            Probe {
                events,
                abort,
                stage,
            },
        )
    }

    fn code(code: ProtocolIndependentCode) -> Option<ErrorInfo> {
        Some(ErrorInfo::ProtocolIndependentCode(code))
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn new_session_takes_over_and_the_old_one_is_told_why() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let mut conns = Connections::default();
                let (first, mut a) = add(&mut conns, "10.0.0.2:50000");
                let (_scanner, mut s) = add(&mut conns, "10.0.0.9:40000");
                assert_eq!(conns.authenticated(first), Some(0));
                let (second, mut b) = add(&mut conns, "10.0.0.3:50001");
                assert_eq!(conns.authenticated(second), Some(1));
                assert_eq!(
                    a.disconnect_reason(),
                    code(ProtocolIndependentCode::DisconnectedByOtherconnection)
                );
                assert_eq!(b.disconnect_reason(), None);
                // Quem ainda não autenticou não é a sessão de ninguém.
                assert_eq!(s.disconnect_reason(), None);
                assert!(!s.aborted().await);
                // O aviso tem prazo: depois dele, a conexão antiga cai à força.
                tokio::time::sleep(GRACE).await;
                tokio::task::yield_now().await;
                assert!(a.aborted().await);
                assert!(!b.aborted().await);
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_refused_mode_is_told_and_holds_no_one() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let mut conns = Connections::default();
                let (refused, mut r) = add_in(&mut conns, "10.0.0.2:50000", Mode::Private);
                conns.refuse(refused);
                assert_eq!(
                    r.disconnect_reason(),
                    code(ProtocolIndependentCode::ServerDeniedConnection)
                );
                assert_eq!(r.stage(), Stage::Ending);
                // Ela não segura a vez do outro modo nem é tomada como sessão a substituir.
                let (shared, mut s) = add_in(&mut conns, "10.0.0.3:50001", Mode::Shared);
                assert_eq!(conns.authenticated(shared), Some(0));
                assert_eq!(s.disconnect_reason(), None);
                assert_eq!(s.stage(), Stage::Cleared);
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn connection_still_in_the_front_is_cut_without_a_server() {
        let mut conns = Connections::default();
        let abort = Rc::new(Notify::new());
        let (stage_tx, stage) = watch::channel(Stage::Waiting);
        let peer = "10.0.0.2:50000".parse().unwrap();
        conns.add(peer, Mode::Shared, Rc::clone(&abort), stage_tx);
        let reason =
            ErrorInfo::ProtocolIndependentCode(ProtocolIndependentCode::ServerDeniedConnection);
        assert_eq!(conns.terminate(Some(peer), reason), 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), abort.notified())
                .await
                .is_ok()
        );
        assert_eq!(*stage.borrow(), Stage::Ending);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn terminate_reaches_only_the_asked_connection() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let mut conns = Connections::default();
                let (one, mut a) = add(&mut conns, "10.0.0.2:50000");
                let (_pending, b) = add(&mut conns, "10.0.0.3:50001");
                conns.authenticated(one);
                let reason = ErrorInfo::ProtocolIndependentCode(
                    ProtocolIndependentCode::RpcInitiatedDisconnectByuser,
                );
                assert_eq!(
                    conns.terminate(Some("10.0.0.2:50000".parse().unwrap()), reason),
                    1
                );
                assert_eq!(a.disconnect_reason(), Some(reason));
                assert_eq!(a.stage(), Stage::Ending);
                assert!(!b.aborted().await);
                // Antes da autenticação não há aviso: a conexão é cortada.
                assert_eq!(conns.terminate(None, reason), 2);
                assert!(b.aborted().await);
                conns.remove(one);
                assert_eq!(conns.terminate(None, reason), 1);
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn in_private_mode_the_agent_decides_who_stays_and_who_sees() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let mut conns = Connections::default();
                let (first, mut a) = add_in(&mut conns, "10.0.0.2:50000", Mode::Private);
                let (_pending, b) = add_in(&mut conns, "10.0.0.3:50001", Mode::Private);
                conns.authenticated(first);
                assert_eq!(a.stage(), Stage::Waiting, "o privado espera o agente");
                // A autorização só vale para a conexão autenticada daquele endereço.
                assert_eq!(conns.hand_off("10.0.0.3:50001".parse().unwrap()), 0);
                assert_eq!(b.stage(), Stage::Waiting);
                assert_eq!(conns.hand_off("10.0.0.2:50000".parse().unwrap()), 1);
                assert_eq!(a.stage(), Stage::Cleared);
                assert_eq!(conns.hand_off("10.0.0.2:50000".parse().unwrap()), 0);

                let (second, mut c) = add_in(&mut conns, "10.0.0.4:50002", Mode::Private);
                assert_eq!(conns.authenticated(second), Some(0));
                assert_eq!(a.disconnect_reason(), None);
                assert_eq!(c.stage(), Stage::Waiting);
                // A troca vem do agente, com o motivo dela.
                let replaced = ErrorInfo::ProtocolIndependentCode(
                    ProtocolIndependentCode::DisconnectedByOtherconnection,
                );
                conns.terminate(Some("10.0.0.2:50000".parse().unwrap()), replaced);
                assert_eq!(a.disconnect_reason(), Some(replaced));
                // Conexão caindo não volta a esperar nem recebe autorização.
                assert_eq!(conns.hand_off("10.0.0.2:50000".parse().unwrap()), 0);
                assert_eq!(a.stage(), Stage::Ending);
                assert_eq!(c.disconnect_reason(), None);
            })
            .await;
    }

    /// Privado e compartilhado na mesma conta (T-198): enquanto um está no ar, o outro modo é recusado
    /// com o motivo, sem derrubar quem está; depois que ele sai, entra.
    #[tokio::test(flavor = "current_thread")]
    async fn the_other_mode_waits_for_the_connection_on_air() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let mut conns = Connections::default();
                let (shared, mut a) = add_in(&mut conns, "10.0.0.2:50000", Mode::Shared);
                assert_eq!(conns.authenticated(shared), Some(0));
                assert_eq!(
                    a.stage(),
                    Stage::Cleared,
                    "o compartilhado admitido abre a tela"
                );
                // A autorização do agente é do privado: o compartilhado admitido não espera por ela.
                assert_eq!(conns.hand_off("10.0.0.2:50000".parse().unwrap()), 0);
                let (private, mut b) = add_in(&mut conns, "10.0.0.3:50001", Mode::Private);
                assert_eq!(conns.authenticated(private), None);
                assert_eq!(
                    b.disconnect_reason(),
                    code(ProtocolIndependentCode::ServerDeniedConnection)
                );
                assert_eq!(b.stage(), Stage::Ending);
                assert_eq!(a.disconnect_reason(), None);
                assert_eq!(a.stage(), Stage::Cleared);
                conns.remove(private);

                // A conexão que já está caindo não segura a vez do outro modo.
                let reason = ErrorInfo::ProtocolIndependentCode(
                    ProtocolIndependentCode::RpcInitiatedDisconnectByuser,
                );
                conns.terminate(Some("10.0.0.2:50000".parse().unwrap()), reason);
                let (again, mut c) = add_in(&mut conns, "10.0.0.3:50002", Mode::Private);
                assert_eq!(conns.authenticated(again), Some(0));
                assert_eq!(c.disconnect_reason(), None);
                conns.remove(shared);
                // E o compartilhado não assume o privado: espera a vez.
                let (late, mut d) = add_in(&mut conns, "10.0.0.2:50003", Mode::Shared);
                assert_eq!(conns.authenticated(late), None);
                assert_eq!(
                    d.disconnect_reason(),
                    code(ProtocolIndependentCode::ServerDeniedConnection)
                );
                assert_eq!(c.disconnect_reason(), None);

                // A sessão que acabou sozinha, ainda entregando o fim ao cliente, já não segura a vez; e
                // a recusada, já caindo, não conta como substituída.
                conns.ending(again);
                assert!(!c.aborted().await);
                let (after, _e) = add_in(&mut conns, "10.0.0.2:50004", Mode::Shared);
                assert_eq!(conns.authenticated(after), Some(0));
                assert_eq!(d.disconnect_reason(), None);
            })
            .await;
    }
}
