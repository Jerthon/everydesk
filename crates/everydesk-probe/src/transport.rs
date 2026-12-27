//! Observador de transporte independente de backend: conexões TCP estabelecidas nas portas dos endpoints.
//! É o que dá ao agente presença do transporte e IP de origem mesmo quando o backend não expõe eventos.

use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use everydesk_core::backend::{BackendEvent, BackendEventStream};
use everydesk_core::fsm::TransportId;
use tokio::sync::{mpsc, watch};
use tokio::time::MissedTickBehavior;
use tokio_stream::wrappers::ReceiverStream;

use crate::net::{self, SocketEntry};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Seen {
    port: u16,
    remote: SocketAddr,
}

/// IPv4 que chega a um servidor escutando em `[::]` aparece como `::ffff:a.b.c.d`; na forma canônica o
/// transporte visto no `/proc` e o relatado pelo servidor têm o mesmo identificador.
pub fn canonical(remote: SocketAddr) -> SocketAddr {
    SocketAddr::new(remote.ip().to_canonical(), remote.port())
}

pub fn transport_id(port: u16, remote: SocketAddr) -> TransportId {
    TransportId(format!("tcp:{port}:{}", canonical(remote)))
}

/// Diferença entre dois retratos: conexões novas viram `TransportUp`, sumidas viram `TransportDown`.
fn diff(previous: &BTreeSet<Seen>, current: &BTreeSet<Seen>) -> Vec<BackendEvent> {
    let mut events = Vec::new();
    for gone in previous.difference(current) {
        events.push(BackendEvent::TransportDown {
            transport: transport_id(gone.port, gone.remote),
        });
    }
    for new in current.difference(previous) {
        events.push(BackendEvent::TransportUp {
            transport: transport_id(new.port, new.remote),
            remote: Some(new.remote),
        });
    }
    events
}

fn snapshot(entries: &[SocketEntry], ports: &[u16]) -> BTreeSet<Seen> {
    ports
        .iter()
        .flat_map(|port| {
            net::established_on(entries, *port)
                .into_iter()
                .map(move |e| Seen {
                    port: *port,
                    remote: canonical(e.remote),
                })
        })
        .collect()
}

pub fn spawn(
    root: PathBuf,
    ports: watch::Receiver<Vec<u16>>,
    interval: Duration,
) -> BackendEventStream {
    spawn_with(move || net::tcp_sockets(&root), ports, interval)
}

fn spawn_with(
    mut read: impl FnMut() -> io::Result<Vec<SocketEntry>> + Send + 'static,
    mut ports: watch::Receiver<Vec<u16>>,
    interval: Duration,
) -> BackendEventStream {
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        let mut previous = BTreeSet::new();
        let mut ticker = tokio::time::interval(interval);
        // Depois de esperar a lista de portas, ou o consumidor, os tiques perdidos não viram rajada de leituras.
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let watched = ports.borrow_and_update().clone();
            if watched.is_empty() && previous.is_empty() {
                // Todo backend tem observador, com endpoint ou não, e cada leitura percorre a tabela de
                // conexões inteira do kernel: sem porta, espera a lista mudar.
                if ports.changed().await.is_err() {
                    return;
                }
                continue;
            }
            let current = if watched.is_empty() {
                BTreeSet::new()
            } else {
                match read() {
                    Ok(entries) => snapshot(&entries, &watched),
                    Err(e) => {
                        tracing::warn!(error = %e, "falha ao ler /proc/net/tcp");
                        continue;
                    }
                }
            };
            for event in diff(&previous, &current) {
                if tx.send(event).await.is_err() {
                    return;
                }
            }
            previous = current;
        }
    });
    Box::pin(ReceiverStream::new(rx))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(port: u16, remote: &str) -> Seen {
        Seen {
            port,
            remote: remote.parse().unwrap(),
        }
    }

    #[test]
    fn diff_reports_up_and_down() {
        let before = BTreeSet::from([seen(3389, "10.0.0.2:5000")]);
        let after = BTreeSet::from([seen(3389, "10.0.0.3:6000")]);
        let events = diff(&before, &after);
        assert_eq!(
            events,
            vec![
                BackendEvent::TransportDown {
                    transport: TransportId("tcp:3389:10.0.0.2:5000".into())
                },
                BackendEvent::TransportUp {
                    transport: TransportId("tcp:3389:10.0.0.3:6000".into()),
                    remote: Some("10.0.0.3:6000".parse().unwrap())
                },
            ]
        );
        assert!(diff(&after, &after).is_empty());
    }

    /// Todo backend tem observador, com ou sem endpoint, e cada leitura do `/proc/net/tcp` percorre a
    /// tabela de conexões inteira do kernel: sem porta a observar, o observador não lê nada.
    #[tokio::test]
    async fn without_watched_ports_proc_is_not_read() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio_stream::StreamExt;

        const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   1: 0100007F:0D3D 0A00A8C0:C35A 01 00000000:00000000 00:00000000 00000000  1000        0 41299 1 0000000000000000 20 4 30 10 -1
";
        let reads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reads);
        let entries = net::parse_proc_net_tcp(TCP);
        let (ports, rx) = watch::channel(Vec::new());
        let mut events = spawn_with(
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(entries.clone())
            },
            rx,
            Duration::from_millis(5),
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(reads.load(Ordering::SeqCst), 0);

        let limit = Duration::from_secs(5);
        ports.send_replace(vec![3389]);
        assert!(matches!(
            tokio::time::timeout(limit, events.next()).await.unwrap(),
            Some(BackendEvent::TransportUp { .. })
        ));
        assert!(reads.load(Ordering::SeqCst) > 0);

        // A porta deixa de ser observada: a conexão vista cai, e a leitura para de novo.
        ports.send_replace(Vec::new());
        assert!(matches!(
            tokio::time::timeout(limit, events.next()).await.unwrap(),
            Some(BackendEvent::TransportDown { .. })
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
        let settled = reads.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(reads.load(Ordering::SeqCst), settled);
    }

    #[test]
    fn mapped_ipv4_gets_the_same_id_as_plain_ipv4() {
        let mapped: SocketAddr = "[::ffff:10.0.0.2]:5000".parse().unwrap();
        assert_eq!(canonical(mapped), "10.0.0.2:5000".parse().unwrap());
        assert_eq!(
            transport_id(3389, mapped),
            TransportId("tcp:3389:10.0.0.2:5000".into())
        );
        let v6: SocketAddr = "[2001:db8::1]:5000".parse().unwrap();
        assert_eq!(
            transport_id(3389, v6),
            TransportId("tcp:3389:[2001:db8::1]:5000".into())
        );
    }
}
