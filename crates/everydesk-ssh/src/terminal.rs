use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use everydesk_core::ReasonCode;
use russh::client::Msg;
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::audit::{Auditor, SshAuditKind};
use crate::error::SshError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalSize {
    pub cols: u32,
    pub rows: u32,
}

impl TerminalSize {
    pub const fn new(cols: u32, rows: u32) -> Self {
        Self { cols, rows }
    }

    /// Valores vêm da UI; limitar evita pedir ao servidor um PTY absurdo.
    pub(crate) fn clamped(self) -> Self {
        Self {
            cols: self.cols.clamp(1, 1000),
            rows: self.rows.clamp(1, 500),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum TerminalEvent {
    /// Saída do terminal (stdout e stderr juntos, como num terminal local).
    Output(Vec<u8>),
    /// O processo remoto terminou.
    Exited {
        status: Option<u32>,
        signal: Option<String>,
    },
    /// Último evento; `reason` explica encerramento pelo cliente (inatividade) ou falha.
    Closed { reason: Option<ReasonCode> },
}

impl fmt::Debug for TerminalEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // Saída do terminal pode ter dado sensível: em log só o tamanho.
            Self::Output(data) => f.debug_tuple("Output").field(&data.len()).finish(),
            Self::Exited { status, signal } => f
                .debug_struct("Exited")
                .field("status", status)
                .field("signal", signal)
                .finish(),
            Self::Closed { reason } => f.debug_struct("Closed").field("reason", reason).finish(),
        }
    }
}

/// Última atividade nos dois sentidos, em milissegundos desde a abertura.
#[derive(Debug)]
struct Activity {
    origin: Instant,
    last_ms: AtomicU64,
}

impl Activity {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
            last_ms: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let now = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(now, Ordering::Relaxed);
    }

    fn idle_for(&self) -> Duration {
        let last = Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
        self.origin.elapsed().saturating_sub(last)
    }
}

/// Escrita no terminal que não prende a sessão: com `TerminalSession::drive`, a saída segue
/// enquanto a escrita espera o controle de fluxo.
#[derive(Clone)]
pub struct TerminalWriter {
    writer: Arc<ChannelWriteHalf<Msg>>,
    activity: Arc<Activity>,
}

impl fmt::Debug for TerminalWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalWriter").finish_non_exhaustive()
    }
}

impl TerminalWriter {
    pub async fn write(&self, data: &[u8]) -> Result<(), SshError> {
        self.activity.touch();
        self.writer.data(data).await.map_err(SshError::from)
    }

    pub async fn resize(&self, size: TerminalSize) -> Result<(), SshError> {
        let size = size.clamped();
        self.writer
            .window_change(size.cols, size.rows, 0, 0)
            .await
            .map_err(SshError::from)
    }
}

/// Terminal interativo (PTY + shell) para a UI/FFI. Soltar o valor encerra o leitor.
pub struct TerminalSession {
    writer: Arc<ChannelWriteHalf<Msg>>,
    events: mpsc::Receiver<TerminalEvent>,
    activity: Arc<Activity>,
    reader: JoinHandle<()>,
    credit: Option<Arc<Semaphore>>,
}

impl fmt::Debug for TerminalSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalSession")
            .field("idle_ms", &self.activity.idle_for().as_millis())
            .finish_non_exhaustive()
    }
}

impl TerminalSession {
    pub(crate) fn start(
        channel: Channel<Msg>,
        idle: Option<Duration>,
        auditor: Auditor,
        credit: Option<Arc<Semaphore>>,
    ) -> Self {
        let (reader, writer) = channel.split();
        let writer = Arc::new(writer);
        let activity = Arc::new(Activity::new());
        // Fila limitada: se a UI não consome, o leitor para e o controle de fluxo do SSH segura o
        // servidor, em vez de acumular saída sem limite na memória.
        let (tx, events) = mpsc::channel(256);
        let reader = tokio::spawn(read_loop(
            reader,
            Arc::clone(&writer),
            Arc::clone(&activity),
            idle,
            tx,
            auditor,
            credit.clone(),
        ));
        Self {
            writer,
            events,
            activity,
            reader,
            credit,
        }
    }

    pub fn writer(&self) -> TerminalWriter {
        TerminalWriter {
            writer: Arc::clone(&self.writer),
            activity: Arc::clone(&self.activity),
        }
    }

    pub async fn write(&self, data: &[u8]) -> Result<(), SshError> {
        self.writer().write(data).await
    }

    pub async fn resize(&self, size: TerminalSize) -> Result<(), SshError> {
        self.writer().resize(size).await
    }

    /// `None` depois do `Closed`.
    pub async fn next_event(&mut self) -> Option<TerminalEvent> {
        self.events.recv().await
    }

    /// Espera `op` (SFTP, escrita) entregando a `deliver` os eventos do terminal que chegam enquanto
    /// isso. Com a saída parada, o leitor fica sem crédito, o russh deixa de entregar todos os canais
    /// da conexão (a resposta do SFTP, o ajuste de janela da escrita) e `op` não terminaria.
    pub async fn drive<T>(
        &mut self,
        op: impl Future<Output = T>,
        mut deliver: impl FnMut(TerminalEvent),
    ) -> T {
        let mut op = std::pin::pin!(op);
        loop {
            tokio::select! {
                result = &mut op => return result,
                event = self.events.recv() => match event {
                    Some(event) => deliver(event),
                    None => return op.await,
                },
            }
        }
    }

    pub async fn close(mut self) {
        let _ = self.writer.eof().await;
        let _ = self.writer.close().await;
        // O leitor pode estar parado sem crédito ou com a fila cheia (ninguém mais lê): fechar os
        // dois o acorda, senão o fechamento esperava o prazo inteiro.
        if let Some(credit) = &self.credit {
            credit.close();
        }
        self.events.close();
        // Servidor que não fecha o canal não segura a UI: o Drop aborta o leitor.
        let _ = tokio::time::timeout(Duration::from_secs(5), &mut self.reader).await;
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

async fn read_loop(
    mut reader: ChannelReadHalf,
    writer: Arc<ChannelWriteHalf<Msg>>,
    activity: Arc<Activity>,
    idle: Option<Duration>,
    tx: mpsc::Sender<TerminalEvent>,
    auditor: Auditor,
    credit: Option<Arc<Semaphore>>,
) {
    let reason = loop {
        let message = match idle {
            None => reader.wait().await,
            Some(limit) => {
                let remaining = limit.saturating_sub(activity.idle_for());
                match tokio::time::timeout(remaining, reader.wait()).await {
                    Ok(message) => message,
                    Err(_) if activity.idle_for() >= limit => {
                        auditor.audit(SshAuditKind::IdleTimeout, |r| {
                            r.code = Some(ReasonCode::SessionIdle);
                        });
                        let _ = writer.eof().await;
                        let _ = writer.close().await;
                        break Some(ReasonCode::SessionIdle);
                    }
                    // Houve escrita durante a espera: recalcula o prazo.
                    Err(_) => continue,
                }
            }
        };
        let event = match message {
            Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => {
                activity.touch();
                // Sem crédito a UI ainda não levou a saída anterior: parado aqui, o canal enche e o
                // controle de fluxo do SSH segura o servidor.
                if let Some(credit) = &credit {
                    let bytes = u32::try_from(data.len()).unwrap_or(u32::MAX);
                    match credit.acquire_many(bytes).await {
                        Ok(permit) => permit.forget(),
                        Err(_) => break None,
                    }
                }
                TerminalEvent::Output(data.to_vec())
            }
            Some(ChannelMsg::ExitStatus { exit_status }) => TerminalEvent::Exited {
                status: Some(exit_status),
                signal: None,
            },
            Some(ChannelMsg::ExitSignal { signal_name, .. }) => TerminalEvent::Exited {
                status: None,
                signal: Some(format!("{signal_name:?}")),
            },
            // PTY ou shell recusados: sem eles não há terminal utilizável.
            Some(ChannelMsg::Failure) => break Some(ReasonCode::Protocol),
            Some(ChannelMsg::Close) | None => break None,
            Some(_) => continue,
        };
        if tx.send(event).await.is_err() {
            break None;
        }
    };
    auditor.audit(SshAuditKind::TerminalClosed, |r| r.code = reason);
    let _ = tx.send(TerminalEvent::Closed { reason }).await;
}
