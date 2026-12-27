use std::collections::{HashMap, VecDeque};
use std::mem::Discriminant;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use everydesk_client_core::{CredentialRequest, PinRequest, PromptedCredential, UserPrompt};
use everydesk_core::Identity;
use tokio::sync::{Semaphore, oneshot};
use zeroize::Zeroizing;

use crate::api::{FfiError, FfiEvent};
use crate::convert::{namespace_name, prompt_reason_name, target_name};

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Fila de eventos para a UI. Limitada: se a UI parar de consumir, os mais antigos saem, e o
/// processo não cresce sem fim. A saída de um terminal SSH entra como um marcador que junta os
/// bytes até a UI levar: uma enxurrada ocupa uma entrada, não a fila, e não empurra para fora os
/// eventos das outras conexões. Cursor e texto copiado no host valem só pelo último: o pendente
/// é trocado pelo novo, e o host não enche a fila com cópias de centenas de KB.
pub(crate) struct EventQueue {
    inner: Mutex<Inner>,
    ready: Condvar,
    capacity: usize,
}

impl std::fmt::Debug for EventQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Eventos levam saída de terminal e área de transferência: fora do `Debug`.
        f.debug_struct("EventQueue")
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct Inner {
    entries: VecDeque<Entry>,
    /// Sequência da primeira entrada; a posição de um marcador é a sequência dele menos esta.
    first: u64,
    /// Marcador de cada terminal que ainda aceita bytes: nenhum evento dele entrou depois.
    open: HashMap<u64, u64>,
    /// Sequência do cursor ou do texto copiado ainda pendente de cada conexão.
    latest: HashMap<(u64, Discriminant<FfiEvent>), u64>,
}

/// Eventos em que só o último importa; a chave junta a conexão e o tipo.
fn latest_only(event: &FfiEvent) -> Option<(u64, Discriminant<FfiEvent>)> {
    match event {
        FfiEvent::Cursor { connection_id, .. } | FfiEvent::ClipboardText { connection_id, .. } => {
            Some((*connection_id, std::mem::discriminant(event)))
        }
        _ => None,
    }
}

enum Entry {
    Event(FfiEvent),
    /// Vira `SshOutput` com os bytes juntados ao sair; o crédito volta ao leitor do terminal.
    Output {
        terminal_id: u64,
        data: Vec<u8>,
        credit: Arc<Semaphore>,
    },
}

impl Inner {
    fn pop_front(&mut self) -> Option<Entry> {
        let entry = self.entries.pop_front()?;
        if let Entry::Output {
            terminal_id,
            data,
            credit,
        } = &entry
        {
            if self.open.get(terminal_id) == Some(&self.first) {
                self.open.remove(terminal_id);
            }
            credit.add_permits(data.len());
        }
        if let Entry::Event(event) = &entry
            && let Some(key) = latest_only(event)
            && self.latest.get(&key) == Some(&self.first)
        {
            self.latest.remove(&key);
        }
        self.first += 1;
        Some(entry)
    }
}

impl EventQueue {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            ready: Condvar::new(),
            capacity,
        }
    }

    pub fn push(&self, event: FfiEvent) {
        let mut inner = lock(&self.inner);
        // Saída que chegar depois não pode passar à frente deste evento do mesmo terminal.
        if let Some(terminal_id) = event.ssh_terminal() {
            inner.open.remove(&terminal_id);
        }
        let Some(key) = latest_only(&event) else {
            self.append(&mut inner, Entry::Event(event));
            return;
        };
        let Inner {
            entries,
            first,
            latest,
            ..
        } = &mut *inner;
        if let Some(seq) = latest.get(&key)
            && let Some(pending) = usize::try_from(seq - *first)
                .ok()
                .and_then(|index| entries.get_mut(index))
        {
            *pending = Entry::Event(event);
            return;
        }
        let seq = *first + entries.len() as u64;
        self.append(&mut inner, Entry::Event(event));
        inner.latest.insert(key, seq);
    }

    /// Saída de um terminal SSH, já descontada de `credit` pelo leitor do canal.
    pub fn push_output(&self, terminal_id: u64, data: Vec<u8>, credit: &Arc<Semaphore>) {
        let mut inner = lock(&self.inner);
        let Inner {
            entries,
            first,
            open,
            ..
        } = &mut *inner;
        if let Some(seq) = open.get(&terminal_id)
            && let Some(Entry::Output { data: pending, .. }) = usize::try_from(seq - *first)
                .ok()
                .and_then(|index| entries.get_mut(index))
        {
            pending.extend_from_slice(&data);
            return;
        }
        let seq = *first + entries.len() as u64;
        self.append(
            &mut inner,
            Entry::Output {
                terminal_id,
                data,
                credit: Arc::clone(credit),
            },
        );
        inner.open.insert(terminal_id, seq);
    }

    fn append(&self, inner: &mut Inner, entry: Entry) {
        if inner.entries.len() >= self.capacity {
            inner.pop_front();
            tracing::warn!("fila de eventos da UI cheia; evento mais antigo descartado");
        }
        inner.entries.push_back(entry);
        self.ready.notify_all();
    }

    /// Bloqueia até haver evento ou estourar o prazo; chamada fora da thread de UI.
    pub fn poll(&self, max: usize, timeout: Duration) -> Vec<FfiEvent> {
        let inner = lock(&self.inner);
        let (mut inner, _) = self
            .ready
            .wait_timeout_while(inner, timeout, |i| i.entries.is_empty())
            .unwrap_or_else(PoisonError::into_inner);
        let count = inner.entries.len().min(max.max(1));
        let taken: Vec<Entry> = (0..count).filter_map(|_| inner.pop_front()).collect();
        // O base64 de até um teto de saída não segura quem está produzindo.
        drop(inner);
        taken
            .into_iter()
            .map(|entry| match entry {
                Entry::Event(event) => event,
                Entry::Output {
                    terminal_id, data, ..
                } => FfiEvent::SshOutput {
                    terminal_id,
                    data: STANDARD.encode(data),
                },
            })
            .collect()
    }
}

/// Ponte entre o núcleo (que espera a resposta) e a UI (que responde por id). Pedidos sem
/// resposta expiram, para uma tela fechada não segurar a conexão para sempre.
#[derive(Debug)]
pub(crate) struct PromptBroker {
    queue: Arc<EventQueue>,
    next: AtomicU64,
    credentials: Mutex<HashMap<u64, oneshot::Sender<Option<PromptedCredential>>>>,
    pins: Mutex<HashMap<u64, oneshot::Sender<bool>>>,
    timeout: Duration,
}

/// Remove o pedido pendente quando a espera termina por qualquer caminho, inclusive cancelamento.
pub(crate) struct Pending<'a, T> {
    pub map: &'a Mutex<HashMap<u64, T>>,
    pub id: u64,
}

impl<T> Drop for Pending<'_, T> {
    fn drop(&mut self) {
        lock(self.map).remove(&self.id);
    }
}

impl PromptBroker {
    pub fn new(queue: Arc<EventQueue>, timeout: Duration) -> Self {
        Self {
            queue,
            next: AtomicU64::new(1),
            credentials: Mutex::new(HashMap::new()),
            pins: Mutex::new(HashMap::new()),
            timeout,
        }
    }

    pub fn answer_credentials(
        &self,
        prompt_id: u64,
        username: &str,
        password: Zeroizing<String>,
        remember: bool,
    ) -> Result<(), FfiError> {
        let identity = Identity::parse(username).map_err(|e| FfiError::invalid(e.to_string()))?;
        let sender = lock(&self.credentials)
            .remove(&prompt_id)
            .ok_or_else(|| FfiError::invalid("pedido de credencial inexistente ou expirado"))?;
        // Receptor ausente: a conexão já desistiu; a senha é descartada (e apagada) aqui mesmo.
        let _ = sender.send(Some(PromptedCredential {
            identity,
            password,
            remember,
        }));
        Ok(())
    }

    pub fn cancel_credentials(&self, prompt_id: u64) -> Result<(), FfiError> {
        let sender = lock(&self.credentials)
            .remove(&prompt_id)
            .ok_or_else(|| FfiError::invalid("pedido de credencial inexistente ou expirado"))?;
        let _ = sender.send(None);
        Ok(())
    }

    pub fn answer_pin(&self, prompt_id: u64, pin: bool) -> Result<(), FfiError> {
        let sender = lock(&self.pins)
            .remove(&prompt_id)
            .ok_or_else(|| FfiError::invalid("pedido de fixação inexistente ou expirado"))?;
        let _ = sender.send(pin);
        Ok(())
    }
}

#[async_trait]
impl UserPrompt for PromptBroker {
    async fn credentials(&self, request: CredentialRequest) -> Option<PromptedCredential> {
        let prompt_id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&self.credentials).insert(prompt_id, tx);
        let _pending = Pending {
            map: &self.credentials,
            id: prompt_id,
        };
        self.queue.push(FfiEvent::CredentialRequested {
            prompt_id,
            profile_id: request.profile_id.to_string(),
            profile_name: request.profile_name,
            namespace: namespace_name(request.namespace).to_owned(),
            suggested_username: request
                .suggested_identity
                .map(|i| i.as_entered().to_owned()),
            reason: prompt_reason_name(request.reason).to_owned(),
            can_remember: request.can_remember,
        });
        tokio::time::timeout(self.timeout, rx)
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
    }

    async fn confirm_pin(&self, request: PinRequest) -> bool {
        let prompt_id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&self.pins).insert(prompt_id, tx);
        let _pending = Pending {
            map: &self.pins,
            id: prompt_id,
        };
        self.queue.push(FfiEvent::CertificatePinRequested {
            prompt_id,
            profile_id: request.profile_id.to_string(),
            target: target_name(request.target).to_owned(),
            server_name: request.server_name,
            sha256: request.sha256,
            subject: request.subject,
            issuer: request.issuer,
            not_before_unix: request.not_before_unix,
            not_after_unix: request.not_after_unix,
        });
        tokio::time::timeout(self.timeout, rx)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(seq: u64) -> FfiEvent {
        FfiEvent::FrameReady {
            connection_id: 1,
            seq,
        }
    }

    #[test]
    fn queue_drops_oldest_when_full_and_polls_in_order() {
        let queue = EventQueue::new(2);
        queue.push(event(1));
        queue.push(event(2));
        queue.push(event(3));
        assert_eq!(queue.poll(10, Duration::ZERO), vec![event(2), event(3)]);
        assert!(queue.poll(10, Duration::from_millis(10)).is_empty());
    }

    fn cursor(connection_id: u64, kind: &str) -> FfiEvent {
        FfiEvent::Cursor {
            connection_id,
            kind: kind.to_owned(),
            image: None,
        }
    }

    fn clipboard(connection_id: u64, text: &str) -> FfiEvent {
        FfiEvent::ClipboardText {
            connection_id,
            text: text.to_owned(),
        }
    }

    /// O host decide quantas formas de cursor e quantos textos copiados manda, e cada um pesa até
    /// alguns MB: pendente, só o último de cada conexão ocupa a fila.
    #[test]
    fn pending_cursor_and_clipboard_keep_only_the_latest_per_connection() {
        let queue = EventQueue::new(10_000);
        for i in 0..1000 {
            queue.push(cursor(1, &i.to_string()));
            queue.push(clipboard(1, &i.to_string()));
        }
        queue.push(cursor(2, "outra"));
        queue.push(event(7));
        assert_eq!(
            queue.poll(100, Duration::ZERO),
            vec![
                cursor(1, "999"),
                clipboard(1, "999"),
                cursor(2, "outra"),
                event(7)
            ]
        );
        // Lido o anterior, o seguinte volta a ocupar o seu lugar.
        queue.push(clipboard(1, "novo"));
        assert_eq!(queue.poll(10, Duration::ZERO), vec![clipboard(1, "novo")]);

        // Descartado pela fila cheia, o pendente não deixa referência para trás.
        let full = EventQueue::new(2);
        full.push(cursor(1, "a"));
        full.push(event(1));
        full.push(event(2));
        full.push(cursor(1, "b"));
        assert_eq!(
            full.poll(10, Duration::ZERO),
            vec![event(2), cursor(1, "b")]
        );
    }

    fn output(terminal_id: u64, text: &str) -> FfiEvent {
        FfiEvent::SshOutput {
            terminal_id,
            data: STANDARD.encode(text),
        }
    }

    #[tokio::test]
    async fn terminal_flood_stays_in_one_capped_entry_and_spares_other_events() {
        const CAP: usize = 32 * 1024;
        const CHUNK: usize = 4 * 1024;
        const CHUNKS: u8 = 64;
        let queue = Arc::new(EventQueue::new(8));
        let credit = Arc::new(Semaphore::new(CAP));
        // Leitor do terminal como o do everydesk-ssh: só passa adiante o que cabe no crédito.
        let producer = tokio::spawn({
            let (queue, credit) = (Arc::clone(&queue), Arc::clone(&credit));
            async move {
                for i in 0..CHUNKS {
                    credit.acquire_many(CHUNK as u32).await.unwrap().forget();
                    queue.push_output(1, vec![i; CHUNK], &credit);
                }
            }
        });
        for connection_id in 0..5 {
            queue.push(FfiEvent::Closed { connection_id });
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !producer.is_finished(),
            "sem a UI levar, o leitor para no teto"
        );
        {
            let inner = lock(&queue.inner);
            assert_eq!(
                inner.entries.len(),
                6,
                "um marcador e os eventos das conexões"
            );
            let pending: usize = inner
                .entries
                .iter()
                .map(|entry| match entry {
                    Entry::Output { data, .. } => data.len(),
                    Entry::Event(_) => 0,
                })
                .sum();
            assert_eq!(pending, CAP);
        }

        let mut received = Vec::new();
        let mut others = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), async {
            while received.len() < usize::from(CHUNKS) * CHUNK {
                for event in queue.poll(128, Duration::ZERO) {
                    match event {
                        FfiEvent::SshOutput {
                            terminal_id: 1,
                            data,
                        } => received.extend(STANDARD.decode(data).unwrap()),
                        other => others.push(other),
                    }
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a saída inteira chega à UI");
        let sent: Vec<u8> = (0..CHUNKS).flat_map(|i| vec![i; CHUNK]).collect();
        assert!(received == sent, "saída fora de ordem ou incompleta");
        let closed: Vec<FfiEvent> = (0..5)
            .map(|connection_id| FfiEvent::Closed { connection_id })
            .collect();
        assert_eq!(others, closed);
        assert_eq!(credit.available_permits(), CAP);
    }

    #[test]
    fn output_never_passes_a_later_event_of_its_terminal() {
        let queue = EventQueue::new(16);
        let credit = Arc::new(Semaphore::new(0));
        let exited = FfiEvent::SshExited {
            terminal_id: 1,
            status: Some(0),
            signal: None,
        };
        let closed = FfiEvent::SshClosed {
            terminal_id: 1,
            code: None,
            message: None,
        };
        queue.push_output(1, b"a".to_vec(), &credit);
        queue.push(exited.clone());
        queue.push_output(1, b"b".to_vec(), &credit);
        queue.push_output(2, b"x".to_vec(), &credit);
        queue.push_output(1, b"c".to_vec(), &credit);
        queue.push(closed.clone());
        assert_eq!(
            queue.poll(16, Duration::ZERO),
            vec![
                output(1, "a"),
                exited,
                output(1, "bc"),
                output(2, "x"),
                closed
            ]
        );
    }

    #[test]
    fn evicted_output_returns_its_credit() {
        let queue = EventQueue::new(2);
        let credit = Arc::new(Semaphore::new(4));
        credit.try_acquire_many(4).unwrap().forget();
        queue.push_output(1, b"perd".to_vec(), &credit);
        queue.push(event(1));
        queue.push(event(2));
        assert_eq!(
            credit.available_permits(),
            4,
            "o leitor não fica preso por saída descartada"
        );
        queue.push_output(1, b"z".to_vec(), &credit);
        assert_eq!(
            queue.poll(8, Duration::ZERO),
            vec![event(2), output(1, "z")]
        );
    }

    #[test]
    fn answering_unknown_prompt_fails() {
        let broker = PromptBroker::new(Arc::new(EventQueue::new(8)), Duration::from_secs(1));
        assert!(broker.answer_pin(42, true).is_err());
        assert!(
            broker
                .answer_credentials(42, "maria", Zeroizing::new("x".to_owned()), false)
                .is_err()
        );
    }
}
