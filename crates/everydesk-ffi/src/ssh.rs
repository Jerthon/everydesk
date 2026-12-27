//! Terminal SSH/SFTP na UI (tela 6) sobre o crate everydesk-ssh.
//!
//! Cada terminal roda numa tarefa dona da sessão SSH: a UI manda comandos (escrever,
//! redimensionar, SFTP) por canal e recebe a saída como eventos. Assim a fila limitada do terminal
//! mantém a contrapressão do SSH e nenhuma trava fica presa num `await`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use everydesk_core::policy::PolicyProfile;
use everydesk_ssh::{
    HostKeyRequest, PasswordRequest, PromptedPassword, RemoteEntry, SftpClient, SshAuthMethod,
    SshConnector, SshError, SshEvent, SshPolicy, SshProfile, SshProfileStore, SshPrompt,
    TerminalEvent, TerminalSize, TransferReport,
};
use serde::Serialize;
use tokio::sync::{Semaphore, mpsc, oneshot};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::api::{FfiError, FfiEvent};
use crate::broker::{EventQueue, Pending, lock};
use crate::state::FfiCore;

type Reply<T> = oneshot::Sender<Result<T, SshError>>;

enum TermCmd {
    Write(Vec<u8>),
    Resize(TerminalSize),
    List(String, Reply<Vec<RemoteEntry>>),
    Download(String, PathBuf, Reply<TransferReport>),
    Upload(PathBuf, String, Reply<TransferReport>),
    Close,
}

fn ssh_error(error: &SshError) -> FfiError {
    let mut e = FfiError::coded(error.code());
    // O texto do erro do crate já é seguro (sem segredo); acrescenta o detalhe ao do catálogo.
    e.message = error.to_string();
    e
}

/// Pergunta à pessoa pela fila de eventos; a resposta volta por `ssh_answer_*`.
#[derive(Debug)]
pub(crate) struct SshPromptBroker {
    queue: Arc<EventQueue>,
    next: AtomicU64,
    host_keys: Mutex<HashMap<u64, oneshot::Sender<bool>>>,
    passwords: Mutex<HashMap<u64, oneshot::Sender<Option<PromptedPassword>>>>,
}

#[async_trait]
impl SshPrompt for SshPromptBroker {
    async fn confirm_host_key(&self, request: HostKeyRequest) -> bool {
        let prompt_id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&self.host_keys).insert(prompt_id, tx);
        // O conector larga a espera no prazo dele ou no cancelamento; o pedido sai junto.
        let _pending = Pending {
            map: &self.host_keys,
            id: prompt_id,
        };
        self.queue.push(FfiEvent::SshHostKeyRequested {
            prompt_id,
            profile_id: request.profile_id.to_string(),
            profile_name: request.profile_name,
            host: request.host,
            port: request.port,
            algorithm: request.presented.algorithm,
            fingerprint: request.presented.fingerprint,
        });
        rx.await.unwrap_or(false)
    }

    async fn password(&self, request: PasswordRequest) -> Option<PromptedPassword> {
        let prompt_id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&self.passwords).insert(prompt_id, tx);
        let _pending = Pending {
            map: &self.passwords,
            id: prompt_id,
        };
        let reason = serde_json::to_value(request.reason)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        self.queue.push(FfiEvent::SshPasswordRequested {
            prompt_id,
            profile_id: request.profile_id.to_string(),
            profile_name: request.profile_name,
            reason,
            can_remember: request.can_remember,
        });
        rx.await.ok().flatten()
    }
}

/// Saída de um terminal a caminho da UI. Cheio, o leitor do canal para até a UI levar, e o controle
/// de fluxo do SSH segura o servidor; cabe com folga um pacote do russh (até 256 KiB).
const TERMINAL_OUTPUT_MAX: usize = 1024 * 1024;

#[derive(Debug)]
pub(crate) struct SshState {
    store: SshProfileStore,
    prompts: Arc<SshPromptBroker>,
    terminals: Mutex<HashMap<u64, mpsc::UnboundedSender<TermCmd>>>,
    next_terminal: AtomicU64,
}

impl std::fmt::Debug for TermCmd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Bytes do terminal podem ter senha digitada: em log só o tipo.
        f.write_str(match self {
            Self::Write(_) => "Write",
            Self::Resize(_) => "Resize",
            Self::List(..) => "List",
            Self::Download(..) => "Download",
            Self::Upload(..) => "Upload",
            Self::Close => "Close",
        })
    }
}

impl SshState {
    pub fn open(root: &std::path::Path, queue: Arc<EventQueue>) -> Result<Self, FfiError> {
        let store = SshProfileStore::open(root).map_err(|e| FfiError::internal(e.to_string()))?;
        Ok(Self {
            store,
            prompts: Arc::new(SshPromptBroker {
                queue,
                next: AtomicU64::new(1),
                host_keys: Mutex::new(HashMap::new()),
                passwords: Mutex::new(HashMap::new()),
            }),
            terminals: Mutex::new(HashMap::new()),
            next_terminal: AtomicU64::new(1),
        })
    }

    /// Sem o remetente, cada terminal se encerra como no `TermCmd::Close`.
    pub fn close_all(&self) {
        lock(&self.terminals).clear();
    }
}

#[derive(Debug, Serialize)]
struct Report {
    direction: String,
    bytes: u64,
    sha256: String,
}

fn report(r: TransferReport) -> serde_json::Value {
    let direction = serde_json::to_value(r.direction)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    serde_json::json!(Report {
        direction,
        bytes: r.bytes,
        sha256: r.sha256,
    })
}

fn parse_id(value: &str) -> Result<Uuid, FfiError> {
    Uuid::parse_str(value.trim()).map_err(|_| FfiError::invalid("id de perfil SSH inválido"))
}

impl FfiCore {
    fn ssh_policy(&self) -> SshPolicy {
        let profile = match serde_json::from_str::<serde_json::Value>(
            &self.get_settings_json().unwrap_or_default(),
        )
        .ok()
        .and_then(|v| v["policy"].as_str().map(str::to_owned))
        .as_deref()
        {
            Some("corporate") => PolicyProfile::Corporate,
            _ => PolicyProfile::Personal,
        };
        SshPolicy::defaults(profile)
    }

    fn ssh_profile(&self, profile_id: &str) -> Result<SshProfile, FfiError> {
        self.ssh
            .store
            .get(parse_id(profile_id)?)
            .map_err(|e| FfiError::invalid(e.to_string()))
    }

    pub fn ssh_list_profiles_json(&self) -> Result<String, FfiError> {
        let profiles = self
            .ssh
            .store
            .list()
            .map_err(|e| FfiError::internal(e.to_string()))?;
        serde_json::to_string(&profiles).map_err(|e| FfiError::internal(e.to_string()))
    }

    pub fn ssh_new_profile_json(
        &self,
        name: &str,
        host: &str,
        username: &str,
        auth: &str,
    ) -> Result<String, FfiError> {
        let auth = match auth {
            "private_key" => SshAuthMethod::PrivateKey,
            _ => SshAuthMethod::Password,
        };
        serde_json::to_string(&SshProfile::new(name, host, username, auth))
            .map_err(|e| FfiError::internal(e.to_string()))
    }

    pub fn ssh_save_profile_json(&self, json: &str) -> Result<String, FfiError> {
        let mut profile: SshProfile =
            serde_json::from_str(json).map_err(|e| FfiError::invalid(e.to_string()))?;
        // A cópia da UI pode ser anterior ao primeiro acesso: sem o pin, a troca de chave viraria
        // pergunta em vez de recusa. O pin só sai por `forget_host_key`; outro host:porta é outro
        // servidor e parte sem pin.
        if profile.host_key.is_none()
            && let Ok(stored) = self.ssh.store.get(profile.id)
            && stored.host == profile.host
            && stored.port == profile.port
        {
            profile.host_key = stored.host_key;
        }
        profile
            .validate()
            .map_err(|e| FfiError::invalid(e.to_string()))?;
        self.ssh
            .store
            .save(&profile)
            .map_err(|e| FfiError::internal(e.to_string()))?;
        Ok(profile.id.to_string())
    }

    /// Apaga também o segredo: credencial órfã no cofre é risco sem utilidade.
    pub fn ssh_delete_profile(&self, profile_id: &str) -> Result<(), FfiError> {
        let id = parse_id(profile_id)?;
        self.ssh
            .store
            .delete(id)
            .map_err(|e| FfiError::invalid(e.to_string()))?;
        if let Err(e) = everydesk_ssh::forget_secret(self.vault.as_ref(), id) {
            tracing::warn!(erro = %e, "segredo SSH não removido do cofre");
        }
        Ok(())
    }

    pub fn ssh_store_password(&self, profile_id: &str, password: &str) -> Result<(), FfiError> {
        let profile = self.ssh_profile(profile_id)?;
        everydesk_ssh::store_password(self.vault.as_ref(), &profile, password)
            .map_err(|e| ssh_error(&e))
    }

    pub fn ssh_import_key(
        &self,
        profile_id: &str,
        pem: &str,
        passphrase: Option<&str>,
    ) -> Result<String, FfiError> {
        let profile = self.ssh_profile(profile_id)?;
        everydesk_ssh::import_private_key(self.vault.as_ref(), &profile, pem, passphrase)
            .map_err(|e| ssh_error(&e))
    }

    pub fn ssh_generate_key(&self, profile_id: &str) -> Result<String, FfiError> {
        let profile = self.ssh_profile(profile_id)?;
        everydesk_ssh::generate_ed25519(self.vault.as_ref(), &profile).map_err(|e| ssh_error(&e))
    }

    pub fn ssh_forget_secret(&self, profile_id: &str) -> Result<(), FfiError> {
        everydesk_ssh::forget_secret(self.vault.as_ref(), parse_id(profile_id)?)
            .map_err(|e| ssh_error(&e))
    }

    /// Conecta em segundo plano e devolve o id do terminal; o resto chega por eventos.
    pub fn ssh_connect(&self, profile_id: &str, cols: u32, rows: u32) -> Result<u64, FfiError> {
        let id = parse_id(profile_id)?;
        let terminal_id = self.ssh.next_terminal.fetch_add(1, Ordering::Relaxed);
        let (tx, mut commands) = mpsc::unbounded_channel();
        lock(&self.ssh.terminals).insert(terminal_id, tx);
        let connector = SshConnector::new(
            Arc::clone(&self.vault),
            self.ssh.store.clone(),
            self.ssh_policy(),
            Arc::clone(&self.ssh.prompts) as Arc<dyn SshPrompt>,
        );
        let queue = Arc::clone(&self.queue);
        self.runtime.spawn(async move {
            let (events_tx, mut events_rx) = mpsc::unbounded_channel();
            let forward_queue = Arc::clone(&queue);
            let forward = tokio::spawn(async move {
                while let Some(event) = events_rx.recv().await {
                    let mapped = match event {
                        SshEvent::HostKeyPinned { fingerprint } => {
                            Some(FfiEvent::SshHostKeyPinned {
                                terminal_id,
                                fingerprint,
                            })
                        }
                        SshEvent::HostKeyRejected { code, presented } => {
                            Some(FfiEvent::SshHostKeyRejected {
                                terminal_id,
                                code: code.code().to_owned(),
                                algorithm: presented.algorithm,
                                fingerprint: presented.fingerprint,
                            })
                        }
                        SshEvent::Warning { code, message } => Some(FfiEvent::SshWarning {
                            terminal_id,
                            code: code.code().to_owned(),
                            message,
                        }),
                        SshEvent::Authenticated | SshEvent::Audit(_) => None,
                    };
                    if let Some(e) = mapped {
                        forward_queue.push(e);
                    }
                }
            });
            let session = match connector.connect(id, events_tx).await {
                Ok(s) => s,
                Err(e) => {
                    let e = ssh_error(&e);
                    queue.push(FfiEvent::SshClosed {
                        terminal_id,
                        code: e.code,
                        message: Some(e.message),
                    });
                    forward.abort();
                    return;
                }
            };
            let credit = Arc::new(Semaphore::new(TERMINAL_OUTPUT_MAX));
            let mut terminal = match session
                .open_terminal(TerminalSize::new(cols, rows), Some(Arc::clone(&credit)))
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    let e = ssh_error(&e);
                    queue.push(FfiEvent::SshClosed {
                        terminal_id,
                        code: e.code,
                        message: Some(e.message),
                    });
                    session.disconnect().await;
                    return;
                }
            };
            queue.push(FfiEvent::SshConnected { terminal_id });
            let writer = terminal.writer();
            let mut out = TerminalOutput {
                terminal_id,
                queue: &queue,
                credit: &credit,
                closed: None,
            };
            let mut sftp: Option<SftpClient> = None;
            // Escrita e SFTP esperam com `drive`: a saída continua indo à fila enquanto isso, senão
            // o russh parava a conexão inteira e o SFTP caía por prazo (ou a escrita nunca voltava).
            let closed = loop {
                if let Some(reason) = out.closed.take() {
                    break reason;
                }
                tokio::select! {
                    event = terminal.next_event() => match event {
                        Some(event) => out.deliver(event),
                        None => break None,
                    },
                    command = commands.recv() => match command {
                        Some(TermCmd::Write(data)) => {
                            let written = terminal.drive(writer.write(&data), |e| out.deliver(e));
                            if let Err(e) = written.await {
                                break Some(e.code().code().to_owned());
                            }
                        }
                        Some(TermCmd::Resize(size)) => {
                            let _ = terminal.drive(writer.resize(size), |e| out.deliver(e)).await;
                        }
                        Some(TermCmd::List(path, reply)) => {
                            let op = async { sftp_client(&session, &mut sftp).await?.list(&path).await };
                            let _ = reply.send(terminal.drive(op, |e| out.deliver(e)).await);
                        }
                        Some(TermCmd::Download(remote, local, reply)) => {
                            let op = async {
                                sftp_client(&session, &mut sftp).await?.download(&remote, &local).await
                            };
                            let _ = reply.send(terminal.drive(op, |e| out.deliver(e)).await);
                        }
                        Some(TermCmd::Upload(local, remote, reply)) => {
                            let op = async {
                                sftp_client(&session, &mut sftp).await?.upload(&local, &remote).await
                            };
                            let _ = reply.send(terminal.drive(op, |e| out.deliver(e)).await);
                        }
                        Some(TermCmd::Close) | None => {
                            terminal.close().await;
                            break None;
                        }
                    },
                }
            };
            if let Some(client) = sftp.take() {
                client.close().await;
            }
            session.disconnect().await;
            queue.push(FfiEvent::SshClosed {
                terminal_id,
                code: closed,
                message: None,
            });
            forward.abort();
        });
        Ok(terminal_id)
    }

    fn ssh_send(&self, terminal_id: u64, command: TermCmd) -> Result<(), FfiError> {
        let terminals = lock(&self.ssh.terminals);
        let sender = terminals
            .get(&terminal_id)
            .ok_or_else(|| FfiError::invalid("terminal inexistente ou encerrado"))?;
        sender
            .send(command)
            .map_err(|_| FfiError::invalid("terminal encerrado"))
    }

    pub fn ssh_write(&self, terminal_id: u64, data_base64: &str) -> Result<(), FfiError> {
        let data = STANDARD
            .decode(data_base64)
            .map_err(|_| FfiError::invalid("dados em base64 inválidos"))?;
        self.ssh_send(terminal_id, TermCmd::Write(data))
    }

    pub fn ssh_resize(&self, terminal_id: u64, cols: u32, rows: u32) -> Result<(), FfiError> {
        self.ssh_send(terminal_id, TermCmd::Resize(TerminalSize::new(cols, rows)))
    }

    pub fn ssh_close(&self, terminal_id: u64) -> Result<(), FfiError> {
        let result = self.ssh_send(terminal_id, TermCmd::Close);
        lock(&self.ssh.terminals).remove(&terminal_id);
        result
    }

    pub fn ssh_answer_host_key(&self, prompt_id: u64, accept: bool) -> Result<(), FfiError> {
        lock(&self.ssh.prompts.host_keys)
            .remove(&prompt_id)
            .ok_or_else(|| FfiError::invalid("pedido inexistente ou vencido"))?
            .send(accept)
            .map_err(|_| FfiError::invalid("pedido vencido"))
    }

    pub fn ssh_answer_password(
        &self,
        prompt_id: u64,
        password: Option<Zeroizing<String>>,
        remember: bool,
    ) -> Result<(), FfiError> {
        let answer = password.map(|password| PromptedPassword { password, remember });
        lock(&self.ssh.prompts.passwords)
            .remove(&prompt_id)
            .ok_or_else(|| FfiError::invalid("pedido inexistente ou vencido"))?
            .send(answer)
            .map_err(|_| FfiError::invalid("pedido vencido"))
    }

    fn ssh_wait<T>(
        &self,
        terminal_id: u64,
        make: impl FnOnce(Reply<T>) -> TermCmd,
    ) -> Result<T, FfiError> {
        let (tx, rx) = oneshot::channel();
        self.ssh_send(terminal_id, make(tx))?;
        self.runtime
            .block_on(rx)
            .map_err(|_| FfiError::invalid("terminal encerrado"))?
            .map_err(|e| ssh_error(&e))
    }

    pub fn sftp_list_json(&self, terminal_id: u64, path: &str) -> Result<String, FfiError> {
        let entries = self.ssh_wait(terminal_id, |reply| TermCmd::List(path.to_owned(), reply))?;
        serde_json::to_string(&entries).map_err(|e| FfiError::internal(e.to_string()))
    }

    pub fn sftp_download(
        &self,
        terminal_id: u64,
        remote: &str,
        local: &str,
    ) -> Result<serde_json::Value, FfiError> {
        let r = self.ssh_wait(terminal_id, |reply| {
            TermCmd::Download(remote.to_owned(), PathBuf::from(local), reply)
        })?;
        Ok(report(r))
    }

    pub fn sftp_upload(
        &self,
        terminal_id: u64,
        local: &str,
        remote: &str,
    ) -> Result<serde_json::Value, FfiError> {
        let r = self.ssh_wait(terminal_id, |reply| {
            TermCmd::Upload(PathBuf::from(local), remote.to_owned(), reply)
        })?;
        Ok(report(r))
    }
}

/// O `Closed` fica guardado para o laço encerrar depois do comando em andamento.
struct TerminalOutput<'a> {
    terminal_id: u64,
    queue: &'a Arc<EventQueue>,
    credit: &'a Arc<Semaphore>,
    closed: Option<Option<String>>,
}

impl TerminalOutput<'_> {
    fn deliver(&mut self, event: TerminalEvent) {
        let terminal_id = self.terminal_id;
        match event {
            TerminalEvent::Output(data) => self.queue.push_output(terminal_id, data, self.credit),
            TerminalEvent::Exited { status, signal } => self.queue.push(FfiEvent::SshExited {
                terminal_id,
                status,
                signal,
            }),
            TerminalEvent::Closed { reason } => {
                self.closed = Some(reason.map(|r| r.code().to_owned()));
            }
        }
    }
}

async fn sftp_client<'a>(
    session: &everydesk_ssh::SshSession,
    slot: &'a mut Option<SftpClient>,
) -> Result<&'a SftpClient, SshError> {
    if slot.is_none() {
        *slot = Some(session.open_sftp().await?);
    }
    slot.as_ref().ok_or(SshError::Cancelled)
}

#[cfg(test)]
mod tests {
    use everydesk_client_core::MemoryVault;
    use everydesk_rdp::fake::{FakeEngine, FakeScript};
    use everydesk_ssh::HostKeyPin;

    use super::*;

    #[tokio::test]
    async fn abandoned_questions_leave_nothing_pending() {
        let broker = SshPromptBroker {
            queue: Arc::new(EventQueue::new(16)),
            next: AtomicU64::new(1),
            host_keys: Mutex::new(HashMap::new()),
            passwords: Mutex::new(HashMap::new()),
        };
        let patience = std::time::Duration::from_millis(10);
        let host_key = HostKeyRequest {
            profile_id: Uuid::nil(),
            profile_name: "srv".to_owned(),
            host: "srv.lan".to_owned(),
            port: 22,
            presented: everydesk_ssh::HostKeyInfo {
                algorithm: "ssh-ed25519".to_owned(),
                fingerprint: "SHA256:x".to_owned(),
                sha256_hex: "ab".repeat(32),
            },
        };
        // O conector desiste da pergunta pelo prazo dele ou pelo cancelamento da conexão.
        let _ = tokio::time::timeout(patience, broker.confirm_host_key(host_key)).await;
        let password = PasswordRequest {
            profile_id: Uuid::nil(),
            profile_name: "srv".to_owned(),
            reason: everydesk_ssh::PasswordReason::Missing,
            can_remember: true,
        };
        let _ = tokio::time::timeout(patience, broker.password(password)).await;
        assert!(lock(&broker.host_keys).is_empty());
        assert!(lock(&broker.passwords).is_empty());
    }

    #[test]
    fn terminal_commands_never_log_bytes() {
        assert_eq!(format!("{:?}", TermCmd::Write(b"senha".to_vec())), "Write");
    }

    #[test]
    fn saving_a_stale_copy_keeps_the_pinned_host_key() {
        let dir = tempfile::tempdir().unwrap();
        let core = FfiCore::open(
            Some(dir.path().to_owned()),
            Arc::new(FakeEngine::new(FakeScript::default())),
            Arc::new(MemoryVault::new()),
        )
        .unwrap();
        let new = core
            .ssh_new_profile_json("srv", "srv.lan", "maria", "password")
            .unwrap();
        let id = parse_id(&core.ssh_save_profile_json(&new).unwrap()).unwrap();
        // A tela guarda a lista carregada antes do primeiro acesso, que fixa a chave (TOFU).
        let list: serde_json::Value =
            serde_json::from_str(&core.ssh_list_profiles_json().unwrap()).unwrap();
        let mut stale = list[0].clone();
        let pin = HostKeyPin {
            algorithm: "ssh-ed25519".to_owned(),
            sha256: "ab".repeat(32),
        };
        core.ssh.store.pin_host_key(id, pin.clone()).unwrap();

        stale["name"] = "renomeado".into();
        core.ssh_save_profile_json(&stale.to_string()).unwrap();
        let saved = core.ssh.store.get(id).unwrap();
        assert_eq!(saved.name, "renomeado");
        assert_eq!(saved.host_key, Some(pin));

        stale["host"] = "outro.lan".into();
        core.ssh_save_profile_json(&stale.to_string()).unwrap();
        assert_eq!(core.ssh.store.get(id).unwrap().host_key, None);
    }
}
