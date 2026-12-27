use std::borrow::Cow;
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use everydesk_client_core::{CredentialVault, VaultKey};
use everydesk_core::ReasonCode;
use russh::client::{self, Handle};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh::{Disconnect, Preferred};
use serde::Serialize;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit::{Auditor, SshAuditKind, SshEvent, SshEventSender};
use crate::credentials::vault_error;
use crate::error::SshError;
use crate::hostkey::{HostKeyDecision, HostKeyInfo, HostKeyPin, decide, preferred_host_keys};
use crate::policy::SshPolicy;
use crate::profile::{SshAuthMethod, SshProfile, SshProfileStore};
use crate::sftp::SftpClient;
use crate::terminal::{TerminalSession, TerminalSize};

/// Pedido de confiança no primeiro acesso (TOFU), com a impressão para conferência fora de banda.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostKeyRequest {
    pub profile_id: Uuid,
    pub profile_name: String,
    pub host: String,
    pub port: u16,
    pub presented: HostKeyInfo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordReason {
    Missing,
    Rejected,
    VaultUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PasswordRequest {
    pub profile_id: Uuid,
    pub profile_name: String,
    pub reason: PasswordReason,
    /// Falso com o cofre indisponível: a senha vale só para esta conexão.
    pub can_remember: bool,
}

pub struct PromptedPassword {
    pub password: Zeroizing<String>,
    pub remember: bool,
}

impl fmt::Debug for PromptedPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PromptedPassword")
            .field("password", &"<redigida>")
            .field("remember", &self.remember)
            .finish()
    }
}

/// Interação com a pessoa, sob demanda. O conector impõe tempo limite às duas perguntas.
#[async_trait]
pub trait SshPrompt: Send + Sync {
    /// Verdadeiro só se a pessoa confirmou ESTA impressão.
    async fn confirm_host_key(&self, request: HostKeyRequest) -> bool;

    /// `None` quando a pessoa cancela.
    async fn password(&self, request: PasswordRequest) -> Option<PromptedPassword>;
}

/// Execução sem interação (CI, laboratório): nunca confia em chave nova nem inventa senha.
#[derive(Debug, Default, Clone, Copy)]
pub struct NonInteractiveSsh;

#[async_trait]
impl SshPrompt for NonInteractiveSsh {
    async fn confirm_host_key(&self, _request: HostKeyRequest) -> bool {
        false
    }

    async fn password(&self, _request: PasswordRequest) -> Option<PromptedPassword> {
        None
    }
}

/// Prazo de rede que pausa enquanto a pessoa decide: a espera pela confirmação não pode estourar
/// o tempo de conexão, e um servidor lento não pode prender o cliente indefinidamente.
#[derive(Debug)]
struct Deadline(Mutex<Instant>);

impl Deadline {
    fn new(after: Duration) -> Self {
        Self(Mutex::new(Instant::now() + after))
    }

    fn extend(&self, after: Duration) {
        *lock(&self.0) = Instant::now() + after;
    }

    fn get(&self) -> Instant {
        *lock(&self.0)
    }
}

async fn within<F: Future>(deadline: &Deadline, future: F) -> Option<F::Output> {
    tokio::pin!(future);
    loop {
        let until = deadline.get();
        tokio::select! {
            output = &mut future => return Some(output),
            () = tokio::time::sleep_until(until) => {
                if deadline.get() <= Instant::now() {
                    return None;
                }
            }
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(work).await {
        Ok(value) => value,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

#[derive(Debug)]
enum Check {
    Pending,
    Accepted { info: HostKeyInfo, pinned_now: bool },
    Rejected { info: HostKeyInfo, code: ReasonCode },
}

/// Decide a chave do host durante o handshake: nenhuma credencial existe nesse ponto.
pub(crate) struct ClientHandler {
    pin: Option<HostKeyPin>,
    allow_tofu: bool,
    prompt: Arc<dyn SshPrompt>,
    request: HostKeyRequest,
    outcome: Arc<Mutex<Check>>,
    deadline: Arc<Deadline>,
    connect_timeout: Duration,
    prompt_budget: Duration,
}

impl fmt::Debug for ClientHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientHandler")
            .field("pinned", &self.pin.is_some())
            .field("allow_tofu", &self.allow_tofu)
            .finish_non_exhaustive()
    }
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let info = HostKeyInfo::from_presented(key);
        let verdict = match decide(self.pin.as_ref(), &info, self.allow_tofu) {
            HostKeyDecision::Accept => Ok(false),
            HostKeyDecision::Reject(code) => Err(code),
            HostKeyDecision::OfferPin => {
                let mut request = self.request.clone();
                request.presented = info.clone();
                self.deadline.extend(self.prompt_budget);
                let confirmed =
                    tokio::time::timeout(self.prompt_budget, self.prompt.confirm_host_key(request))
                        .await
                        .unwrap_or(false);
                self.deadline.extend(self.connect_timeout);
                if confirmed {
                    Ok(true)
                } else {
                    Err(ReasonCode::Cancelled)
                }
            }
        };
        let accepted = verdict.is_ok();
        *lock(&self.outcome) = match verdict {
            Ok(pinned_now) => Check::Accepted { info, pinned_now },
            Err(code) => Check::Rejected { info, code },
        };
        Ok(accepted)
    }
}

/// Abre sessões SSH de um perfil com a política e o cofre do cliente.
pub struct SshConnector {
    vault: Arc<dyn CredentialVault>,
    store: SshProfileStore,
    policy: SshPolicy,
    prompt: Arc<dyn SshPrompt>,
    connect_timeout: Duration,
    prompt_budget: Duration,
}

impl fmt::Debug for SshConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshConnector")
            .field("policy", &self.policy)
            .field("connect_timeout", &self.connect_timeout)
            .finish_non_exhaustive()
    }
}

impl SshConnector {
    pub fn new(
        vault: Arc<dyn CredentialVault>,
        store: SshProfileStore,
        policy: SshPolicy,
        prompt: Arc<dyn SshPrompt>,
    ) -> Self {
        Self {
            vault,
            store,
            policy,
            prompt,
            connect_timeout: Duration::from_secs(20),
            prompt_budget: Duration::from_secs(120),
        }
    }

    /// `connect` limita cada etapa de rede; `prompt` limita cada pergunta à pessoa.
    pub fn with_timeouts(mut self, connect: Duration, prompt: Duration) -> Self {
        self.connect_timeout = connect;
        self.prompt_budget = prompt;
        self
    }

    pub fn policy(&self) -> &SshPolicy {
        &self.policy
    }

    pub async fn connect(
        &self,
        profile_id: Uuid,
        events: SshEventSender,
    ) -> Result<SshSession, SshError> {
        if self.policy.validate().is_err() {
            return Err(SshError::Policy(ReasonCode::PolInvalid));
        }
        let store = self.store.clone();
        let profile = blocking(move || store.get(profile_id)).await?;
        let auditor = Auditor::new(profile.id, events);
        auditor.audit(SshAuditKind::ConnectRequested, |_| {});
        if !self.policy.terminal_allowed && !self.policy.sftp.enabled {
            let code = ReasonCode::SshTerminalForbidden;
            auditor.audit(SshAuditKind::TerminalDenied, |r| r.code = Some(code));
            return Err(SshError::Policy(code));
        }

        let mut handle = self.open(&profile, &auditor).await?;
        let result = self.authenticate(&mut handle, &profile, &auditor).await;
        match result {
            Ok(()) => {
                auditor.audit(SshAuditKind::Authenticated, |_| {});
                auditor.emit(SshEvent::Authenticated);
                Ok(SshSession {
                    handle,
                    profile,
                    policy: self.policy.clone(),
                    auditor,
                })
            }
            Err(error) => {
                auditor.audit(SshAuditKind::AuthFailed, |r| r.code = Some(error.code()));
                let _ = handle
                    .disconnect(Disconnect::ByApplication, "", "pt-BR")
                    .await;
                Err(error)
            }
        }
    }

    async fn open(
        &self,
        profile: &SshProfile,
        auditor: &Auditor,
    ) -> Result<Handle<ClientHandler>, SshError> {
        let deadline = Arc::new(Deadline::new(self.connect_timeout));
        // Resolver à parte separa "nome não existe" de "host não responde" na mensagem.
        let addresses = match within(
            &deadline,
            tokio::net::lookup_host((profile.host.as_str(), profile.port)),
        )
        .await
        {
            None => return Err(SshError::Timeout),
            Some(Err(e)) => return Err(SshError::Resolve(e.to_string())),
            Some(Ok(found)) => found.collect::<Vec<_>>(),
        };
        if addresses.is_empty() {
            return Err(SshError::Resolve("nenhum endereço".to_owned()));
        }
        let stream = match within(&deadline, TcpStream::connect(&addresses[..])).await {
            None => return Err(SshError::Timeout),
            Some(Err(e)) => return Err(SshError::Network(e.to_string())),
            Some(Ok(stream)) => stream,
        };
        let _ = stream.set_nodelay(true);

        let outcome = Arc::new(Mutex::new(Check::Pending));
        let handler = ClientHandler {
            pin: profile.host_key.clone(),
            allow_tofu: self.policy.allow_tofu,
            prompt: Arc::clone(&self.prompt),
            request: HostKeyRequest {
                profile_id: profile.id,
                profile_name: profile.name.clone(),
                host: profile.host.clone(),
                port: profile.port,
                presented: HostKeyInfo {
                    algorithm: String::new(),
                    fingerprint: String::new(),
                    sha256_hex: String::new(),
                },
            },
            outcome: Arc::clone(&outcome),
            deadline: Arc::clone(&deadline),
            connect_timeout: self.connect_timeout,
            prompt_budget: self.prompt_budget,
        };
        let mut preferred = Preferred::default();
        preferred.key = Cow::Owned(preferred_host_keys(
            &preferred.key,
            profile.host_key.as_ref(),
        ));
        let config = Arc::new(client::Config {
            preferred,
            // Detecta queda silenciosa sem derrubar terminal ocioso; inatividade é decisão da política.
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_max: 3,
            nodelay: true,
            ..client::Config::default()
        });
        let connected = within(&deadline, client::connect_stream(config, stream, handler)).await;
        let check = std::mem::replace(&mut *lock(&outcome), Check::Pending);
        match (connected, check) {
            (_, Check::Rejected { info, code }) => {
                auditor.audit(SshAuditKind::HostKeyRejected, |r| {
                    r.code = Some(code);
                    r.host_key_sha256 = Some(info.sha256_hex.clone());
                });
                auditor.emit(SshEvent::HostKeyRejected {
                    code,
                    presented: info.clone(),
                });
                Err(SshError::HostKey {
                    code,
                    presented: Some(Box::new(info)),
                })
            }
            (None, _) => Err(SshError::Timeout),
            (Some(Err(e)), _) => Err(e.into()),
            (Some(Ok(handle)), Check::Accepted { info, pinned_now }) => {
                if pinned_now {
                    self.persist_pin(profile, &info, auditor).await;
                }
                Ok(handle)
            }
            (Some(Ok(_)), Check::Pending) => Err(SshError::Protocol(
                "o servidor não apresentou chave de host".to_owned(),
            )),
        }
    }

    /// A fixação vale já para esta sessão, mesmo que gravar no perfil falhe.
    async fn persist_pin(&self, profile: &SshProfile, info: &HostKeyInfo, auditor: &Auditor) {
        let store = self.store.clone();
        let (id, pin) = (profile.id, HostKeyPin::of(info));
        if let Err(e) = blocking(move || store.pin_host_key(id, pin)).await {
            auditor.emit(SshEvent::Warning {
                code: ReasonCode::ProfileInvalid,
                message: format!("fixação vale só para esta sessão: {e}"),
            });
        }
        auditor.audit(SshAuditKind::HostKeyPinned, |r| {
            r.host_key_sha256 = Some(info.sha256_hex.clone());
        });
        auditor.emit(SshEvent::HostKeyPinned {
            fingerprint: info.fingerprint.clone(),
        });
    }

    async fn authenticate(
        &self,
        handle: &mut Handle<ClientHandler>,
        profile: &SshProfile,
        auditor: &Auditor,
    ) -> Result<(), SshError> {
        match profile.auth {
            SshAuthMethod::PrivateKey => self.authenticate_key(handle, profile).await,
            SshAuthMethod::Password => self.authenticate_password(handle, profile, auditor).await,
        }
    }

    async fn load_secret(&self, profile_id: Uuid) -> Result<Option<Zeroizing<String>>, SshError> {
        let vault = Arc::clone(&self.vault);
        blocking(move || vault.load(VaultKey::ssh(profile_id)))
            .await
            .map_err(vault_error)
    }

    async fn authenticate_key(
        &self,
        handle: &mut Handle<ClientHandler>,
        profile: &SshProfile,
    ) -> Result<(), SshError> {
        let pem = self
            .load_secret(profile.id)
            .await?
            .ok_or(SshError::InvalidKey)?;
        let key = decode_secret_key(&pem, None).map_err(|_| SshError::InvalidKey)?;
        let hash = if key.algorithm().is_rsa() {
            handle.best_supported_rsa_hash().await?.flatten()
        } else {
            None
        };
        let result = handle
            .authenticate_publickey(
                profile.username.clone(),
                PrivateKeyWithHashAlg::new(Arc::new(key), hash),
            )
            .await?;
        if result.success() {
            Ok(())
        } else {
            Err(SshError::AuthRejected)
        }
    }

    /// No máximo a senha do cofre e uma digitada: insistir só ajudaria força bruta.
    async fn authenticate_password(
        &self,
        handle: &mut Handle<ClientHandler>,
        profile: &SshProfile,
        auditor: &Auditor,
    ) -> Result<(), SshError> {
        let (mut candidate, can_remember) = match self.load_secret(profile.id).await {
            Ok(stored) => (
                stored.map(|password| PromptedPassword {
                    password,
                    remember: false,
                }),
                true,
            ),
            Err(error) => {
                auditor.emit(SshEvent::Warning {
                    code: ReasonCode::VaultUnavailable,
                    message: error.to_string(),
                });
                auditor.audit(SshAuditKind::VaultUnavailable, |_| {});
                (None, false)
            }
        };
        let mut reason = if can_remember {
            PasswordReason::Missing
        } else {
            PasswordReason::VaultUnavailable
        };
        let mut rejected = false;
        for _ in 0..2 {
            let attempt = match candidate.take() {
                Some(attempt) => attempt,
                None => match self.ask_password(profile, reason, can_remember).await {
                    Some(typed) => typed,
                    None if rejected => return Err(SshError::AuthRejected),
                    None => return Err(SshError::Cancelled),
                },
            };
            let result = handle
                .authenticate_password(profile.username.clone(), attempt.password.as_str())
                .await?;
            if result.success() {
                if attempt.remember && can_remember {
                    self.remember_password(profile, &attempt.password, auditor)
                        .await;
                }
                return Ok(());
            }
            rejected = true;
            reason = PasswordReason::Rejected;
        }
        Err(SshError::AuthRejected)
    }

    async fn ask_password(
        &self,
        profile: &SshProfile,
        reason: PasswordReason,
        can_remember: bool,
    ) -> Option<PromptedPassword> {
        let request = PasswordRequest {
            profile_id: profile.id,
            profile_name: profile.name.clone(),
            reason,
            can_remember,
        };
        tokio::time::timeout(self.prompt_budget, self.prompt.password(request))
            .await
            .ok()
            .flatten()
    }

    async fn remember_password(
        &self,
        profile: &SshProfile,
        password: &Zeroizing<String>,
        auditor: &Auditor,
    ) {
        let vault = Arc::clone(&self.vault);
        let (id, secret) = (profile.id, password.clone());
        match blocking(move || vault.store(VaultKey::ssh(id), secret.as_str())).await {
            Ok(()) => auditor.audit(SshAuditKind::CredentialsSaved, |_| {}),
            Err(error) => auditor.emit(SshEvent::Warning {
                code: ReasonCode::VaultUnavailable,
                message: format!("senha não foi guardada: {error}"),
            }),
        }
    }
}

/// Sessão SSH autenticada; terminal e SFTP são canais dela, cada um checado contra a política.
pub struct SshSession {
    handle: Handle<ClientHandler>,
    profile: SshProfile,
    policy: SshPolicy,
    auditor: Auditor,
}

impl fmt::Debug for SshSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshSession")
            .field("session_ref", &self.auditor.session_ref())
            .field("profile_id", &self.profile.id)
            .finish_non_exhaustive()
    }
}

impl SshSession {
    pub fn session_ref(&self) -> &str {
        self.auditor.session_ref()
    }

    pub fn profile_id(&self) -> Uuid {
        self.profile.id
    }

    pub fn policy(&self) -> &SshPolicy {
        &self.policy
    }

    /// `credit`: bytes de saída que podem estar a caminho da UI; quem entrega devolve com
    /// `add_permits`. Esgotado, o leitor do canal para e o controle de fluxo do SSH segura o
    /// servidor. Precisa caber um pacote do russh inteiro (até 256 KiB).
    pub async fn open_terminal(
        &self,
        size: TerminalSize,
        credit: Option<Arc<Semaphore>>,
    ) -> Result<TerminalSession, SshError> {
        if !self.policy.terminal_allowed {
            let code = ReasonCode::SshTerminalForbidden;
            self.auditor
                .audit(SshAuditKind::TerminalDenied, |r| r.code = Some(code));
            return Err(SshError::Policy(code));
        }
        let size = size.clamped();
        let channel = self.handle.channel_open_session().await?;
        channel
            .request_pty(true, &self.profile.term, size.cols, size.rows, 0, 0, &[])
            .await?;
        channel.request_shell(true).await?;
        self.auditor.audit(SshAuditKind::TerminalOpened, |_| {});
        let idle = self
            .policy
            .idle_timeout_minutes
            .map(|minutes| Duration::from_secs(u64::from(minutes) * 60));
        Ok(TerminalSession::start(
            channel,
            idle,
            self.auditor.clone(),
            credit,
        ))
    }

    pub async fn open_sftp(&self) -> Result<SftpClient, SshError> {
        if !self.policy.sftp.enabled {
            let code = ReasonCode::SftpForbidden;
            self.auditor
                .audit(SshAuditKind::SftpDenied, |r| r.code = Some(code));
            return Err(SshError::Policy(code));
        }
        let channel = self.handle.channel_open_session().await?;
        channel.request_subsystem(true, "sftp").await?;
        let sftp = russh_sftp::client::SftpSession::new(channel.into_stream()).await?;
        self.auditor.audit(SshAuditKind::SftpOpened, |_| {});
        Ok(SftpClient::new(
            sftp,
            self.policy.clone(),
            self.auditor.clone(),
        ))
    }

    pub async fn disconnect(self) {
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "", "pt-BR")
            .await;
        self.auditor.audit(SshAuditKind::SessionEnded, |_| {});
    }
}
