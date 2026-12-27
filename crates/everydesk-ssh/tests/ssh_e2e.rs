//! SSH de ponta a ponta contra um servidor russh no próprio processo (loopback): chave de host,
//! senha e chave do cofre, terminal com PTY e SFTP com a política aplicada.

// Código de teste fora de funções `#[test]`, onde o `allow-unwrap-in-tests` do clippy não alcança.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use everydesk_client_core::{CredentialVault, MemoryVault, VaultKey};
use everydesk_core::ReasonCode;
use everydesk_core::policy::PolicyProfile;
use everydesk_ssh::{
    HostKeyPin, HostKeyRequest, PasswordReason, PasswordRequest, PromptedPassword, SshAuditKind,
    SshAuthMethod, SshConnector, SshError, SshEvent, SshPolicy, SshProfile, SshProfileStore,
    SshPrompt, TerminalEvent, TerminalSize, TransferDirection, generate_ed25519, store_password,
};
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, Pty};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode, Version,
};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc};
use zeroize::Zeroizing;

const USER: &str = "laboratorio";
const PASSWORD: &str = "senha-ssh-que-nao-pode-vazar";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("trava envenenada")
}

#[derive(Default)]
struct ServerState {
    pty: Mutex<Option<(String, u32, u32)>>,
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

struct ServerSession {
    state: Arc<ServerState>,
    authorized: Option<PublicKey>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    /// O russh entrega os dados ao `Channel` e também ao `data()`: o eco do terminal não pode
    /// responder no canal do SFTP.
    sftp_channels: Vec<ChannelId>,
}

impl russh::server::Handler for ServerSession {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if user == USER && password == PASSWORD {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let known = self
            .authorized
            .as_ref()
            .is_some_and(|authorized| authorized.key_data() == key.public_key.key_data());
        Ok(if user == USER && known {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        *lock(&self.state.pty) = Some((term.to_owned(), col_width, row_height));
        session.channel_success(channel)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, &b"pronto\r\n"[..])
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.sftp_channels.contains(&channel) {
            return Ok(());
        }
        if data == b"exit\n" {
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            return session.close(channel);
        }
        if data == b"inunda\n" {
            // Saída contínua, no ritmo que o controle de fluxo do cliente deixa (um `yes`).
            let handle = session.handle();
            tokio::spawn(async move {
                for _ in 0..1024 {
                    if handle.data(channel, vec![b'y'; 1024]).await.is_err() {
                        break;
                    }
                }
            });
            return Ok(());
        }
        let mut reply = b"eco:".to_vec();
        reply.extend_from_slice(data);
        session.data(channel, reply)
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(channel, format!("tamanho {col_width}x{row_height}\r\n"))
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp"
            && let Some(channel) = self.channels.remove(&channel_id)
        {
            session.channel_success(channel_id)?;
            self.sftp_channels.push(channel_id);
            let sftp = MemorySftp {
                files: Arc::clone(&self.state.files),
                listed: false,
            };
            russh_sftp::server::run(channel.into_stream(), sftp).await;
            return Ok(());
        }
        session.channel_failure(channel_id)
    }
}

/// SFTP em memória: só o que o cliente usa (listar, ler, gravar, stat, apagar).
struct MemorySftp {
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    listed: bool,
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_owned(),
        language_tag: "en-US".to_owned(),
    }
}

fn attrs(size: usize) -> FileAttributes {
    FileAttributes {
        size: Some(size as u64),
        permissions: Some(0o100_644),
        ..FileAttributes::default()
    }
}

fn name_of(handle: &russh_sftp::protocol::SftpHandle) -> String {
    String::from_utf8_lossy(handle.as_bytes()).into_owned()
}

impl russh_sftp::server::Handler for MemorySftp {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, _path: String) -> Result<Name, Self::Error> {
        Ok(Name {
            id,
            files: vec![File::dummy("/")],
        })
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        self.listed = false;
        Ok(Handle {
            id,
            handle: format!("dir:{path}").into(),
        })
    }

    async fn readdir(
        &mut self,
        id: u32,
        _handle: russh_sftp::protocol::SftpHandle,
    ) -> Result<Name, Self::Error> {
        if self.listed {
            return Err(StatusCode::Eof);
        }
        self.listed = true;
        let files = lock(&self.files)
            .iter()
            .map(|(name, data)| File::new(name.trim_start_matches('/'), attrs(data.len())))
            .collect();
        Ok(Name { id, files })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let mut files = lock(&self.files);
        if pflags.contains(OpenFlags::CREATE) || pflags.contains(OpenFlags::TRUNCATE) {
            files.insert(filename.clone(), Vec::new());
        } else if !files.contains_key(&filename) {
            return Err(StatusCode::NoSuchFile);
        }
        Ok(Handle {
            id,
            handle: filename.into(),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: russh_sftp::protocol::SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let files = lock(&self.files);
        let data = files.get(&name_of(&handle)).ok_or(StatusCode::NoSuchFile)?;
        let start = usize::try_from(offset).map_err(|_| StatusCode::Failure)?;
        if start >= data.len() {
            return Err(StatusCode::Eof);
        }
        let end = (start + len as usize).min(data.len());
        Ok(Data {
            id,
            data: data[start..end].to_vec(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: russh_sftp::protocol::SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let mut files = lock(&self.files);
        let file = files
            .get_mut(&name_of(&handle))
            .ok_or(StatusCode::NoSuchFile)?;
        let start = usize::try_from(offset).map_err(|_| StatusCode::Failure)?;
        if file.len() < start + data.len() {
            file.resize(start + data.len(), 0);
        }
        file[start..start + data.len()].copy_from_slice(&data);
        Ok(ok(id))
    }

    async fn close(
        &mut self,
        id: u32,
        _handle: russh_sftp::protocol::SftpHandle,
    ) -> Result<Status, Self::Error> {
        Ok(ok(id))
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let files = lock(&self.files);
        let data = files.get(&path).ok_or(StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: attrs(data.len()),
        })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn fstat(
        &mut self,
        id: u32,
        handle: russh_sftp::protocol::SftpHandle,
    ) -> Result<Attrs, Self::Error> {
        self.stat(id, name_of(&handle)).await
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        lock(&self.files).remove(&filename);
        Ok(ok(id))
    }
}

struct TestServer {
    port: u16,
    host_key: PublicKey,
    state: Arc<ServerState>,
}

async fn spawn_server(authorized: Option<PublicKey>) -> TestServer {
    let host_key =
        PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
    let public = host_key.public_key().clone();
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::from_millis(5),
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..russh::server::Config::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(ServerState::default());
    let shared = Arc::clone(&state);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let handler = ServerSession {
                state: Arc::clone(&shared),
                authorized: authorized.clone(),
                channels: HashMap::new(),
                sftp_channels: Vec::new(),
            };
            let config = Arc::clone(&config);
            tokio::spawn(async move {
                if let Ok(running) = russh::server::run_stream(config, stream, handler).await {
                    let _ = running.await;
                }
            });
        }
    });
    TestServer {
        port,
        host_key: public,
        state,
    }
}

#[derive(Default)]
struct TestPrompt {
    trust: bool,
    passwords: Mutex<Vec<String>>,
    host_key_requests: Mutex<Vec<HostKeyRequest>>,
    password_requests: Mutex<Vec<PasswordReason>>,
}

#[async_trait]
impl SshPrompt for TestPrompt {
    async fn confirm_host_key(&self, request: HostKeyRequest) -> bool {
        lock(&self.host_key_requests).push(request);
        self.trust
    }

    async fn password(&self, request: PasswordRequest) -> Option<PromptedPassword> {
        lock(&self.password_requests).push(request.reason);
        let next = lock(&self.passwords).pop()?;
        Some(PromptedPassword {
            password: Zeroizing::new(next),
            remember: request.can_remember,
        })
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    store: SshProfileStore,
    vault: Arc<MemoryVault>,
}

impl Harness {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = SshProfileStore::open(dir.path()).unwrap();
        Self {
            _dir: dir,
            store,
            vault: Arc::new(MemoryVault::new()),
        }
    }

    fn profile(&self, port: u16, auth: SshAuthMethod) -> SshProfile {
        let mut profile = SshProfile::new("laboratório", "127.0.0.1", USER, auth);
        profile.port = port;
        self.store.save(&profile).unwrap();
        profile
    }

    fn connector(&self, policy: SshPolicy, prompt: Arc<dyn SshPrompt>) -> SshConnector {
        let vault: Arc<dyn CredentialVault> = self.vault.clone();
        SshConnector::new(vault, self.store.clone(), policy, prompt)
            .with_timeouts(Duration::from_secs(10), Duration::from_secs(5))
    }
}

fn personal() -> SshPolicy {
    SshPolicy::defaults(PolicyProfile::Personal)
}

fn drain(rx: &mut mpsc::UnboundedReceiver<SshEvent>) -> Vec<SshEvent> {
    let mut events = Vec::new();
    while let Ok(event) = rx.try_recv() {
        events.push(event);
    }
    events
}

fn audit_kinds(events: &[SshEvent]) -> Vec<SshAuditKind> {
    events
        .iter()
        .filter_map(|event| match event {
            SshEvent::Audit(record) => Some(record.event),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn tofu_pins_host_key_and_password_comes_from_vault() {
    let server = spawn_server(None).await;
    let h = Harness::new();
    let profile = h.profile(server.port, SshAuthMethod::Password);
    store_password(h.vault.as_ref(), &profile, PASSWORD).unwrap();
    let prompt = Arc::new(TestPrompt {
        trust: true,
        ..TestPrompt::default()
    });
    let (tx, mut rx) = mpsc::unbounded_channel();
    let session = h
        .connector(personal(), prompt.clone())
        .connect(profile.id, tx)
        .await
        .unwrap();
    session.disconnect().await;

    let asked = lock(&prompt.host_key_requests).clone();
    assert_eq!(asked.len(), 1);
    let expected = everydesk_ssh::HostKeyInfo::of(&server.host_key);
    assert_eq!(asked[0].presented, expected);
    assert_eq!(
        h.store.get(profile.id).unwrap().host_key,
        Some(HostKeyPin::of(&expected))
    );
    let events = drain(&mut rx);
    let kinds = audit_kinds(&events);
    for wanted in [
        SshAuditKind::ConnectRequested,
        SshAuditKind::HostKeyPinned,
        SshAuditKind::Authenticated,
        SshAuditKind::SessionEnded,
    ] {
        assert!(kinds.contains(&wanted), "{wanted:?} ausente em {kinds:?}");
    }
    let serialized = serde_json::to_string(
        &events
            .iter()
            .filter_map(|e| match e {
                SshEvent::Audit(r) => Some(r.clone()),
                _ => None,
            })
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(!serialized.contains(PASSWORD) && !serialized.contains(USER));
    assert!(lock(&prompt.password_requests).is_empty());

    // Fixada, a próxima conexão não pergunta nada, nem sem interação.
    let (tx, _rx) = mpsc::unbounded_channel();
    h.connector(personal(), Arc::new(everydesk_ssh::NonInteractiveSsh))
        .connect(profile.id, tx)
        .await
        .unwrap()
        .disconnect()
        .await;
}

#[tokio::test]
async fn changed_host_key_is_refused_without_asking() {
    let server = spawn_server(None).await;
    let h = Harness::new();
    let mut profile = h.profile(server.port, SshAuthMethod::Password);
    profile.host_key = Some(HostKeyPin {
        algorithm: "ssh-ed25519".to_owned(),
        sha256: "ab".repeat(32),
    });
    h.store.save(&profile).unwrap();
    store_password(h.vault.as_ref(), &profile, PASSWORD).unwrap();
    let prompt = Arc::new(TestPrompt {
        trust: true,
        ..TestPrompt::default()
    });
    let (tx, mut rx) = mpsc::unbounded_channel();
    let error = h
        .connector(personal(), prompt.clone())
        .connect(profile.id, tx)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ReasonCode::SshHostKeyChanged);
    assert!(matches!(
        &error,
        SshError::HostKey {
            presented: Some(_),
            ..
        }
    ));
    assert!(lock(&prompt.host_key_requests).is_empty());
    assert!(lock(&prompt.password_requests).is_empty());
    let kinds = audit_kinds(&drain(&mut rx));
    assert!(kinds.contains(&SshAuditKind::HostKeyRejected));
    assert!(!kinds.contains(&SshAuditKind::Authenticated));
}

#[tokio::test]
async fn corporate_policy_refuses_unknown_host_key() {
    let server = spawn_server(None).await;
    let h = Harness::new();
    let profile = h.profile(server.port, SshAuthMethod::Password);
    let prompt = Arc::new(TestPrompt {
        trust: true,
        ..TestPrompt::default()
    });
    let (tx, _rx) = mpsc::unbounded_channel();
    let error = h
        .connector(
            SshPolicy::defaults(PolicyProfile::Corporate),
            prompt.clone(),
        )
        .connect(profile.id, tx)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ReasonCode::SshHostKeyUnknown);
    assert!(lock(&prompt.host_key_requests).is_empty());
}

#[tokio::test]
async fn private_key_from_vault_authenticates() {
    let h = Harness::new();
    let mut profile = SshProfile::new("chave", "127.0.0.1", USER, SshAuthMethod::PrivateKey);
    let public_line = generate_ed25519(h.vault.as_ref(), &profile).unwrap();
    let public = PublicKey::from_openssh(&public_line).unwrap();
    let server = spawn_server(Some(public)).await;
    profile.port = server.port;
    profile.host_key = Some(HostKeyPin::of(&everydesk_ssh::HostKeyInfo::of(
        &server.host_key,
    )));
    h.store.save(&profile).unwrap();
    let (tx, _rx) = mpsc::unbounded_channel();
    h.connector(personal(), Arc::new(everydesk_ssh::NonInteractiveSsh))
        .connect(profile.id, tx)
        .await
        .unwrap()
        .disconnect()
        .await;

    // Sem a chave no cofre, a falha é clara e não pede nada.
    h.vault.delete(VaultKey::ssh(profile.id)).unwrap();
    let (tx, _rx) = mpsc::unbounded_channel();
    let error = h
        .connector(personal(), Arc::new(everydesk_ssh::NonInteractiveSsh))
        .connect(profile.id, tx)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ReasonCode::SshKeyInvalid);
}

#[tokio::test]
async fn rejected_stored_password_asks_once_then_saves_the_new_one() {
    let server = spawn_server(None).await;
    let h = Harness::new();
    let mut profile = h.profile(server.port, SshAuthMethod::Password);
    profile.host_key = Some(HostKeyPin::of(&everydesk_ssh::HostKeyInfo::of(
        &server.host_key,
    )));
    h.store.save(&profile).unwrap();
    store_password(h.vault.as_ref(), &profile, "senha-antiga").unwrap();
    let prompt = Arc::new(TestPrompt {
        passwords: Mutex::new(vec![PASSWORD.to_owned()]),
        ..TestPrompt::default()
    });
    let (tx, _rx) = mpsc::unbounded_channel();
    h.connector(personal(), prompt.clone())
        .connect(profile.id, tx)
        .await
        .unwrap()
        .disconnect()
        .await;
    assert_eq!(*lock(&prompt.password_requests), [PasswordReason::Rejected]);
    let stored = h.vault.load(VaultKey::ssh(profile.id)).unwrap().unwrap();
    assert_eq!(stored.as_str(), PASSWORD);

    // Duas recusas seguidas encerram sem insistir.
    store_password(h.vault.as_ref(), &profile, "errada-1").unwrap();
    let prompt = Arc::new(TestPrompt {
        passwords: Mutex::new(vec!["errada-2".to_owned()]),
        ..TestPrompt::default()
    });
    let (tx, _rx) = mpsc::unbounded_channel();
    let error = h
        .connector(personal(), prompt.clone())
        .connect(profile.id, tx)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ReasonCode::SshAuthFailed);
    assert_eq!(lock(&prompt.password_requests).len(), 1);
}

async fn pinned_password_session(
    h: &Harness,
    server: &TestServer,
    policy: SshPolicy,
) -> (everydesk_ssh::SshSession, mpsc::UnboundedReceiver<SshEvent>) {
    let mut profile = h.profile(server.port, SshAuthMethod::Password);
    profile.host_key = Some(HostKeyPin::of(&everydesk_ssh::HostKeyInfo::of(
        &server.host_key,
    )));
    h.store.save(&profile).unwrap();
    store_password(h.vault.as_ref(), &profile, PASSWORD).unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    let session = h
        .connector(policy, Arc::new(everydesk_ssh::NonInteractiveSsh))
        .connect(profile.id, tx)
        .await
        .unwrap();
    (session, rx)
}

async fn next_output(terminal: &mut everydesk_ssh::TerminalSession) -> String {
    let mut collected = String::new();
    loop {
        let event = tokio::time::timeout(Duration::from_secs(10), terminal.next_event())
            .await
            .expect("saída do terminal")
            .expect("terminal aberto");
        match event {
            TerminalEvent::Output(data) => {
                collected.push_str(&String::from_utf8_lossy(&data));
                if collected.ends_with('\n') {
                    return collected;
                }
            }
            other => panic!("evento inesperado: {other:?}"),
        }
    }
}

#[tokio::test]
async fn terminal_echo_resize_and_exit() {
    let server = spawn_server(None).await;
    let h = Harness::new();
    let (session, mut rx) = pinned_password_session(&h, &server, personal()).await;
    let mut terminal = session
        .open_terminal(TerminalSize::new(80, 24), None)
        .await
        .unwrap();
    assert_eq!(next_output(&mut terminal).await, "pronto\r\n");
    assert_eq!(
        *lock(&server.state.pty),
        Some(("xterm-256color".to_owned(), 80, 24))
    );
    terminal.write(b"oi\n").await.unwrap();
    assert_eq!(next_output(&mut terminal).await, "eco:oi\n");
    terminal.resize(TerminalSize::new(100, 30)).await.unwrap();
    assert_eq!(next_output(&mut terminal).await, "tamanho 100x30\r\n");
    terminal.write(b"exit\n").await.unwrap();
    let mut exited = None;
    loop {
        let event = tokio::time::timeout(Duration::from_secs(10), terminal.next_event())
            .await
            .expect("fim do terminal");
        match event {
            Some(TerminalEvent::Exited { status, .. }) => exited = status,
            Some(TerminalEvent::Closed { reason }) => {
                assert_eq!(reason, None);
                break;
            }
            Some(TerminalEvent::Output(_)) => {}
            None => break,
        }
    }
    assert_eq!(exited, Some(0));
    terminal.close().await;
    session.disconnect().await;
    let kinds = audit_kinds(&drain(&mut rx));
    assert!(kinds.contains(&SshAuditKind::TerminalOpened));
    assert!(kinds.contains(&SshAuditKind::TerminalClosed));
}

#[tokio::test]
async fn terminal_reader_waits_for_output_credit_and_close_wakes_it() {
    let server = spawn_server(None).await;
    let h = Harness::new();
    let (session, _rx) = pinned_password_session(&h, &server, personal()).await;
    // Cabem o "pronto\r\n" (8 bytes) e o "eco:um\n" (7); o "eco:dois\n" (9) espera crédito.
    let credit = Arc::new(Semaphore::new(16));
    let mut terminal = session
        .open_terminal(TerminalSize::new(80, 24), Some(Arc::clone(&credit)))
        .await
        .unwrap();
    assert_eq!(next_output(&mut terminal).await, "pronto\r\n");
    terminal.write(b"um\n").await.unwrap();
    assert_eq!(next_output(&mut terminal).await, "eco:um\n");
    terminal.write(b"dois\n").await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(300), terminal.next_event())
            .await
            .is_err(),
        "sem crédito o leitor não passa a saída adiante"
    );
    credit.add_permits(9);
    assert_eq!(next_output(&mut terminal).await, "eco:dois\n");
    // Sem crédito de novo: o leitor fica parado com o "eco:tres\n" na mão.
    terminal.write(b"tres\n").await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = std::time::Instant::now();
    terminal.close().await;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "fechar acorda o leitor parado à espera de crédito"
    );
    session.disconnect().await;
}

#[tokio::test]
async fn sftp_goes_on_while_the_terminal_floods() {
    let server = spawn_server(None).await;
    let content: Vec<u8> = (0..256 * 1024u32).map(|i| (i % 251) as u8).collect();
    lock(&server.state.files).insert("/grande.bin".to_owned(), content.clone());
    let h = Harness::new();
    let (session, _rx) = pinned_password_session(&h, &server, personal()).await;
    let sftp = session.open_sftp().await.unwrap();
    let credit = Arc::new(Semaphore::new(4096));
    let mut terminal = session
        .open_terminal(TerminalSize::new(80, 24), Some(Arc::clone(&credit)))
        .await
        .unwrap();
    assert_eq!(next_output(&mut terminal).await, "pronto\r\n");
    credit.add_permits(8);
    terminal.write(b"inunda\n").await.unwrap();
    // Leitor parado sem crédito e, logo depois, o canal do russh cheio: como no app enquanto o laço
    // do terminal esperava o SFTP sem levar a saída à fila.
    tokio::time::timeout(Duration::from_secs(10), async {
        while credit.available_permits() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("o servidor inunda o terminal");
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Quem leva a saída à UI devolve o crédito, como o poll do app.
    let mut flooded = 0;
    let deliver = |event| {
        if let TerminalEvent::Output(data) = event {
            flooded += data.len();
            credit.add_permits(data.len());
        }
    };
    let local = tempfile::tempdir().unwrap();
    let target = local.path().join("grande.bin");
    let received = tokio::time::timeout(
        Duration::from_secs(10),
        terminal.drive(sftp.download("/grande.bin", &target), deliver),
    )
    .await
    .expect("o download termina com o terminal inundando")
    .unwrap();
    assert_eq!(received.bytes, content.len() as u64);
    assert_eq!(std::fs::read(&target).unwrap(), content);
    assert!(flooded > 0);
    terminal.close().await;
    sftp.close().await;
    session.disconnect().await;
}

#[tokio::test]
async fn terminal_forbidden_by_scope_is_audited() {
    let server = spawn_server(None).await;
    let h = Harness::new();
    let policy = personal().restrict_to_scopes(&["file"]);
    let (session, mut rx) = pinned_password_session(&h, &server, policy).await;
    let error = session
        .open_terminal(TerminalSize::new(80, 24), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ReasonCode::SshTerminalForbidden);
    assert!(audit_kinds(&drain(&mut rx)).contains(&SshAuditKind::TerminalDenied));
    session.disconnect().await;
}

#[tokio::test]
async fn sftp_transfers_follow_policy_and_audit_only_hashes() {
    let server = spawn_server(None).await;
    let h = Harness::new();
    let mut policy = personal();
    policy.sftp.max_file_bytes = 200_000;
    policy.sftp.blocked_extensions = vec!["exe".to_owned()];
    let (session, mut rx) = pinned_password_session(&h, &server, policy.clone()).await;
    let sftp = session.open_sftp().await.unwrap();
    assert_eq!(sftp.home().await.unwrap(), "/");

    let local_dir = tempfile::tempdir().unwrap();
    let source = local_dir.path().join("relatorio-confidencial.csv");
    let content: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&source, &content).unwrap();

    let sent = sftp.upload(&source, "/dados.csv").await.unwrap();
    assert_eq!(sent.direction, TransferDirection::Upload);
    assert_eq!(sent.bytes, content.len() as u64);
    assert_eq!(lock(&server.state.files).get("/dados.csv"), Some(&content));
    let listed = sftp.list("/").await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].size, Some(content.len() as u64));

    let target = local_dir.path().join("copia.csv");
    let received = sftp.download("/dados.csv", &target).await.unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), content);
    assert_eq!(received.sha256, sent.sha256);
    let leftovers = std::fs::read_dir(local_dir.path())
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".everydesk-parcial")
        })
        .count();
    assert_eq!(leftovers, 0, "temporário de download ficou para trás");

    let big = local_dir.path().join("grande.bin");
    std::fs::write(&big, vec![0u8; 250_000]).unwrap();
    let error = sftp.upload(&big, "/grande.bin").await.unwrap_err();
    assert_eq!(error.code(), ReasonCode::SftpTooLarge);
    assert!(!lock(&server.state.files).contains_key("/grande.bin"));

    let error = sftp.upload(&source, "/instalador.EXE").await.unwrap_err();
    assert_eq!(error.code(), ReasonCode::SftpForbidden);
    sftp.close().await;
    session.disconnect().await;

    let events = drain(&mut rx);
    let records: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            SshEvent::Audit(r) => Some(r.clone()),
            _ => None,
        })
        .collect();
    let completed: Vec<_> = records
        .iter()
        .filter(|r| r.event == SshAuditKind::TransferCompleted)
        .collect();
    assert_eq!(completed.len(), 2);
    assert_eq!(
        completed[0].content_sha256.as_deref(),
        Some(sent.sha256.as_str())
    );
    assert_eq!(
        records
            .iter()
            .filter(|r| r.event == SshAuditKind::TransferDenied)
            .count(),
        2
    );
    let serialized = serde_json::to_string(&records).unwrap();
    for secret in [
        "relatorio-confidencial",
        "dados.csv",
        "instalador",
        PASSWORD,
    ] {
        assert!(!serialized.contains(secret), "{secret} vazou na auditoria");
    }

    // Download desligado na política: recusado antes de abrir o arquivo remoto.
    let mut no_download = policy;
    no_download.sftp.download = false;
    let h2 = Harness::new();
    let (session, _rx) = pinned_password_session(&h2, &server, no_download).await;
    let sftp = session.open_sftp().await.unwrap();
    let error = sftp
        .download("/dados.csv", &local_dir.path().join("negado.csv"))
        .await
        .unwrap_err();
    assert_eq!(error.code(), ReasonCode::SftpForbidden);
    sftp.close().await;
    session.disconnect().await;
}

#[tokio::test]
async fn sftp_listing_drops_names_that_are_not_a_single_component() {
    let server = spawn_server(None).await;
    // O servidor falso lista o nome sem a barra inicial: "/../.profile" chega como "../.profile".
    for name in [
        "/relatorio.txt",
        "/../.profile",
        "/sub/x.txt",
        "/..\\janela.txt",
        "/nulo\0.txt",
        "/",
    ] {
        lock(&server.state.files).insert(name.to_owned(), b"conteudo".to_vec());
    }
    let h = Harness::new();
    let (session, _rx) = pinned_password_session(&h, &server, personal()).await;
    let sftp = session.open_sftp().await.unwrap();
    let names: Vec<String> = sftp
        .list("/")
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert_eq!(names, vec!["relatorio.txt"]);
    sftp.close().await;
    session.disconnect().await;
}
