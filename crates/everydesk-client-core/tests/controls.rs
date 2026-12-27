//! Controles de sessão (T-503) pelo caminho real da conexão, com o motor falso.

// Código de teste fora de funções `#[test]`, onde o `allow-unwrap-in-tests` do clippy não alcança.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use everydesk_client_core::everydesk_rdp::fake::{FakeEngine, FakeScript};
use everydesk_client_core::everydesk_rdp::{InputEvent, MouseButton, Scancode};
use everydesk_client_core::{
    AuditKind, ClientEvent, ClientSettings, ConnectOptions, ConnectionManager, CredentialRequest,
    CredentialVault, MemoryVault, NetworkSnapshot, PinRequest, ProfileRepository,
    PromptedCredential, ReasonCode, SessionControls, UserPrompt, VaultKey,
};
use everydesk_core::Identity;
use everydesk_core::profile::ConnectionProfile;
use tokio::sync::mpsc;

struct NoPrompt;

#[async_trait]
impl UserPrompt for NoPrompt {
    async fn credentials(&self, _request: CredentialRequest) -> Option<PromptedCredential> {
        None
    }

    async fn confirm_pin(&self, _request: PinRequest) -> bool {
        false
    }
}

/// Pessoa que demora para digitar a senha.
struct SlowPrompt(Duration);

#[async_trait]
impl UserPrompt for SlowPrompt {
    async fn credentials(&self, _request: CredentialRequest) -> Option<PromptedCredential> {
        tokio::time::sleep(self.0).await;
        Some(PromptedCredential {
            identity: Identity::parse("EMPRESA\\maria").unwrap(),
            password: "segredo".to_owned().into(),
            remember: false,
        })
    }

    async fn confirm_pin(&self, _request: PinRequest) -> bool {
        false
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    engine: FakeEngine,
    manager: ConnectionManager,
    profile_id: uuid::Uuid,
}

impl Harness {
    fn new() -> Self {
        Self::build(Arc::new(NoPrompt), true)
    }

    /// Sem senha no cofre: a conexão passa pela pergunta de credencial.
    fn asking(prompt: Arc<dyn UserPrompt>) -> Self {
        Self::build(prompt, false)
    }

    fn build(prompt: Arc<dyn UserPrompt>, stored_password: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let repo = Arc::new(ProfileRepository::open(dir.path()).unwrap());
        let mut profile = ConnectionProfile::new("controles", "pc.empresa.example");
        profile.host_account = Some(Identity::parse("EMPRESA\\maria").unwrap());
        repo.save(&profile).unwrap();
        let vault = Arc::new(MemoryVault::new());
        if stored_password {
            vault.store(VaultKey::host(profile.id), "segredo").unwrap();
        }
        let engine = FakeEngine::new(FakeScript {
            frames_per_session: 0,
            ..FakeScript::default()
        });
        let vault: Arc<dyn CredentialVault> = vault;
        let manager = ConnectionManager::new(
            Arc::new(engine.clone()),
            vault,
            repo,
            ClientSettings::default(),
            prompt,
        )
        .with_network_snapshot(NetworkSnapshot::default());
        Self {
            _dir: dir,
            engine,
            manager,
            profile_id: profile.id,
        }
    }
}

fn key(code: u8, pressed: bool) -> InputEvent {
    InputEvent::Key {
        scancode: Scancode::new(code, false),
        pressed,
    }
}

fn drain(rx: &mut mpsc::UnboundedReceiver<ClientEvent>) -> Vec<ClientEvent> {
    let mut events = Vec::new();
    while let Ok(event) = rx.try_recv() {
        events.push(event);
    }
    events
}

fn audits(events: &[ClientEvent], kind: AuditKind) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, ClientEvent::Audit(r) if r.event == kind))
        .count()
}

fn warnings(events: &[ClientEvent]) -> Vec<ReasonCode> {
    events
        .iter()
        .filter_map(|e| match e {
            ClientEvent::Warning { code, .. } => Some(*code),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn view_only_never_reaches_the_engine() {
    let h = Harness::new();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let controls = SessionControls::default().with_scopes(&["view"]);
    let connection = h
        .manager
        .connect_with_controls(h.profile_id, ConnectOptions::default(), controls, tx)
        .await
        .unwrap();
    for _ in 0..5 {
        connection.send_input(key(0x1E, true));
        connection.send_input(InputEvent::MouseMove { x: 10, y: 10 });
    }
    assert!(h.engine.log().inputs.is_empty());
    assert!(connection.view_only());
    assert_eq!(connection.set_view_only(false), Err(ReasonCode::ViewOnly));
    let events = drain(&mut rx);
    // Um aviso e um registro por categoria, não um por evento.
    assert_eq!(audits(&events, AuditKind::InputBlocked), 2);
    assert_eq!(
        warnings(&events),
        [ReasonCode::ViewOnly, ReasonCode::ViewOnly]
    );
    connection.close().await;
    // Quem só observa não tranca a tela de quem está no host.
    assert!(h.engine.log().inputs.is_empty());
}

#[tokio::test]
async fn user_toggle_releases_keys_and_blocks_until_turned_off() {
    let h = Harness::new();
    let (tx, _rx) = mpsc::unbounded_channel();
    let connection = h
        .manager
        .connect(h.profile_id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    connection.send_input(key(0x1D, true));
    connection.set_view_only(true).unwrap();
    connection.send_input(InputEvent::MouseButton {
        button: MouseButton::Left,
        pressed: true,
    });
    connection.set_view_only(false).unwrap();
    connection.send_input(key(0x1D, false));
    let inputs = h.engine.log().inputs;
    assert_eq!(
        inputs,
        [key(0x1D, true), InputEvent::ReleaseAll, key(0x1D, false)]
    );
    connection.close().await;
}

#[tokio::test]
async fn expired_grant_never_connects() {
    let h = Harness::new();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let controls = SessionControls {
        expires_at_unix: Some(time::OffsetDateTime::now_utc().unix_timestamp() - 10),
        ..SessionControls::default()
    };
    let failure = h
        .manager
        .connect_with_controls(h.profile_id, ConnectOptions::default(), controls, tx)
        .await
        .unwrap_err();
    assert_eq!(failure.code, ReasonCode::SessionExpired);
    assert_eq!(h.engine.log().attempts, 0);
    assert!(matches!(drain(&mut rx).last(), Some(ClientEvent::Closed)));
}

#[tokio::test(start_paused = true)]
async fn expiry_warns_locks_the_host_and_closes() {
    let h = Harness::new();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let controls = SessionControls {
        max_minutes: Some(1),
        warning_secs: 30,
        lock_on_disconnect: true,
        ..SessionControls::default()
    };
    let connection = h
        .manager
        .connect_with_controls(h.profile_id, ConnectOptions::default(), controls, tx)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(120), connection.wait_closed())
        .await
        .expect("sessão expirada deveria encerrar");
    let events = drain(&mut rx);
    let codes = warnings(&events);
    assert_eq!(
        codes,
        [ReasonCode::SessionExpiring, ReasonCode::SessionExpired]
    );
    assert_eq!(audits(&events, AuditKind::SessionExpired), 1);
    assert_eq!(audits(&events, AuditKind::RemoteLocked), 1);
    let log = h.engine.log();
    assert_eq!(log.disconnects, 1);
    // Win+L antes do fim: o host fica trancado mesmo sem agente.
    assert_eq!(log.inputs.len(), 4);
    assert!(matches!(
        log.inputs[0],
        InputEvent::Key { pressed: true, .. }
    ));
    assert!(matches!(events.last(), Some(ClientEvent::Closed)));
}

/// O prazo absoluto vale no momento em que a sessão abre: a pergunta de credencial pode levar
/// minutos, e o acesso que venceu nesse meio não ganha sobrevida.
#[tokio::test]
async fn absolute_expiry_counts_the_time_spent_asking() {
    let h = Harness::asking(Arc::new(SlowPrompt(Duration::from_millis(2100))));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let controls = SessionControls {
        expires_at_unix: Some(time::OffsetDateTime::now_utc().unix_timestamp() + 2),
        ..SessionControls::default()
    };
    let connection = h
        .manager
        .connect_with_controls(h.profile_id, ConnectOptions::default(), controls, tx)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_millis(500), connection.wait_closed())
        .await
        .expect("acesso vencido durante a pergunta deveria encerrar na hora");
    assert!(warnings(&drain(&mut rx)).contains(&ReasonCode::SessionExpired));
}
