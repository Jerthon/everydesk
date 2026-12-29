use std::collections::BTreeMap;
use std::sync::Mutex;

use everydesk_core::capability::{BackendCapabilities, CapabilityStatus};
use everydesk_core::endpoint::BindAddress;
use everydesk_core::environment::EnvironmentFingerprint;
use everydesk_core::policy::PolicyProfile;
use everydesk_core::unattended::{Acknowledgement, SourceGrant};

use super::*;

#[derive(Debug, Default)]
struct FakeEffects {
    calls: Mutex<Vec<String>>,
    published: Mutex<Vec<SessionStatus>>,
}

impl FakeEffects {
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn has(&self, needle: &str) -> bool {
        self.calls().iter().any(|c| c.contains(needle))
    }

    fn push(&self, call: String) {
        self.calls.lock().unwrap().push(call);
    }
}

#[async_trait]
impl Effects for FakeEffects {
    async fn terminate_remote(
        &self,
        backend: Option<BackendId>,
        transport: Option<&TransportId>,
        reason: TerminateReason,
    ) -> Result<(), String> {
        self.push(format!(
            "terminate {:?} {} {:?}",
            backend,
            transport.map(|t| t.0.as_str()).unwrap_or("*"),
            reason
        ));
        Ok(())
    }
    async fn lock_session(&self, session_id: &str) -> Result<(), String> {
        self.push(format!("lock {session_id}"));
        Ok(())
    }
    async fn unlock_session(&self, session_id: &str) -> Result<(), String> {
        self.push(format!("unlock {session_id}"));
        Ok(())
    }
    async fn activate_session(&self, session_id: &str) -> Result<(), String> {
        self.push(format!("activate {session_id}"));
        Ok(())
    }
    async fn set_sleep_inhibitor(&self, session_id: &str, on: bool) -> Result<(), String> {
        self.push(format!("inhibit {session_id} {on}"));
        Ok(())
    }
    async fn set_private_audio(&self, target: &TargetSession, private: bool) -> Result<(), String> {
        self.push(format!("audio {} {private}", target.session_id));
        Ok(())
    }
    async fn set_share_mode(
        &self,
        _backend: Option<BackendId>,
        mode: ShareMode,
    ) -> Result<(), String> {
        self.push(format!("share {mode:?}"));
        Ok(())
    }
    async fn engage_curtain(
        &self,
        backend: Option<BackendId>,
        transport: &TransportId,
    ) -> Result<(), String> {
        self.push(format!("curtain {backend:?} {}", transport.0));
        Ok(())
    }
    async fn audit(&self, _target: &TargetSession, record: &AuditRecord, _status: &SessionStatus) {
        self.push(format!(
            "audit {:?} {:?}",
            record.kind,
            record.reason.map(|r| r.code())
        ));
    }
    async fn audit_connection(
        &self,
        endpoint: &EndpointSpec,
        transport: &TransportId,
        _remote: Option<SocketAddr>,
        up: bool,
    ) {
        self.push(format!("conn {} {} {up}", endpoint.id, transport.0));
    }
    async fn publish_state(&self, status: &SessionStatus) {
        self.published.lock().unwrap().push(status.clone());
    }
    async fn session_discarded(&self, session_id: &str) {
        self.push(format!("discarded {session_id}"));
    }
}

#[derive(Debug)]
struct FakeObserver {
    sessions: Mutex<Vec<LogindSession>>,
    seat: Mutex<Option<SeatActive>>,
    boot_id: String,
}

impl FakeObserver {
    fn new() -> Self {
        Self {
            sessions: Mutex::new(vec![session(true, false)]),
            seat: Mutex::new(Some(SeatActive {
                session_id: "2".into(),
                class: "user".into(),
            })),
            boot_id: "boot-a".into(),
        }
    }

    fn set_session(&self, active: bool, locked: bool) {
        *self.sessions.lock().unwrap() = vec![session(active, locked)];
    }

    fn set_seat(&self, id: &str, class: &str) {
        *self.seat.lock().unwrap() = Some(SeatActive {
            session_id: id.into(),
            class: class.into(),
        });
    }
}

fn session(active: bool, locked: bool) -> LogindSession {
    LogindSession {
        id: "2".into(),
        uid: 1000,
        user_name: "maria".into(),
        seat: Some("seat0".into()),
        class: "user".into(),
        session_type: "wayland".into(),
        state: if active {
            "active".into()
        } else {
            "online".into()
        },
        active,
        locked_hint: locked,
        remote: false,
        vt: Some(2),
        leader_pid: Some(100),
        desktop: Some("KDE".into()),
    }
}

#[async_trait]
impl Observer for FakeObserver {
    async fn sessions(&self) -> Result<Vec<LogindSession>, String> {
        Ok(self.sessions.lock().unwrap().clone())
    }
    async fn seat0_active(&self) -> Result<Option<SeatActive>, String> {
        Ok(self.seat.lock().unwrap().clone())
    }
    fn resolve_uid(&self, user: &str) -> Option<u32> {
        match user {
            "maria" => Some(1000),
            "joao" => Some(1001),
            _ => None,
        }
    }
    fn user_gids(&self, _uid: u32) -> Vec<u32> {
        vec![1000]
    }
    fn local_time(&self) -> (Weekday, MinuteOfDay) {
        (Weekday::Wed, MinuteOfDay::new(10, 0).unwrap())
    }
    fn boot_id(&self) -> String {
        self.boot_id.clone()
    }
}

fn inputs(private: CapabilityStatus) -> Inputs {
    inputs_with(BackendId::Krdp, private)
}

fn inputs_with(backend: BackendId, private: CapabilityStatus) -> Inputs {
    let mut modes = BTreeMap::new();
    modes.insert(SessionMode::PrivateExisting, private);
    let mut endpoints = EndpointSet::default();
    let caps = HostCapabilities {
        schema_version: 1,
        environment: EnvironmentFingerprint::default(),
        backends: vec![BackendCapabilities {
            backend,
            version: Some("6.8.3".into()),
            matrix_entry: Some("teste".into()),
            curtain_mechanism: Some(CurtainMechanism::SeatSwitch),
            modes,
            features: BTreeMap::new(),
            transport_nla: Some(true),
        }],
        remediation: vec![],
    };
    let endpoint = EndpointSpec {
        id: "privado".into(),
        bind: BindAddress::Any,
        port: 3389,
        backend,
        mode: SessionMode::PrivateExisting,
        extra_modes: Vec::new(),
        owner_uid: Some(1000),
        explicit_opt_in: false,
        enabled: true,
        system_login: false,
    };
    // Monta direto para o teste também cobrir o caso de capacidade ausente.
    if endpoints.add(endpoint.clone(), &caps).is_err() {
        endpoints = toml::from_str::<EndpointSet>(&format!(
            "[[endpoint]]\n{}",
            toml::to_string(&endpoint).unwrap()
        ))
        .unwrap();
    }
    Inputs {
        capabilities: caps,
        policy: PolicyDocument::defaults(PolicyProfile::Personal),
        unattended: UnattendedConfig {
            enabled: true,
            acknowledgement: Some(Acknowledgement {
                by_uid: 0,
                by_name: "admin".into(),
                at_unix: 0,
                text_version: "1".into(),
                text_sha256: "00".into(),
            }),
            allowed_uids: vec![1000],
            ..Default::default()
        },
        endpoints,
        grants: Vec::new(),
    }
}

struct Harness {
    broker: Broker,
    backend_id: BackendId,
    rx: mpsc::Receiver<BrokerInput>,
    effects: Arc<FakeEffects>,
    observer: Arc<FakeObserver>,
    _dir: tempfile::TempDir,
}

fn harness(private: CapabilityStatus) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    harness_in(dir, private, Arc::new(FakeObserver::new()))
}

fn harness_in(
    dir: tempfile::TempDir,
    private: CapabilityStatus,
    observer: Arc<FakeObserver>,
) -> Harness {
    harness_with(BackendId::Krdp, dir, private, observer)
}

fn harness_with(
    backend_id: BackendId,
    dir: tempfile::TempDir,
    private: CapabilityStatus,
    observer: Arc<FakeObserver>,
) -> Harness {
    let effects = Arc::new(FakeEffects::default());
    let mut cfg = BrokerConfig::new(dir.path());
    cfg.grace = Duration::from_millis(0);
    let (broker, _handle, rx) = Broker::new(
        cfg,
        effects.clone(),
        observer.clone(),
        inputs_with(backend_id, private),
    );
    Harness {
        broker,
        backend_id,
        rx,
        effects,
        observer,
        _dir: dir,
    }
}

const T: &str = "tcp:3389:10.0.0.5:5000";

/// Só para os testes de vencimento: nos demais, um disco lento venceria as observações no meio do teste.
const SHORT_STALE: Duration = Duration::from_millis(200);

impl Harness {
    async fn tick(&mut self) {
        self.broker.on_tick().await;
    }

    fn state(&self) -> HandoffState {
        self.broker.instances["2"].machine.state()
    }

    async fn backend(&mut self, event: BackendEvent) {
        self.broker
            .handle(BrokerInput::Backend {
                backend: self.backend_id,
                event,
            })
            .await;
    }

    /// TCP no endpoint sem evento de autenticação: é o que o KRdp entrega.
    async fn tcp(&mut self, transport: &str) {
        self.backend(BackendEvent::TransportUp {
            transport: TransportId(transport.into()),
            remote: Some("10.0.0.5:5000".parse().unwrap()),
        })
        .await;
    }

    async fn connect(&mut self, user: &str) {
        self.backend(BackendEvent::TransportUp {
            transport: TransportId(T.into()),
            remote: Some("10.0.0.5:5000".parse().unwrap()),
        })
        .await;
        self.backend(BackendEvent::Authenticated {
            transport: TransportId(T.into()),
            user: user.into(),
            mode: None,
        })
        .await;
    }

    async fn audio(&mut self, running: bool) {
        self.broker
            .handle(BrokerInput::AudioReport {
                session_id: "2".into(),
                physical_audio_running: running,
                host_capture_active: false,
            })
            .await;
    }

    /// Console no greeter, sessão inativa, stream vinculado e áudio físico parado.
    async fn curtain_ok(&mut self) {
        self.observer.set_session(false, false);
        self.observer.set_seat("c1", "greeter");
        self.backend(BackendEvent::StreamStarted {
            transport: TransportId(T.into()),
            session_id: "2".into(),
        })
        .await;
        self.audio(false).await;
    }

    async fn reach_private_active(&mut self) {
        self.tick().await;
        self.observer.set_session(true, true);
        self.tick().await;
        assert_eq!(self.state(), HandoffState::LocalLocked);
        self.connect("maria").await;
        assert_eq!(self.state(), HandoffState::PrepareHandoff);
        self.curtain_ok().await;
        self.tick().await;
        assert_eq!(self.state(), HandoffState::PrivateRemoteActive);
    }
}

#[tokio::test]
async fn full_private_session_cycle() {
    let mut h = harness(CapabilityStatus::Supported);
    h.reach_private_active().await;
    assert!(h.effects.has("audio 2 true"));
    assert!(h.effects.has("inhibit 2 true"));

    // Queda de rede: privacidade mantida e sessão bloqueada.
    h.backend(BackendEvent::TransportDown {
        transport: TransportId(T.into()),
    })
    .await;
    assert_eq!(h.state(), HandoffState::PrivateDisconnected);
    assert!(h.effects.has("lock 2"));

    // Reconexão passa de novo pela verificação.
    h.observer.set_session(false, true);
    h.connect("maria").await;
    assert_eq!(h.state(), HandoffState::PrepareHandoff);
    h.curtain_ok().await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::PrivateRemoteActive);
}

#[tokio::test]
async fn port_scan_does_not_start_handoff() {
    let mut h = harness(CapabilityStatus::Supported);
    h.tick().await;
    h.backend(BackendEvent::TransportUp {
        transport: TransportId(T.into()),
        remote: Some("10.0.0.9:1234".parse().unwrap()),
    })
    .await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::LocalActive);
    assert!(!h.effects.has("audio"));
}

#[tokio::test]
async fn host_without_private_mode_refuses_without_fallback() {
    let mut h = harness(CapabilityStatus::Unsupported {
        reason: ReasonCode::PrivModeUnavailable,
    });
    h.tick().await;
    h.observer.set_session(true, true);
    h.tick().await;
    h.connect("maria").await;
    assert_eq!(h.state(), HandoffState::LocalLocked);
    assert!(h.effects.has("Denied(PrivModeUnavailable)"));
    let status = h.broker.status.read().unwrap()["2"].clone();
    assert_eq!(status.privacy, PrivacyState::Unsupported);
}

#[tokio::test]
async fn other_user_identity_is_refused() {
    let mut h = harness(CapabilityStatus::Supported);
    h.tick().await;
    h.connect("joao").await;
    assert_eq!(h.state(), HandoffState::LocalActive);
    assert!(h.effects.has("Denied(SessIdentityMismatch)"));
}

#[tokio::test]
async fn physical_audio_after_handoff_fails_closed() {
    let mut h = harness(CapabilityStatus::Supported);
    h.reach_private_active().await;
    h.audio(true).await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::FailClosed);
    assert!(
        h.effects
            .has("terminate Some(Krdp) * FailClosed(PrivPhysicalAudioActive)")
    );

    // Sem transporte e com a sessão bloqueada o fail-closed é liberado para LOCAL_LOCKED.
    h.backend(BackendEvent::TransportDown {
        transport: TransportId(T.into()),
    })
    .await;
    h.observer.set_session(false, true);
    h.tick().await;
    assert_eq!(h.state(), HandoffState::LocalLocked);
}

#[tokio::test]
async fn target_back_on_console_unlocked_is_a_violation() {
    let mut h = harness(CapabilityStatus::Supported);
    h.reach_private_active().await;
    h.observer.set_session(true, false);
    h.observer.set_seat("2", "user");
    h.tick().await;
    assert_eq!(h.state(), HandoffState::FailClosed);
    assert!(h.effects.has("PrivPhysicalOutputActive"));
}

#[tokio::test]
async fn stale_audio_report_fails_closed() {
    let mut h = harness(CapabilityStatus::Supported);
    h.reach_private_active().await;
    h.broker.cfg.stale_after = SHORT_STALE;
    tokio::time::sleep(Duration::from_millis(250)).await;
    h.tick().await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::FailClosed);
    assert!(h.effects.has("ED-PRIV-014"));
}

#[tokio::test]
async fn handoff_timeout_fails_closed() {
    let mut h = harness(CapabilityStatus::Supported);
    h.tick().await;
    h.observer.set_session(true, true);
    h.tick().await;
    h.connect("maria").await;
    assert_eq!(h.state(), HandoffState::PrepareHandoff);
    // Sem vínculo de stream o handoff nunca é confirmado; o timer real dispara HandoffTimeout.
    let generation = h.broker.instances["2"].machine.data().handoff_gen;
    h.broker
        .handle(BrokerInput::Timer {
            session_id: "2".into(),
            event: Event::HandoffTimeout { generation },
        })
        .await;
    assert_eq!(h.state(), HandoffState::FailClosed);
    let _ = h.rx.try_recv();
}

#[tokio::test]
async fn share_without_capability_is_denied_with_reason() {
    let mut h = harness(CapabilityStatus::Supported);
    h.reach_private_active().await;
    let result = h
        .broker
        .on_share(
            "2",
            ShareRequest::Grant {
                scope: ShareScope::ViewOnly,
                duration_secs: 600,
            },
        )
        .await;
    assert_eq!(result, Err(ReasonCode::PrivShareUnsupported));
    assert_eq!(h.state(), HandoffState::PrivateRemoteActive);
}

/// KRdp 6.8 exclusivo como observado na VM: TCP, depois greeter no seat0 com a sessão do titular inativa e
/// desbloqueada; ao desconectar, a sessão fica bloqueada e o seat continua no greeter.
#[tokio::test]
async fn seat_switch_signature_counts_as_owner_authentication() {
    let mut h = harness(CapabilityStatus::Supported);
    h.tick().await;
    h.observer.set_session(true, true);
    h.tick().await;
    assert_eq!(h.state(), HandoffState::LocalLocked);
    h.tcp(T).await;
    h.tick().await;
    assert_eq!(
        h.state(),
        HandoffState::LocalLocked,
        "TCP sozinho não é autenticação"
    );
    h.observer.set_session(false, false);
    h.observer.set_seat("c1", "greeter");
    h.audio(false).await;
    h.tick().await;
    assert!(h.effects.has("RemoteAuthInferred"));
    h.tick().await;
    assert_eq!(h.state(), HandoffState::PrivateRemoteActive);
    // Desconexão: a FSM bloqueia, o KRdp também, e o seat segue no greeter.
    h.backend(BackendEvent::TransportDown {
        transport: TransportId(T.into()),
    })
    .await;
    assert_eq!(h.state(), HandoffState::PrivateDisconnected);
    // O KRdp bloqueia a sessão e o seat segue no greeter: a sessão remota acabou, volta ao uso local bloqueado.
    h.observer.set_session(false, true);
    h.tick().await;
    assert_eq!(h.state(), HandoffState::LocalLocked);
    assert!(h.effects.has("inhibit 2 false"));
    // Reconexão: o KRdp desbloqueia ao autenticar; a inferência vem antes da checagem de I-7.
    h.tcp("tcp:3389:10.0.0.5:5001").await;
    h.observer.set_session(false, false);
    h.tick().await;
    assert_eq!(h.state(), HandoffState::PrivateRemoteActive);
    assert!(!h.effects.has("FailClosed"));
    assert!(
        !h.effects.has("activate"),
        "conexão aceita não devolve o seat"
    );
}

fn own_server() -> Harness {
    harness_with(
        BackendId::Everydesk,
        tempfile::tempdir().unwrap(),
        CapabilityStatus::Supported,
        Arc::new(FakeObserver::new()),
    )
}

/// Servidor próprio (T-185): relata a autenticação, tira a sessão da tela física só com a ordem do agente,
/// e o agente desbloqueia a sessão depois de verificar a cortina, sem segunda senha.
#[tokio::test]
async fn own_server_curtain_follows_authorization_and_the_agent_unlocks() {
    let mut h = own_server();
    h.tick().await;
    h.observer.set_session(true, true);
    h.tick().await;
    assert_eq!(h.state(), HandoffState::LocalLocked);
    h.connect("maria").await;
    assert_eq!(h.state(), HandoffState::PrepareHandoff);
    assert!(h.effects.has(&format!("curtain Some(Everydesk) {T}")));
    assert!(!h.effects.has("unlock 2"), "desbloqueio antes da cortina");
    // O servidor trocou o seat: greeter na tela física, sessão inativa e ainda bloqueada.
    h.observer.set_session(false, true);
    h.observer.set_seat("c1", "greeter");
    h.audio(false).await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::PrivateRemoteActive);
    let calls = h.effects.calls();
    let curtain = calls.iter().position(|c| c.starts_with("curtain")).unwrap();
    let unlock = calls.iter().position(|c| c == "unlock 2").unwrap();
    assert!(curtain < unlock);
    assert!(!h.effects.has("RemoteAuthInferred"));
    // Desconectar bloqueia a sessão e o seat segue no greeter.
    h.backend(BackendEvent::TransportDown {
        transport: TransportId(T.into()),
    })
    .await;
    assert_eq!(h.state(), HandoffState::PrivateDisconnected);
    assert!(h.effects.has("lock 2"));
}

/// Como no Windows, a conexão nova do titular assume a sessão privada: a antiga cai pelo agente, e a nova
/// só é verificada quando a antiga saiu (no máximo um transporte por sessão).
#[tokio::test]
async fn own_server_new_connection_takes_over_the_private_session() {
    let mut h = own_server();
    h.tick().await;
    h.observer.set_session(true, true);
    h.tick().await;
    h.connect("maria").await;
    h.observer.set_session(false, true);
    h.observer.set_seat("c1", "greeter");
    h.audio(false).await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::PrivateRemoteActive);

    const T2: &str = "tcp:3389:10.0.0.6:6000";
    h.backend(BackendEvent::TransportUp {
        transport: TransportId(T2.into()),
        remote: Some("10.0.0.6:6000".parse().unwrap()),
    })
    .await;
    h.backend(BackendEvent::Authenticated {
        transport: TransportId(T2.into()),
        user: "maria".into(),
        mode: None,
    })
    .await;
    assert_eq!(h.state(), HandoffState::PrepareHandoff);
    assert!(
        h.effects
            .has(&format!("terminate Some(Everydesk) {T} Replaced"))
    );
    assert!(h.effects.has(&format!("curtain Some(Everydesk) {T2}")));
    h.tick().await;
    assert_eq!(
        h.state(),
        HandoffState::PrepareHandoff,
        "com a antiga ainda no ar a nova espera"
    );
    h.backend(BackendEvent::TransportDown {
        transport: TransportId(T.into()),
    })
    .await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::PrivateRemoteActive);
    assert!(!h.effects.has("FailClosed"));
}

/// Negado pela política com a pessoa diante do computador: a tela física não sai da sessão dela.
#[tokio::test]
async fn own_server_denied_attempt_never_engages_the_curtain() {
    let mut h = own_server();
    h.broker.inputs.unattended.enabled = false;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::LocalActive);
    h.connect("maria").await;
    assert_eq!(h.state(), HandoffState::LocalActive);
    assert!(h.effects.has("ED-POL-004"));
    assert!(!h.effects.has("curtain"));
    assert!(!h.effects.has("unlock"));
    assert!(!h.effects.has("lock 2"));
}

/// Sem evento de autenticação não há o que inferir: TCP aberto com a sessão desbloqueada atrás do greeter
/// não abre a sessão remota.
#[tokio::test]
async fn own_server_tcp_behind_the_greeter_is_not_an_authentication() {
    let mut h = own_server();
    h.tick().await;
    h.observer.set_session(true, true);
    h.tick().await;
    h.tcp(T).await;
    h.observer.set_session(false, false);
    h.observer.set_seat("c1", "greeter");
    h.audio(false).await;
    h.tick().await;
    h.tick().await;
    assert!(!h.effects.has("RemoteAuthInferred"));
    assert!(h.state().is_local());
}

/// Monta direto, sem `validate_new`: as capacidades do teste só declaram o modo privado.
fn endpoint_set(endpoints: &[EndpointSpec]) -> EndpointSet {
    let doc: String = endpoints
        .iter()
        .map(|e| format!("[[endpoint]]\n{}\n", toml::to_string(e).unwrap()))
        .collect();
    toml::from_str(&doc).unwrap()
}

fn own_endpoint(id: &str, bind: &str, port: u16, mode: SessionMode, owner: u32) -> EndpointSpec {
    EndpointSpec {
        id: id.into(),
        bind: bind.parse().unwrap(),
        port,
        backend: BackendId::Everydesk,
        mode,
        extra_modes: Vec::new(),
        owner_uid: Some(owner),
        explicit_opt_in: mode != SessionMode::PrivateExisting,
        enabled: true,
        system_login: false,
    }
}

fn own_server_with_shared() -> Harness {
    let mut h = own_server();
    h.broker.inputs.endpoints = endpoint_set(&[
        own_endpoint("privado", "*", 3389, SessionMode::PrivateExisting, 1000),
        own_endpoint("assist", "*", 3390, SessionMode::SharedAssistance, 1000),
    ]);
    h
}

impl Harness {
    async fn connect_on(&mut self, transport: &str, remote: &str, user: &str) {
        self.connect_in(transport, remote, user, None).await;
    }

    async fn connect_in(
        &mut self,
        transport: &str,
        remote: &str,
        user: &str,
        mode: Option<SessionMode>,
    ) {
        self.backend(BackendEvent::TransportUp {
            transport: TransportId(transport.into()),
            remote: Some(remote.parse().unwrap()),
        })
        .await;
        self.backend(BackendEvent::Authenticated {
            transport: TransportId(transport.into()),
            user: user.into(),
            mode,
        })
        .await;
    }
}

fn own_server_with_both_modes() -> Harness {
    let mut h = own_server();
    let mut both = own_endpoint("acesso", "*", 3389, SessionMode::PrivateExisting, 1000);
    both.extra_modes = vec![SessionMode::SharedAssistance];
    both.explicit_opt_in = true;
    h.broker.inputs.endpoints = endpoint_set(&[both]);
    h
}

/// Um endpoint, uma porta e os dois modos (T-255): vale o que o servidor relata para a conexão, e sem
/// relato, o padrão do endpoint. Modo que o endpoint não oferece derruba a conexão antes da sessão.
#[tokio::test]
async fn one_endpoint_with_both_modes_follows_the_mode_of_the_connection() {
    let mut h = own_server_with_both_modes();
    h.tick().await;
    h.connect_in(
        "tcp:3389:10.0.0.5:5001",
        "10.0.0.5:5001",
        "maria",
        Some(SessionMode::SharedAssistance),
    )
    .await;
    assert_eq!(h.state(), HandoffState::LocalActive);
    assert!(!h.effects.has("curtain"), "{:?}", h.effects.calls());
    assert_eq!(h.count("terminate"), 0, "{:?}", h.effects.calls());

    h.connect_in(
        "tcp:3389:10.0.0.5:5002",
        "10.0.0.5:5002",
        "maria",
        Some(SessionMode::RemoteLogin),
    )
    .await;
    assert!(
        h.effects
            .has("terminate Some(Everydesk) tcp:3389:10.0.0.5:5002 Denied(BackendModeUnavailable)"),
        "{:?}",
        h.effects.calls()
    );
    assert_eq!(h.state(), HandoffState::LocalActive);

    // Sem relato (o servidor de antes da T-255), o modo padrão do endpoint: o privado.
    h.connect("maria").await;
    assert_eq!(h.state(), HandoffState::PrepareHandoff);
    assert!(h.effects.has(&format!("curtain Some(Everydesk) {T}")));
}

const SHARED: &str = "tcp:3389:10.0.0.5:5001";

impl Harness {
    async fn connect_shared(&mut self) {
        self.connect_in(
            SHARED,
            "10.0.0.5:5001",
            "maria",
            Some(SessionMode::SharedAssistance),
        )
        .await;
    }
}

/// T-267: o privado deixa a tela de login no monitor. O compartilhado que entra logo depois não segura o fim
/// do privado e traz a sessão de volta, bloqueada; a senha no monitor não o derruba.
#[tokio::test]
async fn shared_after_a_private_session_shows_it_on_the_monitor_again() {
    let mut h = own_server_with_both_modes();
    h.tick().await;
    h.observer.set_session(true, true);
    h.tick().await;
    h.connect("maria").await;
    h.observer.set_session(false, true);
    h.observer.set_seat("c1", "greeter");
    h.audio(false).await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::PrivateRemoteActive);
    let unlocks = h.count("unlock 2");
    h.observer.set_session(false, false);
    h.tick().await;
    let locks = h.count("lock 2");

    // O servidor admite o compartilhado assim que o privado começa a cair, antes de o agente ver a queda.
    h.connect_shared().await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::PrivateRemoteActive);
    assert_eq!(h.count("lock 2"), locks, "o privado ainda está saindo");
    assert!(!h.effects.has("activate"));
    h.backend(BackendEvent::TransportDown {
        transport: TransportId(T.into()),
    })
    .await;
    assert_eq!(h.state(), HandoffState::PrivateDisconnected);
    assert_eq!(h.count("lock 2"), locks + 1);
    h.observer.set_session(false, true);
    h.tick().await;
    assert_eq!(h.state(), HandoffState::LocalLocked);
    assert_eq!(h.count("activate 2"), 1, "{:?}", h.effects.calls());
    assert!(h.effects.has("SeatRestored"));
    assert_eq!(h.count("unlock 2"), unlocks, "a sessão volta bloqueada");

    h.observer.set_session(true, true);
    h.observer.set_seat("2", "user");
    h.tick().await;
    h.observer.set_session(true, false);
    h.tick().await;
    assert_eq!(h.state(), HandoffState::LocalActive);
    assert_eq!(h.count("terminate"), 0, "{:?}", h.effects.calls());

    // Quem troca de usuário no computador, com o acesso ainda no ar, fica na tela de login.
    h.observer.set_session(false, true);
    h.observer.set_seat("c1", "greeter");
    h.tick().await;
    h.tick().await;
    assert_eq!(h.count("activate 2"), 1);
}

/// Acesso privado que acaba logo depois de começar: o KDE ainda está encerrando a tela de bloqueio, o
/// `LockedHint` ainda é o de antes e o bloqueio pedido na queda se perde. A sessão só conta como bloqueada, e
/// só volta ao monitor, depois do bloqueio refeito (visto em VM).
#[tokio::test]
async fn a_late_unlock_never_leaves_the_session_open() {
    for protected in [HandoffState::PrivateDisconnected, HandoffState::FailClosed] {
        let mut h = own_server_with_both_modes();
        h.broker.cfg.stale_after = Duration::from_secs(60);
        h.tick().await;
        h.observer.set_session(true, true);
        h.tick().await;
        h.connect("maria").await;
        h.observer.set_session(false, true);
        h.observer.set_seat("c1", "greeter");
        h.audio(false).await;
        h.tick().await;
        assert_eq!(h.state(), HandoffState::PrivateRemoteActive);
        assert_eq!(h.count("unlock 2"), 1);
        if protected == HandoffState::FailClosed {
            h.audio(true).await;
            h.tick().await;
        } else {
            h.broker.cfg.grace = Duration::from_millis(500);
        }
        h.backend(BackendEvent::TransportDown {
            transport: TransportId(T.into()),
        })
        .await;
        h.connect_shared().await;
        h.tick().await;
        assert_eq!(h.state(), protected);
        assert!(!h.effects.has("activate"), "{:?}", h.effects.calls());

        // O KDE demora mais que a tolerância ao bloqueio.
        tokio::time::sleep(Duration::from_millis(600)).await;
        let locks = h.count("lock 2");
        h.observer.set_session(false, false);
        h.tick().await;
        assert_eq!(h.state(), protected);
        assert_eq!(h.count("lock 2"), locks + 1, "{:?}", h.effects.calls());
        assert!(!h.effects.has("activate"), "{:?}", h.effects.calls());

        h.audio(false).await;
        h.observer.set_session(false, true);
        h.tick().await;
        assert_eq!(h.state(), HandoffState::LocalLocked);
        assert_eq!(h.count("activate 2"), 1, "{:?}", h.effects.calls());
    }
}

/// Desbloqueio e bloqueio no mesmo ciclo, ou desbloqueio que o KDE não atendeu: a espera tem prazo.
#[tokio::test]
async fn an_unlock_that_is_never_seen_does_not_hold_the_end_of_the_private_session() {
    let mut h = own_server();
    h.tick().await;
    h.connect("maria").await;
    h.observer.set_session(false, true);
    h.observer.set_seat("c1", "greeter");
    h.audio(false).await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::PrivateRemoteActive);
    h.backend(BackendEvent::TransportDown {
        transport: TransportId(T.into()),
    })
    .await;
    h.broker.cfg.stale_after = Duration::from_secs(60);
    h.tick().await;
    assert_eq!(h.state(), HandoffState::PrivateDisconnected);
    h.broker.cfg.stale_after = Duration::ZERO;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::LocalLocked);
}

/// A sessão de outra pessoa no monitor não dá lugar, nem quando ela sai e a tela de login aparece.
#[tokio::test]
async fn shared_never_takes_the_monitor_from_another_session() {
    let mut h = own_server_with_both_modes();
    h.tick().await;
    h.observer.set_session(false, true);
    h.observer.set_seat("9", "user");
    h.tick().await;
    h.connect_shared().await;
    h.tick().await;
    h.observer.set_seat("c1", "greeter");
    h.tick().await;
    assert!(!h.effects.has("activate"), "{:?}", h.effects.calls());
}

/// Sessão aberta atrás da tela de login (Ctrl+Alt+F1): primeiro o bloqueio, depois o monitor.
#[tokio::test]
async fn shared_locks_an_open_session_before_showing_it() {
    let mut h = own_server_with_both_modes();
    h.tick().await;
    h.observer.set_session(false, false);
    h.observer.set_seat("c1", "greeter");
    h.tick().await;
    h.connect_shared().await;
    h.tick().await;
    assert!(h.effects.has("lock 2"));
    assert!(!h.effects.has("activate"));
    h.observer.set_session(false, true);
    h.tick().await;
    assert_eq!(h.count("activate 2"), 1);
}

#[tokio::test]
async fn shared_leaves_the_login_screen_alone_when_refused_or_too_late() {
    let mut h = own_server_with_both_modes();
    h.tick().await;
    h.observer.set_session(false, true);
    h.observer.set_seat("c1", "greeter");
    h.broker.inputs.unattended.enabled = false;
    h.connect_shared().await;
    h.tick().await;
    assert!(h.effects.has("Denied(PolUnattendedDisabled)"));
    assert!(!h.effects.has("activate"));

    let mut h = own_server_with_both_modes();
    h.broker.cfg.shared_seat_wait = Duration::ZERO;
    h.tick().await;
    h.observer.set_session(false, true);
    *h.observer.seat.lock().unwrap() = None;
    h.connect_shared().await;
    h.tick().await;
    h.observer.set_seat("c1", "greeter");
    h.tick().await;
    assert!(!h.effects.has("activate"), "{:?}", h.effects.calls());
}

/// O servidor próprio libera o compartilhado ao admitir a conexão, sem esperar o agente, e ela entra na
/// sessão viva do titular: a política do acesso não assistido vale como no privado.
#[tokio::test]
async fn shared_endpoint_is_held_to_the_unattended_policy() {
    let mut h = own_server_with_shared();
    h.tick().await;
    h.connect_on("tcp:3390:203.0.113.9:6000", "203.0.113.9:6000", "maria")
        .await;
    assert!(
        h.effects
            .has("terminate Some(Everydesk) tcp:3390:203.0.113.9:6000 Denied(PolDenied)"),
        "{:?}",
        h.effects.calls()
    );
    h.broker.inputs.unattended.enabled = false;
    h.connect_on("tcp:3390:10.0.0.5:5001", "10.0.0.5:5001", "maria")
        .await;
    assert!(
        h.effects
            .has("terminate Some(Everydesk) tcp:3390:10.0.0.5:5001 Denied(PolUnattendedDisabled)")
    );
    h.broker.inputs.unattended.enabled = true;
    h.connect_on("tcp:3390:10.0.0.5:5002", "10.0.0.5:5002", "maria")
        .await;
    assert_eq!(h.count("terminate"), 2, "{:?}", h.effects.calls());
    assert_eq!(h.state(), HandoffState::LocalActive);
    assert!(!h.effects.has("curtain"));
}

/// Revogação com o compartilhado no ar (SEC-10): sem instância da FSM, o broker o derruba uma vez.
#[tokio::test]
async fn revoking_unattended_access_ends_the_shared_connection_once() {
    const SHARED_T: &str = "tcp:3390:10.0.0.5:5002";
    let mut h = own_server_with_shared();
    h.tick().await;
    h.connect_on(SHARED_T, "10.0.0.5:5002", "maria").await;
    h.tick().await;
    assert_eq!(h.count("terminate"), 0);
    let mut inputs = h.broker.inputs.clone();
    inputs.unattended.enabled = false;
    h.broker
        .handle(BrokerInput::InputsChanged(Box::new(inputs)))
        .await;
    h.tick().await;
    h.tick().await;
    assert_eq!(
        h.count(&format!(
            "terminate Some(Everydesk) {SHARED_T} Denied(PolUnattendedDisabled)"
        )),
        1,
        "encerra uma vez e espera a queda do transporte"
    );
    assert_eq!(h.state(), HandoffState::LocalActive);
}

/// Titulares na mesma porta, em IPs diferentes (aceito por `validate_new` e pelo servidor próprio): a
/// conexão é de quem autenticou, não do primeiro endpoint da porta.
#[tokio::test]
async fn holders_sharing_a_port_get_their_own_endpoint() {
    let mut h = own_server();
    h.broker.inputs.endpoints = endpoint_set(&[
        own_endpoint(
            "maria",
            "10.0.0.1",
            3389,
            SessionMode::PrivateExisting,
            1000,
        ),
        own_endpoint("joao", "10.0.0.2", 3389, SessionMode::PrivateExisting, 1001),
    ]);
    h.broker.inputs.unattended.allowed_uids = vec![1000, 1001];
    h.observer.sessions.lock().unwrap().push(LogindSession {
        id: "3".into(),
        uid: 1001,
        user_name: "joao".into(),
        vt: Some(3),
        leader_pid: Some(300),
        ..session(false, true)
    });
    h.tick().await;
    h.connect_on(T, "10.0.0.5:5000", "joao").await;
    assert!(!h.effects.has("Denied"), "{:?}", h.effects.calls());
    assert_eq!(
        h.broker.instances["3"].machine.state(),
        HandoffState::PrepareHandoff
    );
    assert!(h.effects.has(&format!("curtain Some(Everydesk) {T}")));
    assert_eq!(h.state(), HandoffState::LocalActive);
    h.backend(BackendEvent::TransportDown {
        transport: TransportId(T.into()),
    })
    .await;
    assert!(h.effects.has(&format!("conn joao {T} false")));
}

/// O mesmo titular com modos diferentes na porta: tratar o privado como compartilhado poria a conexão na
/// sessão viva sem cortina, e o contrário tiraria a tela de quem está diante do computador.
#[tokio::test]
async fn same_holder_with_two_modes_on_one_port_is_refused() {
    let mut h = own_server();
    h.broker.inputs.endpoints = endpoint_set(&[
        own_endpoint(
            "assist",
            "10.0.0.1",
            3389,
            SessionMode::SharedAssistance,
            1000,
        ),
        own_endpoint(
            "privado",
            "10.0.0.2",
            3389,
            SessionMode::PrivateExisting,
            1000,
        ),
    ]);
    h.tick().await;
    h.connect_on(T, "10.0.0.5:5000", "maria").await;
    assert!(h.effects.has(&format!(
        "terminate Some(Everydesk) {T} Denied(BackendNoEventSource)"
    )));
    assert_eq!(h.state(), HandoffState::LocalActive);
    assert!(!h.effects.has("curtain"));
}

/// Visto em VM: com o acesso não assistido desligado, o KRdp exclusivo levava o seat ao greeter antes da
/// negação, e quem estava diante do computador ficava fora da própria sessão.
#[tokio::test]
async fn denied_seat_switch_gives_the_screen_back_to_the_local_session() {
    let mut h = harness(CapabilityStatus::Supported);
    h.broker.inputs.unattended.enabled = false;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::LocalActive);
    h.tcp(T).await;
    h.observer.set_session(false, false);
    h.observer.set_seat("c1", "greeter");
    h.tick().await;
    assert!(h.effects.has("RemoteAuthInferred"));
    assert!(h.effects.has("ED-POL-004"));
    let calls = h.effects.calls();
    let terminate = calls
        .iter()
        .position(|c| c.starts_with("terminate"))
        .unwrap();
    let activate = calls.iter().position(|c| c == "activate 2").unwrap();
    assert!(terminate < activate, "a conexão cai antes de a tela voltar");
    assert!(h.effects.has("SeatRestored"));
    assert_eq!(h.state(), HandoffState::LocalActive);
    assert!(
        !h.effects.has("lock 2"),
        "negar não bloqueia o usuário presente"
    );
}

#[tokio::test]
async fn local_user_switch_with_a_pending_scan_is_not_an_authentication() {
    let mut h = harness(CapabilityStatus::Supported);
    h.tick().await;
    h.tcp(T).await;
    // "Trocar usuário" no Plasma bloqueia a sessão antes de ir ao greeter.
    h.observer.set_session(false, true);
    h.observer.set_seat("c1", "greeter");
    h.tick().await;
    h.tick().await;
    assert!(h.state().is_local());
    assert!(!h.effects.has("RemoteAuthInferred"));
    assert!(!h.effects.has("audio 2 true"));
}

const DECOY: &str = "tcp:3389:10.0.0.66:40000";

impl Harness {
    fn count(&self, needle: &str) -> usize {
        self.effects
            .calls()
            .iter()
            .filter(|c| c.contains(needle))
            .count()
    }
}

/// Um TCP a mais na porta (de qualquer um, sem credencial) não pode tirar da política a conexão que o
/// KRdp já autenticou: sem saber qual dos dois autenticou, os dois são recusados (Q11).
#[tokio::test]
async fn stale_or_ambiguous_transports_are_refused_and_the_screen_given_back() {
    let mut h = harness(CapabilityStatus::Supported);
    h.tick().await;
    assert_eq!(h.state(), HandoffState::LocalActive);
    h.tcp(T).await;
    h.tcp(DECOY).await;
    h.observer.set_session(false, false);
    h.observer.set_seat("c1", "greeter");
    h.tick().await;
    assert!(!h.effects.has("RemoteAuthInferred"));
    for transport in [T, DECOY] {
        assert!(
            h.effects.has(&format!(
                "terminate Some(Krdp) {transport} Denied(BackendNoEventSource)"
            )),
            "{:?}",
            h.effects.calls()
        );
    }
    assert!(h.effects.has("audit RemoteDenied Some(\"ED-BKD-004\")"));
    let calls = h.effects.calls();
    let terminate = calls
        .iter()
        .position(|c| c.starts_with("terminate"))
        .unwrap();
    let activate = calls.iter().position(|c| c == "activate 2").unwrap();
    assert!(terminate < activate, "a conexão cai antes de a tela voltar");
    assert!(h.effects.has("SeatRestored"));
    assert!(!h.effects.has("lock 2"));
    assert_eq!(h.state(), HandoffState::LocalActive);
    let published = h.effects.published.lock().unwrap().last().cloned().unwrap();
    assert_eq!(published.reason, Some(ReasonCode::BackendNoEventSource));
    // Recusados uma vez: o ciclo seguinte espera a queda.
    h.tick().await;
    assert_eq!(h.count("terminate"), 2);
}

/// Sessão bloqueada que o KRdp desbloqueou ao autenticar volta a ficar bloqueada, como na negação pela FSM.
#[tokio::test]
async fn ambiguous_seat_switch_locks_the_session_again() {
    let mut h = harness(CapabilityStatus::Supported);
    h.tick().await;
    h.observer.set_session(true, true);
    h.tick().await;
    assert_eq!(h.state(), HandoffState::LocalLocked);
    let locks = h.count("lock 2");
    h.tcp(T).await;
    h.tcp(DECOY).await;
    h.observer.set_session(false, false);
    h.observer.set_seat("c1", "greeter");
    h.tick().await;
    assert_eq!(h.count("Denied(BackendNoEventSource)"), 2);
    assert_eq!(h.count("lock 2"), locks + 1);
    assert!(!h.effects.has("activate 2"));
    assert_eq!(h.state(), HandoffState::LocalLocked);
}

#[tokio::test]
async fn scan_during_an_active_session_is_never_inferred() {
    let mut h = harness(CapabilityStatus::Supported);
    h.reach_private_active().await;
    h.observer.set_session(false, false);
    h.tcp("tcp:3389:10.0.0.9:7000").await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::PrivateRemoteActive);
    assert!(!h.effects.has("SessRemoteAlreadyActive"));
}

#[tokio::test]
async fn reconnect_share_survives_the_backend_restart_and_resumes_with_the_owner() {
    let mut h = harness(CapabilityStatus::Supported);
    h.broker.inputs.capabilities.backends[0].features.insert(
        Feature::SharedAssistanceReconnect,
        CapabilityStatus::Supported,
    );
    h.reach_private_active().await;
    h.broker
        .on_share(
            "2",
            ShareRequest::Grant {
                scope: ShareScope::Control,
                duration_secs: 600,
            },
        )
        .await
        .unwrap();
    assert_eq!(h.state(), HandoffState::SharedAssistance);
    assert!(h.effects.has("share Shared(Control)"));
    // O KRdp reinicia sem o modo exclusivo: o transporte cai e o stream some.
    h.backend(BackendEvent::TransportDown {
        transport: TransportId(T.into()),
    })
    .await;
    // Sessão de volta na console por consentimento: sem stream nem transporte, nada de fail-closed.
    h.observer.set_session(true, false);
    h.observer.set_seat("2", "user");
    h.broker.cfg.stale_after = SHORT_STALE;
    h.tick().await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::SharedAssistance);
    assert!(!h.effects.has("FailClosed"));
    // O titular reconecta e o compartilhamento segue com o novo transporte.
    h.connect("maria").await;
    assert_eq!(h.state(), HandoffState::SharedAssistance);
    h.backend(BackendEvent::StreamStarted {
        transport: TransportId(T.into()),
        session_id: "2".into(),
    })
    .await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::SharedAssistance);
    assert!(!h.broker.instances["2"].machine.data().share_reconnect);
}

#[tokio::test]
async fn restart_restores_and_reverifies() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let observer = Arc::new(FakeObserver::new());
    let mut h = harness_in(dir, CapabilityStatus::Supported, observer.clone());
    h.reach_private_active().await;
    let Harness { _dir, .. } = h;

    // Novo broker no mesmo boot encontra o estado persistido e reverifica em vez de derrubar.
    let effects = Arc::new(FakeEffects::default());
    let (mut broker, _handle, _rx) = Broker::new(
        BrokerConfig::new(&path),
        effects.clone(),
        observer.clone(),
        inputs(CapabilityStatus::Supported),
    );
    broker.on_tick().await;
    assert_eq!(
        broker.instances["2"].machine.state(),
        HandoffState::PrepareHandoff
    );
    assert!(effects.has("audit AgentRestarted"));
}

#[tokio::test]
async fn snapshot_from_previous_boot_is_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let store = SnapshotStore::new(dir.path().to_path_buf(), "boot-velho".into());
    let target = TargetSession {
        uid: 1000,
        session_id: "2".into(),
    };
    let mut machine = Machine::new(target.clone(), true, 0);
    machine.step(
        Event::AgentRestarted {
            persisted: None,
            transport: None,
        },
        &Context {
            private_existing_supported: true,
            shared_in_place_supported: false,
            shared_reconnect_supported: false,
            allow_takeover_unlocked: true,
            physical_share_allowed: true,
            share_max_secs: 60,
            handoff_timeout_secs: 15,
            inhibit_sleep: true,
            target_active_on_seat: false,
            target_locked: true,
            unlock_after_curtain: false,
            new_connection_takes_over: false,
        },
        0,
    );
    store.save("2", &machine.snapshot()).unwrap();
    let mut h = harness_in(
        dir,
        CapabilityStatus::Supported,
        Arc::new(FakeObserver::new()),
    );
    h.tick().await;
    assert_eq!(h.state(), HandoffState::LocalActive);
}

#[tokio::test]
async fn corrupt_snapshot_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("2.json"), b"{nao-e-json").unwrap();
    let mut h = harness_in(
        dir,
        CapabilityStatus::Supported,
        Arc::new(FakeObserver::new()),
    );
    h.tick().await;
    assert_eq!(h.state(), HandoffState::FailClosed);
    assert!(
        h.effects
            .has("audit FailClosedEntered Some(\"ED-PRIV-013\")")
    );
}

#[tokio::test]
async fn session_end_discards_instance_and_snapshot() {
    let mut h = harness(CapabilityStatus::Supported);
    h.reach_private_active().await;
    *h.observer.sessions.lock().unwrap() = vec![];
    h.tick().await;
    assert!(h.broker.instances.is_empty());
    assert!(h.effects.has("SessionGone"));
    // Sem instância não há publicação de estado: o aviso da tela de login só esquece a sessão por aqui.
    assert!(h.effects.has("discarded 2"));
}

#[tokio::test]
async fn unauthenticated_tcp_connection_cannot_kill_private_session() {
    let mut h = harness(CapabilityStatus::Supported);
    h.reach_private_active().await;
    // Alguém na rede abre uma conexão TCP na porta sem autenticar.
    h.backend(BackendEvent::TransportUp {
        transport: TransportId("tcp:3389:10.0.0.66:4444".into()),
        remote: Some("10.0.0.66:4444".parse().unwrap()),
    })
    .await;
    h.audio(false).await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::PrivateRemoteActive);
}

#[tokio::test]
async fn second_authenticated_transport_is_denied_without_failing_the_first() {
    let mut h = harness(CapabilityStatus::Supported);
    h.reach_private_active().await;
    let intruder = TransportId("tcp:3389:10.0.0.77:5555".into());
    h.backend(BackendEvent::TransportUp {
        transport: intruder.clone(),
        remote: Some("10.0.0.77:5555".parse().unwrap()),
    })
    .await;
    h.backend(BackendEvent::Authenticated {
        transport: intruder,
        user: "maria".into(),
        mode: None,
    })
    .await;
    assert!(h.effects.has("Denied(SessRemoteAlreadyActive)"));
    h.audio(false).await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::PrivateRemoteActive);
}

/// A recusa antes do handoff marca o transporte: até o backend relatar a queda ele continua autenticado e,
/// contado em I-5, levaria a sessão em curso do titular a fail-closed.
#[tokio::test]
async fn transport_denied_before_the_handoff_does_not_count_for_i5() {
    let mut h = harness(CapabilityStatus::Supported);
    h.reach_private_active().await;
    let other = TransportId("tcp:3389:10.0.0.77:5555".into());
    h.backend(BackendEvent::TransportUp {
        transport: other.clone(),
        remote: Some("10.0.0.77:5555".parse().unwrap()),
    })
    .await;
    h.backend(BackendEvent::Authenticated {
        transport: other,
        user: "joao".into(),
        mode: None,
    })
    .await;
    assert!(h.effects.has("Denied(SessIdentityMismatch)"));
    h.audio(false).await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::PrivateRemoteActive);
    assert!(!h.effects.has("SessRemoteAlreadyActive"));
}

#[tokio::test]
async fn fail_closed_retry_does_not_restart_backend_without_live_transport() {
    let mut h = harness(CapabilityStatus::Supported);
    h.reach_private_active().await;
    h.backend(BackendEvent::TransportDown {
        transport: TransportId(T.into()),
    })
    .await;
    h.audio(true).await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::FailClosed);
    let terminates_before = h
        .effects
        .calls()
        .iter()
        .filter(|c| c.starts_with("terminate"))
        .count();
    h.broker
        .handle(BrokerInput::Timer {
            session_id: "2".into(),
            event: Event::FailClosedRetry,
        })
        .await;
    let terminates_after = h
        .effects
        .calls()
        .iter()
        .filter(|c| c.starts_with("terminate"))
        .count();
    assert_eq!(terminates_before, terminates_after);
}

#[tokio::test]
async fn revoking_unattended_access_ends_ongoing_session_once() {
    let mut h = harness(CapabilityStatus::Supported);
    h.reach_private_active().await;
    let mut inputs = inputs(CapabilityStatus::Supported);
    inputs.unattended.enabled = false;
    h.broker
        .handle(BrokerInput::InputsChanged(Box::new(inputs)))
        .await;
    h.audio(false).await;
    h.tick().await;
    h.tick().await;
    let denials = h
        .effects
        .calls()
        .iter()
        .filter(|c| c.contains("Denied(PolUnattendedDisabled)"))
        .count();
    assert_eq!(denials, 1, "encerra uma vez e espera a queda do transporte");
    // A queda do transporte segue o caminho normal: privacidade mantida e sessão bloqueada.
    h.backend(BackendEvent::TransportDown {
        transport: TransportId(T.into()),
    })
    .await;
    assert_eq!(h.state(), HandoffState::PrivateDisconnected);
}

const PUBLIC_T: &str = "tcp:3389:203.0.113.9:6000";

fn grant(valid_until_unix: i64) -> SourceGrant {
    SourceGrant {
        session_id: "cp-1".into(),
        source: "203.0.113.9".parse().unwrap(),
        port: 3389,
        valid_until_unix,
    }
}

fn now_unix() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

impl Harness {
    async fn connect_public(&mut self) {
        self.backend(BackendEvent::TransportUp {
            transport: TransportId(PUBLIC_T.into()),
            remote: Some("203.0.113.9:6000".parse().unwrap()),
        })
        .await;
        self.backend(BackendEvent::Authenticated {
            transport: TransportId(PUBLIC_T.into()),
            user: "maria".into(),
            mode: None,
        })
        .await;
    }

    async fn set_grants(&mut self, grants: Vec<SourceGrant>) {
        let mut inputs = inputs(CapabilityStatus::Supported);
        inputs.grants = grants;
        self.broker
            .handle(BrokerInput::InputsChanged(Box::new(inputs)))
            .await;
    }

    fn denials(&self) -> usize {
        self.effects
            .calls()
            .iter()
            .filter(|c| c.starts_with("terminate") && c.contains("PolDenied"))
            .count()
    }
}

#[tokio::test]
async fn public_origin_without_grant_is_denied() {
    let mut h = harness(CapabilityStatus::Supported);
    h.tick().await;
    h.observer.set_session(true, true);
    h.tick().await;
    h.connect_public().await;
    assert_eq!(h.state(), HandoffState::LocalLocked);
    assert_eq!(h.denials(), 1);
}

#[tokio::test]
async fn expired_grant_does_not_admit_new_connection() {
    let mut h = harness(CapabilityStatus::Supported);
    h.set_grants(vec![grant(now_unix() - 1)]).await;
    h.tick().await;
    h.observer.set_session(true, true);
    h.tick().await;
    h.connect_public().await;
    assert_eq!(h.state(), HandoffState::LocalLocked);
    assert_eq!(h.denials(), 1);
}

#[tokio::test]
async fn grant_admits_and_only_revocation_ends_the_session() {
    let mut h = harness(CapabilityStatus::Supported);
    h.set_grants(vec![grant(now_unix() + 600)]).await;
    h.tick().await;
    h.observer.set_session(true, true);
    h.tick().await;
    h.connect_public().await;
    assert_eq!(h.state(), HandoffState::PrepareHandoff);
    assert_eq!(h.denials(), 0);
    // Vencer a validade fecha o firewall para conexões novas, mas não derruba quem já entrou.
    h.set_grants(vec![grant(now_unix() - 1)]).await;
    h.tick().await;
    h.tick().await;
    assert_eq!(h.denials(), 0);
}

#[tokio::test]
async fn revoked_grant_ends_ongoing_session() {
    let mut h = harness(CapabilityStatus::Supported);
    h.set_grants(vec![grant(now_unix() + 600)]).await;
    h.tick().await;
    h.observer.set_session(true, true);
    h.tick().await;
    h.connect_public().await;
    h.observer.set_session(false, false);
    h.observer.set_seat("c1", "greeter");
    h.backend(BackendEvent::StreamStarted {
        transport: TransportId(PUBLIC_T.into()),
        session_id: "2".into(),
    })
    .await;
    h.audio(false).await;
    h.tick().await;
    assert_eq!(h.state(), HandoffState::PrivateRemoteActive);
    h.set_grants(Vec::new()).await;
    h.audio(false).await;
    h.tick().await;
    h.tick().await;
    assert_eq!(
        h.denials(),
        1,
        "encerra uma vez e espera a queda do transporte"
    );
}

#[tokio::test]
async fn unresolved_domain_account_reports_directory() {
    let mut h = harness(CapabilityStatus::Supported);
    h.tick().await;
    h.observer.set_session(true, true);
    h.tick().await;
    h.connect("maria@corp.example.com").await;
    assert_eq!(h.state(), HandoffState::LocalLocked);
    assert!(
        h.effects
            .calls()
            .iter()
            .any(|c| c.contains("DirectoryUnavailable")),
        "{:?}",
        h.effects.calls()
    );
}

#[test]
fn transport_port_parsing() {
    assert_eq!(parse_transport_port(&TransportId(T.into())), Some(3389));
    assert_eq!(parse_transport_port(&TransportId("x".into())), None);
}

/// O DM abriu outra sessão em vez de devolver esta (Plasma Login com sessão de login automático): sem
/// transporte e fora do seat, a sessão retomada não pode ficar desbloqueada para trás.
#[tokio::test]
async fn reclaim_that_ends_in_another_session_locks_the_target() {
    let mut h = harness(CapabilityStatus::Supported);
    h.broker.cfg.reclaim_elsewhere_grace = Duration::from_millis(0);
    h.reach_private_active().await;
    h.broker
        .handle(BrokerInput::ReclaimHook {
            session_id: "2".into(),
        })
        .await;
    assert_eq!(h.state(), HandoffState::LocalReclaim);
    assert!(h.effects.has("terminate"));
    h.backend(BackendEvent::TransportDown {
        transport: TransportId(T.into()),
    })
    .await;
    // O KRdp parou antes de bloquear: sessão desbloqueada e inativa, seat numa sessão nova.
    h.observer.set_session(false, false);
    h.observer.set_seat("9", "user");
    let locks = |h: &Harness| {
        h.effects
            .calls()
            .iter()
            .filter(|c| c.as_str() == "lock 2")
            .count()
    };
    let before = locks(&h);
    h.tick().await;
    assert_eq!(locks(&h), before + 1, "{:?}", h.effects.calls());
    assert_eq!(h.state(), HandoffState::LocalReclaim);
}

/// O backend não derrubou o remoto: com o titular na console e o transporte vivo, a retomada não pode
/// ficar parada; vencido o prazo do handoff, falha fechada e o encerramento se repete.
#[tokio::test]
async fn reclaim_with_the_remote_still_connected_fails_closed_after_the_handoff_timeout() {
    let mut h = harness(CapabilityStatus::Supported);
    h.reach_private_active().await;
    h.broker
        .handle(BrokerInput::ReclaimHook {
            session_id: "2".into(),
        })
        .await;
    assert_eq!(h.state(), HandoffState::LocalReclaim);
    assert!(
        h.broker.instances["2"]
            .timers
            .contains_key(&TimerKind::Handoff)
    );
    h.observer.set_session(true, false);
    h.observer.set_seat("2", "user");
    h.tick().await;
    assert_eq!(h.state(), HandoffState::LocalReclaim);
    let generation = h.broker.instances["2"].machine.data().handoff_gen;
    h.broker
        .handle(BrokerInput::Timer {
            session_id: "2".into(),
            event: Event::HandoffTimeout { generation },
        })
        .await;
    assert_eq!(h.state(), HandoffState::FailClosed);
    assert!(h.effects.has("ED-PRIV-007"), "{:?}", h.effects.calls());
    let terminates = |h: &Harness| {
        h.effects
            .calls()
            .iter()
            .filter(|c| c.starts_with("terminate"))
            .count()
    };
    let before = terminates(&h);
    h.broker
        .handle(BrokerInput::Timer {
            session_id: "2".into(),
            event: Event::FailClosedRetry,
        })
        .await;
    assert!(terminates(&h) > before, "{:?}", h.effects.calls());
}

/// Caminho normal: o DM devolve a própria sessão ao seat logo depois da autenticação; nada é bloqueado.
#[tokio::test]
async fn reclaim_returned_to_the_seat_completes_without_locking() {
    let mut h = harness(CapabilityStatus::Supported);
    h.broker.cfg.reclaim_elsewhere_grace = Duration::from_millis(0);
    h.reach_private_active().await;
    h.broker
        .handle(BrokerInput::ReclaimHook {
            session_id: "2".into(),
        })
        .await;
    h.backend(BackendEvent::TransportDown {
        transport: TransportId(T.into()),
    })
    .await;
    let before = h.effects.calls().len();
    h.observer.set_session(true, false);
    h.observer.set_seat("2", "user");
    h.tick().await;
    assert_eq!(h.state(), HandoffState::LocalActive);
    assert!(
        !h.effects.calls()[before..].iter().any(|c| c == "lock 2"),
        "{:?}",
        h.effects.calls()
    );
}
