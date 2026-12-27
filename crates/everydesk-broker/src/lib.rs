//! Session Broker: um ator que liga a máquina de estados pura ao logind, aos eventos de
//! backend, aos timers e ao monitor de invariantes. Toda decisão de privacidade passa por `everydesk_core::fsm`.

mod store;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use everydesk_core::backend::BackendEvent;
use everydesk_core::capability::HostCapabilities;
use everydesk_core::endpoint::{EndpointSet, EndpointSpec};
use everydesk_core::fsm::{
    Action, AuditKind, AuditRecord, Authorization, Context, Event, Machine, Outcome,
    TerminateReason, TransportId,
};
use everydesk_core::invariant::{self, InvariantId, Obs, Observations, SeatActive, Verdict};
use everydesk_core::mode::{
    BackendId, CurtainMechanism, Feature, SessionMode, ShareMode, ShareScope,
};
use everydesk_core::policy::PolicyDocument;
use everydesk_core::reason::ReasonCode;
use everydesk_core::session::{LogindSession, TargetSession, select_target};
use everydesk_core::state::{HandoffState, PrivacyState};
use everydesk_core::unattended::{
    AccessRequest, MinuteOfDay, SourceGrant, UnattendedConfig, Weekday,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

pub use store::SnapshotStore;

/// Tudo o que o broker precisa saber do agente para decidir; trocado inteiro quando a configuração muda.
#[derive(Debug, Clone)]
pub struct Inputs {
    pub capabilities: HostCapabilities,
    pub policy: PolicyDocument,
    pub unattended: UnattendedConfig,
    pub endpoints: EndpointSet,
    /// Liberações vigentes do Control Plane; a agentd tira daqui o que foi revogado.
    pub grants: Vec<SourceGrant>,
}

/// Efeitos no mundo externo; implementados pelo agentd (backends, logind, agente de sessão, auditoria, D-Bus).
#[async_trait]
pub trait Effects: Send + Sync + fmt::Debug {
    async fn terminate_remote(
        &self,
        backend: Option<BackendId>,
        transport: Option<&TransportId>,
        reason: TerminateReason,
    ) -> Result<(), String>;
    async fn lock_session(&self, session_id: &str) -> Result<(), String>;
    async fn unlock_session(&self, session_id: &str) -> Result<(), String>;
    async fn activate_session(&self, session_id: &str) -> Result<(), String>;
    async fn set_sleep_inhibitor(&self, session_id: &str, on: bool) -> Result<(), String>;
    async fn set_private_audio(&self, target: &TargetSession, private: bool) -> Result<(), String>;
    async fn set_share_mode(
        &self,
        backend: Option<BackendId>,
        mode: ShareMode,
    ) -> Result<(), String>;
    async fn engage_curtain(
        &self,
        backend: Option<BackendId>,
        transport: &TransportId,
    ) -> Result<(), String>;
    async fn audit(&self, target: &TargetSession, record: &AuditRecord, status: &SessionStatus);
    async fn audit_connection(
        &self,
        endpoint: &EndpointSpec,
        transport: &TransportId,
        remote: Option<SocketAddr>,
        up: bool,
    );
    async fn publish_state(&self, status: &SessionStatus);
    /// Sessão encerrada: a instância some sem publicar outro estado, e o que o agente deriva por sessão
    /// (o aviso da tela de login) precisa esquecê-la.
    async fn session_discarded(&self, session_id: &str);
}

/// Leituras do sistema que o broker consulta a cada ciclo.
#[async_trait]
pub trait Observer: Send + Sync + fmt::Debug {
    async fn sessions(&self) -> Result<Vec<LogindSession>, String>;
    async fn seat0_active(&self) -> Result<Option<SeatActive>, String>;
    fn resolve_uid(&self, user: &str) -> Option<u32>;
    fn user_gids(&self, uid: u32) -> Vec<u32>;
    fn local_time(&self) -> (Weekday, MinuteOfDay);
    fn boot_id(&self) -> String;

    /// Alguma saída física (conector DRM) acionada: base de I-1 com `CompositorOutputs`. Telas virtuais do
    /// compositor não são conectores DRM e nunca contam. `None` quando não há como observar.
    fn physical_outputs_enabled(&self) -> Option<bool> {
        None
    }
}

#[derive(Debug, Clone)]
pub struct BrokerConfig {
    pub state_dir: PathBuf,
    pub monitor_interval: Duration,
    /// Tolerância para invariantes que dependem de ação assíncrona recém-emitida (bloqueio, áudio).
    pub grace: Duration,
    /// Tempo máximo com observação desconhecida num estado protegido antes de falhar fechado.
    pub stale_after: Duration,
    /// Prazo para o DM devolver a sessão retomada ao seat (o Plasma Login leva 1–2 s) antes de o agente
    /// concluir que a retomada foi parar noutra sessão.
    pub reclaim_elsewhere_grace: Duration,
    /// Quanto depois da admissão o compartilhado ainda traz a sessão da tela de login para o monitor: o
    /// acesso privado que acabou de sair leva um instante para ser conferido. Passado isso, quem for à tela
    /// de login no computador fica nela.
    pub shared_seat_wait: Duration,
}

impl BrokerConfig {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            monitor_interval: Duration::from_millis(500),
            grace: Duration::from_secs(3),
            stale_after: Duration::from_secs(5),
            reclaim_elsewhere_grace: Duration::from_secs(10),
            shared_seat_wait: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareRequest {
    Grant {
        scope: ShareScope,
        duration_secs: u32,
    },
    Revoke,
}

#[derive(Debug)]
pub enum BrokerInput {
    Backend {
        backend: BackendId,
        event: BackendEvent,
    },
    Share {
        session_id: String,
        request: ShareRequest,
        reply: oneshot::Sender<Result<(), ReasonCode>>,
    },
    AudioReport {
        session_id: String,
        physical_audio_running: bool,
        host_capture_active: bool,
    },
    /// Autenticação presencial confirmada antes da ativação da sessão (gancho opcional do greeter).
    ReclaimHook {
        session_id: String,
    },
    InputsChanged(Box<Inputs>),
    Timer {
        session_id: String,
        event: Event,
    },
    Tick,
}

/// Estado publicado para D-Bus, CLI, painel e Control Plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStatus {
    pub session_id: String,
    pub uid: u32,
    pub handoff: HandoffState,
    pub privacy: PrivacyState,
    pub reason: Option<ReasonCode>,
    pub since_ms: u64,
    pub endpoint: Option<String>,
    pub remote: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BrokerHandle {
    tx: mpsc::Sender<BrokerInput>,
    status: Arc<RwLock<BTreeMap<String, SessionStatus>>>,
}

impl BrokerHandle {
    pub async fn send(&self, input: BrokerInput) -> bool {
        self.tx.send(input).await.is_ok()
    }

    pub fn sender(&self) -> mpsc::Sender<BrokerInput> {
        self.tx.clone()
    }

    pub fn status(&self) -> Vec<SessionStatus> {
        self.status
            .read()
            .map(|s| s.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn session_status(&self, session_id: &str) -> Option<SessionStatus> {
        self.status
            .read()
            .ok()
            .and_then(|s| s.get(session_id).cloned())
    }

    pub async fn request_share(
        &self,
        session_id: &str,
        request: ShareRequest,
    ) -> Result<(), ReasonCode> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(BrokerInput::Share {
                session_id: session_id.to_owned(),
                request,
                reply,
            })
            .await
            .map_err(|_| ReasonCode::BackendError)?;
        rx.await.unwrap_or(Err(ReasonCode::BackendError))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TimerKind {
    Handoff,
    Share,
    Retry,
}

#[derive(Debug, Clone)]
struct PendingTransport {
    endpoint_id: String,
    backend: BackendId,
    remote: Option<SocketAddr>,
    /// Só transportes autenticados contam para I-5: conexão TCP sem login não vê nada e,
    /// se contasse, qualquer um na rede derrubaria a sessão privada abrindo uma conexão.
    authenticated: bool,
    /// Negado e em encerramento; ainda conta para sair do fail-closed, não para I-5.
    denied: bool,
    shared: Option<SharedAccess>,
}

/// Transporte compartilhado admitido, que não passa pela FSM.
#[derive(Debug, Clone, Copy)]
struct SharedAccess {
    /// A política o reavalia a cada ciclo por aqui.
    uid: u32,
    /// Até quando a sessão ainda pode voltar da tela de login para o monitor por causa dele.
    show_until: Option<Instant>,
}

#[derive(Debug)]
struct Instance {
    machine: Machine,
    endpoint_id: Option<String>,
    backend: Option<BackendId>,
    stream_session: Option<Option<String>>,
    audio: Option<(bool, bool, Instant)>,
    unknown_since: HashMap<InvariantId, Instant>,
    entered: Instant,
    timers: HashMap<TimerKind, JoinHandle<()>>,
    last_reason: Option<ReasonCode>,
    /// Desbloqueio pedido e ainda não visto no logind. O KDE leva até uns 2 s para encerrar a tela de
    /// bloqueio; até lá o `LockedHint` é o de antes, e um bloqueio pedido nesse meio-tempo é ignorado.
    unlocking: Option<Instant>,
}

impl Instance {
    fn new(machine: Machine) -> Self {
        Self {
            machine,
            endpoint_id: None,
            backend: None,
            stream_session: None,
            audio: None,
            unknown_since: HashMap::new(),
            entered: Instant::now(),
            timers: HashMap::new(),
            last_reason: None,
            unlocking: None,
        }
    }

    fn cancel_timer(&mut self, kind: TimerKind) {
        if let Some(handle) = self.timers.remove(&kind) {
            handle.abort();
        }
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        for (_, handle) in self.timers.drain() {
            handle.abort();
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug)]
pub struct Broker {
    cfg: BrokerConfig,
    effects: Arc<dyn Effects>,
    observer: Arc<dyn Observer>,
    inputs: Inputs,
    store: SnapshotStore,
    instances: HashMap<String, Instance>,
    pending: HashMap<TransportId, PendingTransport>,
    sessions: Vec<LogindSession>,
    seat0: Obs<Option<SeatActive>>,
    physical_outputs: Obs<bool>,
    tx: mpsc::Sender<BrokerInput>,
    status: Arc<RwLock<BTreeMap<String, SessionStatus>>>,
}

impl Broker {
    pub fn new(
        cfg: BrokerConfig,
        effects: Arc<dyn Effects>,
        observer: Arc<dyn Observer>,
        inputs: Inputs,
    ) -> (Self, BrokerHandle, mpsc::Receiver<BrokerInput>) {
        let (tx, rx) = mpsc::channel(256);
        let status = Arc::new(RwLock::new(BTreeMap::new()));
        let store = SnapshotStore::new(cfg.state_dir.clone(), observer.boot_id());
        let broker = Self {
            cfg,
            effects,
            observer,
            inputs,
            store,
            instances: HashMap::new(),
            pending: HashMap::new(),
            sessions: Vec::new(),
            seat0: Obs::Unknown,
            physical_outputs: Obs::Unknown,
            tx: tx.clone(),
            status: status.clone(),
        };
        (broker, BrokerHandle { tx, status }, rx)
    }

    pub async fn run(mut self, mut rx: mpsc::Receiver<BrokerInput>) {
        let mut ticker = tokio::time::interval(self.cfg.monitor_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => self.on_tick().await,
                input = rx.recv() => match input {
                    Some(input) => self.handle(input).await,
                    None => break,
                },
            }
        }
    }

    pub async fn handle(&mut self, input: BrokerInput) {
        match input {
            BrokerInput::Tick => self.on_tick().await,
            BrokerInput::Backend { backend, event } => self.on_backend(backend, event).await,
            BrokerInput::Share {
                session_id,
                request,
                reply,
            } => {
                let result = self.on_share(&session_id, request).await;
                let _ = reply.send(result);
            }
            BrokerInput::AudioReport {
                session_id,
                physical_audio_running,
                host_capture_active,
            } => {
                if let Some(inst) = self.instances.get_mut(&session_id) {
                    inst.audio =
                        Some((physical_audio_running, host_capture_active, Instant::now()));
                }
            }
            BrokerInput::ReclaimHook { session_id } => {
                self.step(&session_id, Event::LocalReclaimStarted).await;
            }
            BrokerInput::InputsChanged(inputs) => {
                self.inputs = *inputs;
                self.refresh_all_status().await;
            }
            BrokerInput::Timer { session_id, event } => {
                self.step(&session_id, event).await;
            }
        }
    }

    /// O transporte (porta e remoto) não diz o IP local: titulares do mesmo backend na mesma porta, em IPs
    /// diferentes, só se distinguem pela conta que autenticou.
    fn endpoints_on(&self, backend: BackendId, port: u16) -> impl Iterator<Item = &EndpointSpec> {
        self.inputs
            .endpoints
            .iter()
            .filter(move |e| e.enabled && e.backend == backend && e.port == port)
    }

    fn private_endpoint_for(&self, uid: u32) -> Option<&EndpointSpec> {
        self.inputs.endpoints.iter().find(|e| {
            e.enabled
                && e.offers(SessionMode::PrivateExisting)
                && e.owner_uid.is_none_or(|o| o == uid)
        })
    }

    fn mechanism(&self, backend: Option<BackendId>) -> Option<CurtainMechanism> {
        backend
            .and_then(|b| self.inputs.capabilities.backend(b))
            .and_then(|b| b.curtain_mechanism)
    }

    fn session(&self, session_id: &str) -> Option<&LogindSession> {
        self.sessions.iter().find(|s| s.id == session_id)
    }

    fn seat_shows(&self, session_id: &str) -> bool {
        matches!(self.seat0.known(), Some(Some(active)) if active.session_id == session_id)
    }

    fn context(&self, session_id: &str, backend: Option<BackendId>) -> Context {
        let caps = &self.inputs.capabilities;
        let policy = &self.inputs.policy;
        let session = self.session(session_id);
        Context {
            private_existing_supported: match backend {
                Some(b) => caps.status(b, SessionMode::PrivateExisting).is_supported(),
                None => caps.private_existing_supported(),
            },
            shared_in_place_supported: backend.is_some_and(|b| {
                caps.feature(b, Feature::SharedAssistanceInPlace)
                    .is_supported()
            }),
            shared_reconnect_supported: backend.is_some_and(|b| {
                caps.feature(b, Feature::SharedAssistanceReconnect)
                    .is_supported()
            }),
            allow_takeover_unlocked: policy.allow_takeover_unlocked,
            physical_share_allowed: policy.physical_share_allowed,
            share_max_secs: policy.share_max_secs(),
            handoff_timeout_secs: policy.handoff_timeout_secs,
            inhibit_sleep: policy.inhibit_sleep_during_remote,
            target_active_on_seat: session.is_some_and(|s| s.active) && self.seat_shows(session_id),
            target_locked: self.stays_locked(session_id),
            unlock_after_curtain: backend.is_some_and(BackendId::agent_driven_handoff)
                && self.mechanism(backend) == Some(CurtainMechanism::SeatSwitch),
            new_connection_takes_over: backend.is_some_and(BackendId::agent_driven_handoff),
        }
    }

    fn status_of(&self, session_id: &str, inst: &Instance, ctx: &Context) -> SessionStatus {
        let remote = inst
            .machine
            .data()
            .transport
            .as_ref()
            .and_then(|t| self.pending.get(t))
            .and_then(|p| p.remote)
            .map(|r| r.to_string());
        SessionStatus {
            session_id: session_id.to_owned(),
            uid: inst.machine.target().uid,
            handoff: inst.machine.state(),
            privacy: inst.machine.privacy(ctx.private_existing_supported),
            reason: inst.last_reason,
            since_ms: inst.machine.data().since_ms,
            endpoint: inst.endpoint_id.clone(),
            remote,
        }
    }

    async fn refresh_all_status(&mut self) {
        let ids: Vec<String> = self.instances.keys().cloned().collect();
        for id in ids {
            self.publish(&id).await;
        }
    }

    async fn publish(&mut self, session_id: &str) {
        let Some(inst) = self.instances.get(session_id) else {
            if let Ok(mut map) = self.status.write() {
                map.remove(session_id);
            }
            return;
        };
        let ctx = self.context(session_id, inst.backend);
        let status = self.status_of(session_id, inst, &ctx);
        let changed = self
            .status
            .read()
            .map(|m| m.get(session_id) != Some(&status))
            .unwrap_or(true);
        if changed {
            if let Ok(mut map) = self.status.write() {
                map.insert(session_id.to_owned(), status.clone());
            }
            self.effects.publish_state(&status).await;
        }
    }

    /// Aplica um evento e executa as ações na ordem emitida; devolve o resultado para quem precisa da resposta.
    async fn step(&mut self, session_id: &str, event: Event) -> Option<Outcome> {
        let backend = self.instances.get(session_id)?.backend;
        let ctx = self.context(session_id, backend);
        let inst = self.instances.get_mut(session_id)?;
        let outcome = inst.machine.step(event, &ctx, now_ms());
        if outcome.from != outcome.to {
            inst.entered = Instant::now();
            inst.unknown_since.clear();
            tracing::info!(session = session_id, from = %outcome.from, to = %outcome.to, "transição de handoff");
        }
        let mut discard = false;
        for action in outcome.actions.clone() {
            if action == Action::DiscardInstance {
                discard = true;
                continue;
            }
            self.execute(session_id, action).await;
        }
        if discard {
            self.instances.remove(session_id);
            self.store.remove(session_id);
            self.effects.session_discarded(session_id).await;
        } else if let Some(inst) = self.instances.get(session_id)
            && let Err(e) = self.store.save(session_id, &inst.machine.snapshot())
        {
            tracing::error!(session = session_id, error = %e, "falha ao persistir estado de handoff");
        }
        self.publish(session_id).await;
        Some(outcome)
    }

    fn spawn_timer(&mut self, session_id: &str, kind: TimerKind, secs: u32, event: Event) {
        let tx = self.tx.clone();
        let id = session_id.to_owned();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(u64::from(secs))).await;
            let _ = tx
                .send(BrokerInput::Timer {
                    session_id: id,
                    event,
                })
                .await;
        });
        if let Some(inst) = self.instances.get_mut(session_id) {
            inst.cancel_timer(kind);
            inst.timers.insert(kind, handle);
        } else {
            handle.abort();
        }
    }

    async fn execute(&mut self, session_id: &str, action: Action) {
        let Some(inst) = self.instances.get(session_id) else {
            return;
        };
        let backend = inst.backend;
        let target = inst.machine.target().clone();
        let result = match action {
            Action::StartHandoffTimer { generation, secs } => {
                self.spawn_timer(
                    session_id,
                    TimerKind::Handoff,
                    secs,
                    Event::HandoffTimeout { generation },
                );
                Ok(())
            }
            Action::StartShareTimer { generation, secs } => {
                self.spawn_timer(
                    session_id,
                    TimerKind::Share,
                    secs,
                    Event::ShareExpired { generation },
                );
                Ok(())
            }
            Action::ScheduleFailClosedRetry { secs } => {
                self.spawn_timer(session_id, TimerKind::Retry, secs, Event::FailClosedRetry);
                Ok(())
            }
            Action::CancelHandoffTimer => {
                self.cancel(session_id, TimerKind::Handoff);
                Ok(())
            }
            Action::CancelShareTimer => {
                self.cancel(session_id, TimerKind::Share);
                Ok(())
            }
            Action::TerminateRemote { transport, reason } => {
                if let TerminateReason::Denied(code) | TerminateReason::FailClosed(code) = reason {
                    self.set_reason(session_id, Some(code));
                }
                if let (Some(t), TerminateReason::Denied(_)) = (&transport, reason)
                    && let Some(p) = self.pending.get_mut(t)
                {
                    p.denied = true;
                }
                // Sem transporte autenticado vivo não há o que encerrar: evita reiniciar o backend a cada retry.
                if transport.is_none()
                    && self.live_transports(
                        inst_endpoint(&self.instances, session_id).as_deref(),
                        true,
                    ) == 0
                {
                    Ok(())
                } else {
                    self.effects
                        .terminate_remote(backend, transport.as_ref(), reason)
                        .await
                }
            }
            Action::LockSession if self.stays_locked(session_id) => Ok(()),
            Action::LockSession => self.effects.lock_session(session_id).await,
            Action::AcquireSleepInhibitor => {
                self.effects.set_sleep_inhibitor(session_id, true).await
            }
            Action::ReleaseSleepInhibitor => {
                self.effects.set_sleep_inhibitor(session_id, false).await
            }
            Action::ApplyPrivateAudio => self.effects.set_private_audio(&target, true).await,
            Action::RestoreAudio => self.effects.set_private_audio(&target, false).await,
            Action::SetShareMode(mode) => {
                let result = self.effects.set_share_mode(backend, mode).await;
                if result.is_err() && matches!(mode, ShareMode::Shared(_)) {
                    // A transição já aconteceu; a falha volta como evento para a FSM restaurar o privado.
                    let _ = self.tx.try_send(BrokerInput::Timer {
                        session_id: session_id.to_owned(),
                        event: Event::ShareApplyFailed {
                            reason: ReasonCode::PrivShareUnsupported,
                        },
                    });
                }
                result
            }
            Action::EngageCurtain { transport } => {
                self.effects.engage_curtain(backend, &transport).await
            }
            // Sem conferir o LockedHint: desbloquear sessão desbloqueada não faz nada, e o valor do ciclo
            // anterior pode estar atrasado.
            Action::UnlockSession => {
                if let Some(inst) = self.instances.get_mut(session_id) {
                    inst.unlocking = Some(Instant::now());
                }
                self.effects.unlock_session(session_id).await
            }
            Action::AllowRemoteInput => Ok(()),
            Action::Audit(record) => {
                if let Some(code) = record.reason {
                    self.set_reason(session_id, Some(code));
                } else if record.kind == AuditKind::LocalRestored
                    || record.kind == AuditKind::FailClosedCleared
                {
                    self.set_reason(session_id, None);
                }
                let status = self.instances.get(session_id).map(|inst| {
                    let ctx = self.context(session_id, inst.backend);
                    self.status_of(session_id, inst, &ctx)
                });
                if let Some(status) = status {
                    self.effects.audit(&target, &record, &status).await;
                }
                Ok(())
            }
            Action::DiscardInstance => Ok(()),
        };
        if let Err(e) = result {
            tracing::error!(session = session_id, error = %e, "ação do broker falhou");
        }
    }

    fn cancel(&mut self, session_id: &str, kind: TimerKind) {
        if let Some(inst) = self.instances.get_mut(session_id) {
            inst.cancel_timer(kind);
        }
    }

    fn set_reason(&mut self, session_id: &str, reason: Option<ReasonCode>) {
        if let Some(inst) = self.instances.get_mut(session_id) {
            inst.last_reason = reason;
        }
    }

    async fn on_share(
        &mut self,
        session_id: &str,
        request: ShareRequest,
    ) -> Result<(), ReasonCode> {
        if !self.instances.contains_key(session_id) {
            return Err(ReasonCode::SessNoUserSession);
        }
        let event = match request {
            ShareRequest::Grant {
                scope,
                duration_secs,
            } => Event::ShareGranted {
                scope,
                duration_secs,
            },
            ShareRequest::Revoke => Event::ShareRevoked,
        };
        let outcome = self
            .step(session_id, event)
            .await
            .ok_or(ReasonCode::SessNoUserSession)?;
        match request {
            ShareRequest::Grant { .. } if outcome.to != HandoffState::SharedAssistance => {
                Err(outcome
                    .actions
                    .iter()
                    .find_map(|a| match a {
                        Action::Audit(AuditRecord {
                            kind: AuditKind::ShareDenied,
                            reason,
                            ..
                        }) => *reason,
                        _ => None,
                    })
                    .unwrap_or(ReasonCode::PolDenied))
            }
            _ => Ok(()),
        }
    }

    /// `admission`: conexão nova exige liberação dentro da validade; a reautorização de sessão já
    /// admitida só exige que ela não tenha sido revogada.
    fn authorize(
        &self,
        uid: u32,
        source: Option<IpAddr>,
        port: Option<u16>,
        admission: bool,
    ) -> Authorization {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let granted = match (source, port) {
            (Some(ip), Some(port)) => self
                .inputs
                .grants
                .iter()
                .any(|g| g.admits(ip, port, now, admission)),
            _ => false,
        };
        let gids = self.observer.user_gids(uid);
        let (weekday, minute) = self.observer.local_time();
        let request = AccessRequest {
            uid,
            gids: &gids,
            source,
            weekday,
            minute,
        };
        match self
            .inputs
            .unattended
            .authorize_with_grant(&request, granted)
        {
            Ok(()) => Authorization::Granted,
            Err(code) => Authorization::Denied(code),
        }
    }

    async fn deny_without_session(
        &mut self,
        backend: BackendId,
        transport: &TransportId,
        code: ReasonCode,
    ) {
        tracing::warn!(%backend, transport = %transport.0, code = code.code(), "conexão remota negada antes do handoff");
        // Até o backend relatar a queda o transporte continua autenticado, e sem a marca contaria para
        // I-5 da sessão do endpoint dele.
        if let Some(p) = self.pending.get_mut(transport) {
            p.denied = true;
        }
        if let Err(e) = self
            .effects
            .terminate_remote(
                Some(backend),
                Some(transport),
                TerminateReason::Denied(code),
            )
            .await
        {
            tracing::error!(error = %e, "falha ao encerrar transporte negado");
        }
    }

    async fn on_backend(&mut self, backend: BackendId, event: BackendEvent) {
        match event {
            BackendEvent::TransportUp { transport, remote } => {
                let Some(port) = parse_transport_port(&transport) else {
                    return;
                };
                // Com titulares na mesma porta vale o primeiro até a autenticação dizer de quem é.
                let Some(endpoint) = self.endpoints_on(backend, port).next().cloned() else {
                    return;
                };
                self.effects
                    .audit_connection(&endpoint, &transport, remote, true)
                    .await;
                // TCP conectado ainda não é sessão autenticada: varredura de porta não pode iniciar handoff.
                self.pending.insert(
                    transport,
                    PendingTransport {
                        endpoint_id: endpoint.id.clone(),
                        backend: endpoint.backend,
                        remote,
                        authenticated: false,
                        denied: false,
                        shared: None,
                    },
                );
            }
            BackendEvent::Authenticated {
                transport,
                user,
                mode,
            } => {
                self.on_remote_auth(backend, transport, Some(user), None, mode)
                    .await;
            }
            BackendEvent::StreamStarted {
                transport,
                session_id,
            } => {
                self.on_remote_auth(backend, transport, None, Some(session_id), None)
                    .await;
            }
            BackendEvent::StreamStopped { transport } => {
                if let Some(inst) = self
                    .instances
                    .values_mut()
                    .find(|i| i.machine.data().transport.as_ref() == Some(&transport))
                {
                    inst.stream_session = Some(None);
                }
            }
            BackendEvent::TransportDown { transport } => {
                if let Some(p) = self.pending.remove(&transport)
                    && let Some(endpoint) = self.inputs.endpoints.get(&p.endpoint_id).cloned()
                {
                    self.effects
                        .audit_connection(&endpoint, &transport, p.remote, false)
                        .await;
                }
                let owner = self
                    .instances
                    .iter()
                    .find(|(_, i)| i.machine.data().transport.as_ref() == Some(&transport))
                    .map(|(id, _)| id.clone());
                if let Some(session_id) = owner {
                    if let Some(inst) = self.instances.get_mut(&session_id) {
                        inst.stream_session = Some(None);
                    }
                    self.step(&session_id, Event::TransportLost { transport })
                        .await;
                }
            }
            BackendEvent::Error { reason, detail } => {
                tracing::warn!(%backend, code = reason.code(), detail, "erro reportado pelo backend");
            }
        }
    }

    /// Correlaciona o evento do backend com o transporte visto na rede; com um único pendente no backend não há ambiguidade.
    fn correlate(
        &self,
        backend: BackendId,
        transport: &TransportId,
    ) -> Option<(TransportId, PendingTransport)> {
        if let Some(p) = self.pending.get(transport) {
            return Some((transport.clone(), p.clone()));
        }
        let mut candidates = self.pending.iter().filter(|(t, p)| {
            p.backend == backend
                && !self
                    .instances
                    .values()
                    .any(|i| i.machine.data().transport.as_ref() == Some(*t))
        });
        let first = candidates.next()?;
        if candidates.next().is_some() {
            return None;
        }
        Some((first.0.clone(), first.1.clone()))
    }

    /// `mode`: o que o servidor deu à conexão (T-255); sem ele, vale o modo padrão do endpoint.
    async fn on_remote_auth(
        &mut self,
        backend: BackendId,
        transport: TransportId,
        user: Option<String>,
        stream_session: Option<String>,
        mode: Option<SessionMode>,
    ) {
        let Some((transport, pending)) = self.correlate(backend, &transport) else {
            tracing::warn!(%backend, transport = %transport.0, "evento de autenticação sem transporte correlacionável");
            return;
        };
        let Some(seen_on) = self.inputs.endpoints.get(&pending.endpoint_id).cloned() else {
            return;
        };
        if let Some(p) = self.pending.get_mut(&transport) {
            p.authenticated = true;
        }
        let uid = match &user {
            Some(name) => self.observer.resolve_uid(name),
            None => seen_on.owner_uid,
        };
        let effective = |e: &EndpointSpec| mode.unwrap_or(e.mode);
        let owned: Vec<EndpointSpec> = uid
            .map(|uid| {
                self.endpoints_on(seen_on.backend, seen_on.port)
                    .filter(|e| e.owner_uid.is_none_or(|o| o == uid))
                    .filter(|e| e.offers(effective(e)))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let endpoint = match owned.as_slice() {
            [] => seen_on,
            // Mesmo modo em IPs diferentes (rede local e VPN, por exemplo) leva à mesma decisão; sempre o
            // primeiro, para I-5 contar todas as conexões da porta no mesmo endpoint.
            [first, rest @ ..] if rest.iter().all(|e| effective(e) == effective(first)) => {
                first.clone()
            }
            // Modos diferentes do mesmo titular na mesma porta: nada diz por qual endpoint, e com qual
            // modo, a conexão entrou.
            _ => {
                self.deny_without_session(backend, &transport, ReasonCode::BackendNoEventSource)
                    .await;
                return;
            }
        };
        let mode = effective(&endpoint);
        // O servidor só dá à conexão um modo do endpoint dela; outro é servidor fora do combinado, e o
        // modo não fica valendo nem por um quadro.
        if !endpoint.offers(mode) {
            self.deny_without_session(backend, &transport, ReasonCode::BackendModeUnavailable)
                .await;
            return;
        }
        if let Some(p) = self.pending.get_mut(&transport) {
            p.endpoint_id.clone_from(&endpoint.id);
        }
        // Login remoto e headless autenticam no greeter e não entram na sessão do titular.
        if !matches!(
            mode,
            SessionMode::PrivateExisting | SessionMode::SharedAssistance
        ) {
            return;
        }
        let Some(uid) = uid else {
            // Conta de domínio sem resolução quase sempre é DC/SSSD fora do ar: o motivo precisa dizer
            // isso, e a conexão falha fechada do mesmo jeito.
            let code = if user
                .as_deref()
                .is_some_and(|n| n.contains('@') || n.contains('\\'))
            {
                ReasonCode::DirectoryUnavailable
            } else {
                ReasonCode::SessIdentityMismatch
            };
            self.deny_without_session(backend, &transport, code).await;
            return;
        };
        if endpoint.owner_uid.is_some_and(|owner| owner != uid) {
            self.deny_without_session(backend, &transport, ReasonCode::SessIdentityMismatch)
                .await;
            return;
        }
        let source = pending.remote.map(|r| r.ip());
        if mode == SessionMode::SharedAssistance {
            // O compartilhado não passa pela FSM, mas entra na sessão viva do titular: a política do acesso
            // não assistido vale para ele na admissão e a cada ciclo (§6.14), com ou sem firewalld.
            match self.authorize(uid, source, Some(endpoint.port), true) {
                Authorization::Denied(code) => {
                    self.deny_without_session(backend, &transport, code).await;
                }
                Authorization::Granted => {
                    if let Some(p) = self.pending.get_mut(&transport) {
                        p.shared = Some(SharedAccess {
                            uid,
                            show_until: Some(Instant::now() + self.cfg.shared_seat_wait),
                        });
                    }
                }
            }
            return;
        }
        let target = match select_target(uid, &self.sessions, None) {
            Ok(t) => t,
            Err(code) => {
                self.deny_without_session(backend, &transport, code).await;
                return;
            }
        };
        if !self.instances.contains_key(&target.session_id) {
            self.reconcile().await;
        }
        let authorization = self.authorize(uid, source, Some(endpoint.port), true);
        if let Some(inst) = self.instances.get_mut(&target.session_id) {
            if inst.machine.state().is_local() {
                inst.endpoint_id = Some(endpoint.id.clone());
                inst.backend = Some(endpoint.backend);
            }
            // O servidor por usuário pertence à sessão do titular: o stream é dela por construção (§6.6).
            let stream_session = stream_session.or_else(|| {
                endpoint
                    .backend
                    .is_per_user()
                    .then(|| target.session_id.clone())
            });
            if let Some(sid) = stream_session {
                inst.stream_session = Some(Some(sid));
            }
        } else {
            self.deny_without_session(backend, &transport, ReasonCode::SessNoUserSession)
                .await;
            return;
        }
        self.step(
            &target.session_id,
            Event::RemoteAuthenticated {
                transport,
                uid,
                authorization,
            },
        )
        .await;
    }

    /// Mantém uma instância por sessão gráfica de usuário no seat0, recuperando o estado persistido do mesmo boot.
    async fn reconcile(&mut self) {
        let candidates: Vec<LogindSession> = self
            .sessions
            .iter()
            .filter(|s| s.is_user_class() && s.is_graphical() && s.on_physical_seat())
            .cloned()
            .collect();
        for session in &candidates {
            if self.instances.contains_key(&session.id) {
                continue;
            }
            let target = TargetSession {
                uid: session.uid,
                session_id: session.id.clone(),
            };
            let loaded = self.store.load(&session.id, &target);
            let endpoint = self.private_endpoint_for(session.uid).cloned();
            let restart_event = match &loaded {
                store::Loaded::Snapshot(snapshot) => Some(snapshot.state),
                store::Loaded::Corrupt => None,
                store::Loaded::Absent => {
                    let mut inst =
                        Instance::new(Machine::new(target.clone(), session.locked_hint, now_ms()));
                    inst.endpoint_id = endpoint.as_ref().map(|e| e.id.clone());
                    inst.backend = endpoint.as_ref().map(|e| e.backend);
                    self.instances.insert(session.id.clone(), inst);
                    self.publish(&session.id).await;
                    continue;
                }
            };
            let machine = match loaded {
                store::Loaded::Snapshot(snapshot) => Machine::from_snapshot(snapshot),
                _ => Machine::new(target.clone(), session.locked_hint, now_ms()),
            };
            let mut inst = Instance::new(machine);
            inst.endpoint_id = endpoint.as_ref().map(|e| e.id.clone());
            inst.backend = endpoint.as_ref().map(|e| e.backend);
            let port = endpoint.as_ref().map(|e| e.port);
            self.instances.insert(session.id.clone(), inst);
            let transport = self
                .pending
                .keys()
                .find(|t| port.is_some() && parse_transport_port(t) == port)
                .cloned();
            self.step(
                &session.id,
                Event::AgentRestarted {
                    persisted: restart_event,
                    transport,
                },
            )
            .await;
        }
        let gone: Vec<String> = self
            .instances
            .keys()
            .filter(|id| !candidates.iter().any(|s| &s.id == *id))
            .cloned()
            .collect();
        for id in gone {
            self.step(&id, Event::SessionTerminated).await;
        }
    }

    pub async fn on_tick(&mut self) {
        match self.observer.sessions().await {
            Ok(sessions) => self.sessions = sessions,
            Err(e) => {
                // Sem logind não há como confirmar nada: as observações viram desconhecidas e o estado protegido falha fechado.
                tracing::error!(error = %e, "falha ao consultar o logind");
                self.seat0 = Obs::Unknown;
            }
        }
        self.seat0 = match self.observer.seat0_active().await {
            Ok(active) => Obs::Known(active),
            Err(_) => Obs::Unknown,
        };
        self.physical_outputs = self
            .observer
            .physical_outputs_enabled()
            .map_or(Obs::Unknown, Obs::Known);
        self.reconcile().await;
        self.settle_unlocks().await;
        // Antes da avaliação: na reconexão o backend desbloqueia a sessão ao autenticar, e em
        // PRIVATE_DISCONNECTED isso seria lido como falta da camada de bloqueio (I-7).
        self.infer_seat_switch_auth().await;
        let ids: Vec<String> = self.instances.keys().cloned().collect();
        for id in ids {
            self.evaluate(&id).await;
        }
        self.enforce_shared_authorization().await;
        self.show_shared_sessions().await;
    }

    /// O desbloqueio que só valeu depois de o acesso remoto sair deixaria a sessão aberta: o bloqueio pedido na
    /// queda foi ignorado, e aqui ele é refeito.
    async fn settle_unlocks(&mut self) {
        let mut open = Vec::new();
        for (id, inst) in &mut self.instances {
            let unlocked = self.sessions.iter().any(|s| s.id == *id && !s.locked_hint);
            if inst.unlocking.is_some() && unlocked {
                inst.unlocking = None;
                if matches!(
                    inst.machine.state(),
                    HandoffState::PrivateDisconnected | HandoffState::FailClosed
                ) {
                    // A tolerância ao bloqueio conta do bloqueio refeito, não da queda.
                    inst.entered = Instant::now();
                    open.push(id.clone());
                }
            }
        }
        for id in open {
            self.execute(&id, Action::LockSession).await;
        }
    }

    /// Bloqueada, sem desbloqueio a caminho. Passado o prazo, vale o que o logind diz.
    fn stays_locked(&self, session_id: &str) -> bool {
        self.session(session_id).is_some_and(|s| s.locked_hint)
            && !self
                .instances
                .get(session_id)
                .and_then(|i| i.unlocking)
                .is_some_and(|at| at.elapsed() < self.cfg.stale_after)
    }

    /// O compartilhado admitido não tem instância da FSM: revogação, fim da janela ou troca de rede o
    /// derrubam por aqui, uma vez, como `enforce_ongoing_authorization` faz com o privado (SEC-10).
    async fn enforce_shared_authorization(&mut self) {
        let admitted: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, p)| p.authenticated && !p.denied)
            .filter_map(|(t, p)| {
                let port = self.inputs.endpoints.get(&p.endpoint_id).map(|e| e.port);
                let uid = p.shared?.uid;
                Some((t.clone(), p.backend, uid, p.remote.map(|r| r.ip()), port))
            })
            .collect();
        for (transport, backend, uid, source, port) in admitted {
            if let Authorization::Denied(code) = self.authorize(uid, source, port, false) {
                tracing::warn!(
                    transport = %transport.0,
                    code = code.code(),
                    "autorização deixou de valer no compartilhado; encerrando transporte"
                );
                self.deny_without_session(backend, &transport, code).await;
            }
        }
    }

    /// Depois de um acesso privado, o seat0 fica na tela de login: o compartilhado não teria o que mostrar no
    /// monitor, e o KWin não desenha os monitores físicos com a sessão fora dele (T-267).
    async fn show_shared_sessions(&mut self) {
        let waiting: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, p)| !p.denied)
            .filter_map(|(t, p)| {
                let shared = p.shared?;
                Some((t.clone(), shared.uid, shared.show_until?))
            })
            .collect();
        for (transport, uid, until) in waiting {
            let settled = self.bring_to_seat(uid).await || Instant::now() >= until;
            if settled
                && let Some(p) = self.pending.get_mut(&transport)
                && let Some(shared) = &mut p.shared
            {
                shared.show_until = None;
            }
        }
    }

    /// Traz para o seat0 a sessão do titular que está atrás da tela de login, sempre bloqueada: a senha,
    /// digitada no monitor ou de longe, a abre para os dois. Só a tela de login dá lugar, nunca a sessão de
    /// outra pessoa. `true`: não há mais o que esperar.
    async fn bring_to_seat(&mut self, uid: u32) -> bool {
        match self.seat0.known() {
            Some(Some(active)) if active.class == "greeter" => {}
            Some(Some(_)) => return true,
            // Troca de VT em curso, ou o logind não respondeu.
            Some(None) | None => return false,
        }
        let Ok(target) = select_target(uid, &self.sessions, None) else {
            return true;
        };
        let local = self
            .instances
            .get(&target.session_id)
            .is_some_and(|i| i.machine.state().is_local());
        // O acesso privado ainda está saindo: a FSM confere antes o fim dele e o bloqueio.
        if !local {
            return false;
        }
        if !self.stays_locked(&target.session_id) {
            self.execute(&target.session_id, Action::LockSession).await;
            return false;
        }
        tracing::info!(session = %target.session_id, "acesso compartilhado: a sessão do titular volta da tela de login para o monitor");
        self.give_seat_back(&target).await;
        true
    }

    /// Backend por usuário com cortina `SeatSwitch` (KRdp 6.8 exclusivo) não emite evento de autenticação.
    /// Logo depois de autenticar o titular ele troca o seat0 para o greeter e desbloqueia a própria sessão
    /// para o remoto (T-019). Essa assinatura vale como autenticação do único transporte ainda não
    /// autenticado na porta do endpoint, de qualquer idade: quem decide quando o handshake termina é o
    /// cliente. Com mais de um não há como saber qual autenticou, e o KRdp já transmite: todos são
    /// recusados (Q11). A troca de usuário local não casa: o Plasma bloqueia a sessão antes de ir ao
    /// greeter. Sessão já com transporte vinculado nunca recebe outro por inferência, senão uma varredura
    /// de porta derrubaria a sessão em curso.
    async fn infer_seat_switch_auth(&mut self) {
        if !matches!(self.seat0.known(), Some(Some(active)) if active.class == "greeter") {
            return;
        }
        // O servidor próprio relata a autenticação: nada a inferir.
        let endpoints: Vec<EndpointSpec> = self
            .inputs
            .endpoints
            .iter()
            .filter(|e| {
                e.enabled
                    && e.offers(SessionMode::PrivateExisting)
                    && e.backend.is_per_user()
                    && !e.backend.agent_driven_handoff()
                    && self.mechanism(Some(e.backend)) == Some(CurtainMechanism::SeatSwitch)
            })
            .cloned()
            .collect();
        for endpoint in endpoints {
            let Some(target) = endpoint
                .owner_uid
                .and_then(|uid| select_target(uid, &self.sessions, None).ok())
            else {
                continue;
            };
            let unlocked_and_hidden = self
                .session(&target.session_id)
                .is_some_and(|s| !s.active && !s.locked_hint);
            let awaiting = self.instances.get(&target.session_id).is_some_and(|i| {
                matches!(
                    i.machine.state(),
                    HandoffState::LocalActive
                        | HandoffState::LocalLocked
                        | HandoffState::PrivateDisconnected
                )
            });
            if !unlocked_and_hidden || !awaiting {
                continue;
            }
            // Pela porta, não pelo endpoint em que o TCP caiu: com titulares na mesma porta, quem diz de
            // quem é a conexão é a sessão que trocou de seat.
            let transports: Vec<TransportId> = self
                .pending
                .iter()
                .filter(|(t, p)| {
                    !p.authenticated
                        && !p.denied
                        && p.backend == endpoint.backend
                        && parse_transport_port(t) == Some(endpoint.port)
                })
                .map(|(t, _)| t.clone())
                .collect();
            let was_on_screen = self
                .instances
                .get(&target.session_id)
                .is_some_and(|i| i.machine.state() == HandoffState::LocalActive);
            match transports.as_slice() {
                // A leitura do /proc ainda não trouxe o TCP, ou a decisão sobre ele já foi tomada.
                [] => {}
                [transport] => {
                    tracing::info!(endpoint = %endpoint.id, transport = %transport.0, "autenticação do titular inferida pela troca de seat");
                    if let Some(inst) = self.instances.get(&target.session_id) {
                        let record = AuditRecord {
                            kind: AuditKind::RemoteAuthInferred,
                            severity: everydesk_core::fsm::Severity::Info,
                            reason: None,
                        };
                        let ctx = self.context(&target.session_id, inst.backend);
                        let status = self.status_of(&target.session_id, inst, &ctx);
                        self.effects.audit(&target, &record, &status).await;
                    }
                    if let Some(p) = self.pending.get_mut(transport) {
                        p.endpoint_id.clone_from(&endpoint.id);
                    }
                    // O servidor por usuário pertence à sessão do titular: o stream é dela por construção (§6.6).
                    // A troca de seat só acontece no modo privado.
                    self.on_remote_auth(
                        endpoint.backend,
                        transport.clone(),
                        None,
                        Some(target.session_id.clone()),
                        Some(SessionMode::PrivateExisting),
                    )
                    .await;
                    if was_on_screen {
                        self.restore_seat_after_denial(&target).await;
                    }
                }
                _ => {
                    tracing::warn!(endpoint = %endpoint.id, candidatos = transports.len(), "troca de seat com mais de um transporte possível; todos recusados");
                    let code = ReasonCode::BackendNoEventSource;
                    for transport in &transports {
                        self.deny_without_session(endpoint.backend, transport, code)
                            .await;
                    }
                    let record = AuditRecord {
                        kind: AuditKind::RemoteDenied,
                        severity: everydesk_core::fsm::Severity::Warning,
                        reason: Some(code),
                    };
                    self.execute(&target.session_id, Action::Audit(record))
                        .await;
                    // Como na negação pela FSM: a tela volta a quem estava nela, e a sessão que estava
                    // bloqueada, e que o KRdp desbloqueou, volta a ficar.
                    if was_on_screen {
                        self.restore_seat_after_denial(&target).await;
                    } else {
                        self.execute(&target.session_id, Action::LockSession).await;
                    }
                    self.publish(&target.session_id).await;
                }
            }
        }
    }

    /// O KRdp exclusivo vai ao greeter ao autenticar, antes da decisão do agente. Conexão negada devolve a
    /// tela física à sessão que estava nela; sem isso, cada tentativa negada tiraria da sessão quem está
    /// diante do computador (visto em VM). Só o estado anterior volta: a sessão já estava desbloqueada na tela.
    async fn restore_seat_after_denial(&mut self, target: &TargetSession) {
        let Some(inst) = self.instances.get(&target.session_id) else {
            return;
        };
        if inst.machine.state() != HandoffState::LocalActive {
            return;
        }
        self.give_seat_back(target).await;
    }

    async fn give_seat_back(&self, target: &TargetSession) {
        if let Err(e) = self.effects.activate_session(&target.session_id).await {
            tracing::warn!(session = %target.session_id, error = %e, "não foi possível devolver o seat à sessão do titular");
            return;
        }
        let Some(inst) = self.instances.get(&target.session_id) else {
            return;
        };
        let record = AuditRecord {
            kind: AuditKind::SeatRestored,
            severity: everydesk_core::fsm::Severity::Info,
            reason: None,
        };
        let ctx = self.context(&target.session_id, inst.backend);
        let status = self.status_of(&target.session_id, inst, &ctx);
        self.effects.audit(target, &record, &status).await;
    }

    fn observations(&self, session_id: &str, inst: &Instance) -> Observations {
        let session = self.session(session_id);
        let fresh_audio = inst
            .audio
            .filter(|(_, _, at)| at.elapsed() <= self.cfg.stale_after);
        // Para sair do fail-closed vale qualquer transporte autenticado, inclusive os negados ainda vivos.
        let include_denied = inst.machine.state() == HandoffState::FailClosed;
        let transports = self.live_transports(inst.endpoint_id.as_deref(), include_denied) as u32;
        Observations {
            seat0_active: self.seat0.clone(),
            target_active: session.map_or(Obs::Unknown, |s| Obs::Known(s.active)),
            target_locked: session.map_or(Obs::Unknown, |s| Obs::Known(s.locked_hint)),
            compositor_outputs_enabled: self.physical_outputs.clone(),
            compositor_input_attached: Obs::Unknown,
            stream_session: inst.stream_session.clone().map_or(Obs::Unknown, Obs::Known),
            transports: Obs::Known(transports),
            remote_uid: Obs::Known(inst.machine.data().remote_uid),
            physical_audio_running: fresh_audio
                .map_or(Obs::Unknown, |(running, _, _)| Obs::Known(running)),
            host_capture_active: fresh_audio
                .map_or(Obs::Unknown, |(_, capture, _)| Obs::Known(capture)),
        }
    }

    /// Acesso revogado ou janela encerrada derruba a sessão em curso (SEC-10); a FSM trata a
    /// queda do transporte como desconexão comum, então a console continua com cortina e a sessão bloqueada.
    async fn enforce_ongoing_authorization(&mut self, session_id: &str) {
        let Some(inst) = self.instances.get(session_id) else {
            return;
        };
        if !matches!(
            inst.machine.state(),
            HandoffState::PrivateRemoteActive | HandoffState::SharedAssistance
        ) {
            return;
        }
        let (Some(transport), Some(uid)) = (
            inst.machine.data().transport.clone(),
            inst.machine.data().remote_uid,
        ) else {
            return;
        };
        let backend = inst.backend;
        let Some(pending) = self.pending.get(&transport) else {
            return;
        };
        if pending.denied {
            return;
        }
        let source = pending.remote.map(|r| r.ip());
        let port = self
            .inputs
            .endpoints
            .get(&pending.endpoint_id)
            .map(|e| e.port);
        if let Authorization::Denied(code) = self.authorize(uid, source, port, false) {
            if let Some(p) = self.pending.get_mut(&transport) {
                p.denied = true;
            }
            tracing::warn!(
                session = session_id,
                code = code.code(),
                "autorização deixou de valer durante a sessão ({}); encerrando transporte",
                code.code()
            );
            self.set_reason(session_id, Some(code));
            let record = AuditRecord {
                kind: AuditKind::RemoteDenied,
                severity: everydesk_core::fsm::Severity::Warning,
                reason: Some(code),
            };
            if let Some(inst) = self.instances.get(session_id) {
                let ctx = self.context(session_id, inst.backend);
                let status = self.status_of(session_id, inst, &ctx);
                self.effects
                    .audit(inst.machine.target(), &record, &status)
                    .await;
            }
            if let Err(e) = self
                .effects
                .terminate_remote(backend, Some(&transport), TerminateReason::Denied(code))
                .await
            {
                tracing::error!(error = %e, "falha ao encerrar sessão fora da autorização");
            }
        }
    }

    async fn evaluate(&mut self, session_id: &str) {
        self.enforce_ongoing_authorization(session_id).await;
        let Some(inst) = self.instances.get(session_id) else {
            return;
        };
        let state = inst.machine.state();
        let target = inst.machine.target().clone();
        let mechanism = self.mechanism(inst.backend);
        let obs = self.observations(session_id, inst);
        let session = self.session(session_id).cloned();
        let on_seat = self.seat_shows(session_id) && session.as_ref().is_some_and(|s| s.active);
        let transport_present = inst.machine.data().transport.is_some();
        let locked = session.as_ref().is_some_and(|s| s.locked_hint);
        let stays_locked = self.stays_locked(session_id);
        // Backend por usuário com `SeatSwitch` (KRdp exclusivo) encerra a sessão remota junto com o transporte:
        // desfaz as telas virtuais, bloqueia a sessão e deixa o greeter no seat0.
        let ended_behind_greeter = !transport_present
            && inst.backend.is_some_and(|b| b.is_per_user())
            && mechanism == Some(CurtainMechanism::SeatSwitch)
            && matches!(self.seat0.known(), Some(Some(active)) if active.class == "greeter")
            && self.live_transports(inst.endpoint_id.as_deref(), true) == 0;
        // Retomada que terminou noutra sessão: o DM abriu uma nova em vez de voltar a esta (o Plasma Login
        // faz isso quando a sessão veio do login automático). Desbloqueada e fora do seat, esta sessão
        // apareceria sem senha na próxima troca de seat (visto em VM).
        let reclaimed_elsewhere = state == HandoffState::LocalReclaim
            && !transport_present
            && !on_seat
            && !locked
            && inst.entered.elapsed() >= self.cfg.reclaim_elsewhere_grace;
        if reclaimed_elsewhere {
            tracing::warn!(
                session = session_id,
                "retomada terminou noutra sessão; bloqueando a sessão do titular"
            );
            self.execute(session_id, Action::LockSession).await;
        }

        let event = match state {
            HandoffState::LocalActive if locked => Some(Event::SessionLocked),
            HandoffState::LocalLocked if !locked && on_seat => Some(Event::SessionUnlocked),
            HandoffState::PrepareHandoff => {
                invariant::handoff_ready(mechanism, &target, &obs, transport_present)
                    .is_ok()
                    .then_some(Event::HandoffVerified)
            }
            // Console de volta na sessão já bloqueada é saída aceitável; desbloqueada sem o gancho do greeter
            // não dá para distinguir retomada legítima de falha do backend, então vira violação (I-1) e falha fechada.
            HandoffState::PrivateDisconnected if on_seat && stays_locked => {
                Some(Event::ConsoleRestoredLocked)
            }
            // Sessão bloqueada atrás do greeter, sem transporte vivo, também é saída aceitável: a
            // transição 10b confere de novo o LockedHint e falha fechada sem ele.
            HandoffState::PrivateDisconnected if stays_locked && ended_behind_greeter => {
                Some(Event::ConsoleRestoredLocked)
            }
            HandoffState::LocalReclaim if on_seat && !transport_present => {
                Some(Event::ReclaimCompleted)
            }
            HandoffState::FailClosed => (stays_locked
                && invariant::fail_closed_verified(mechanism, &target, &obs))
            .then_some(Event::FailClosedVerified),
            HandoffState::PrivateRemoteActive
            | HandoffState::PrivateDisconnected
            | HandoffState::SharedAssistance => {
                self.violation(session_id, state, mechanism, &target, &obs)
            }
            _ => None,
        };
        if let Some(event) = event {
            self.step(session_id, event).await;
        }
    }

    fn violation(
        &mut self,
        session_id: &str,
        state: HandoffState,
        mechanism: Option<CurtainMechanism>,
        target: &TargetSession,
        obs: &Observations,
    ) -> Option<Event> {
        let grace = self.cfg.grace;
        let stale_after = self.cfg.stale_after;
        let inst = self.instances.get_mut(session_id)?;
        let in_grace = inst.entered.elapsed() < grace;
        // Compartilhamento por reconexão: entre a queda e a volta do titular não há stream para vincular (I-3).
        let awaiting_reconnect =
            inst.machine.data().share_reconnect && inst.machine.data().transport.is_none();
        let findings: Vec<_> = invariant::check_state(state, mechanism, target, obs)
            .into_iter()
            .filter(|(inv, _)| !(awaiting_reconnect && *inv == InvariantId::VirtualOutputBound))
            .collect();
        let now = Instant::now();
        let unknown: Vec<InvariantId> = findings
            .iter()
            .filter(|(_, v)| *v == Verdict::Unknown)
            .map(|(i, _)| *i)
            .collect();
        inst.unknown_since.retain(|inv, _| unknown.contains(inv));
        for (invariant, verdict) in findings {
            match verdict {
                Verdict::Violated(reason) if !(invariant.needs_grace() && in_grace) => {
                    return Some(Event::InvariantViolated { invariant, reason });
                }
                Verdict::Unknown => {
                    let since = *inst.unknown_since.entry(invariant).or_insert(now);
                    if now.duration_since(since) > stale_after {
                        return Some(Event::InvariantViolated {
                            invariant,
                            reason: ReasonCode::PrivObservationStale,
                        });
                    }
                }
                _ => {}
            }
        }
        None
    }
}

impl Broker {
    /// Transportes da sessão privada. O compartilhado admitido não conta: com os dois modos no mesmo endpoint
    /// (T-255), ele seguraria o fim do acesso privado como se fosse dele.
    fn live_transports(&self, endpoint_id: Option<&str>, include_denied: bool) -> usize {
        let Some(endpoint_id) = endpoint_id else {
            return 0;
        };
        self.pending
            .values()
            .filter(|p| {
                p.endpoint_id == endpoint_id
                    && p.authenticated
                    && p.shared.is_none()
                    && (include_denied || !p.denied)
            })
            .count()
    }
}

fn inst_endpoint(instances: &HashMap<String, Instance>, session_id: &str) -> Option<String> {
    instances
        .get(session_id)
        .and_then(|i| i.endpoint_id.clone())
}

/// `tcp:{porta}:{remoto}` vem do observador de transporte.
fn parse_transport_port(transport: &TransportId) -> Option<u16> {
    transport
        .0
        .strip_prefix("tcp:")?
        .split(':')
        .next()?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests;
