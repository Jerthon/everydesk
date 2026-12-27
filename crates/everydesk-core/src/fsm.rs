//! Máquina de estados de handoff e privacidade. Pura: tempo e efeitos entram e saem como dados.

use serde::{Deserialize, Serialize};

use crate::invariant::InvariantId;
use crate::mode::{ShareMode, ShareScope};
use crate::reason::ReasonCode;
use crate::session::TargetSession;
use crate::state::{HandoffState, PrivacyState};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TransportId(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Authorization {
    Granted,
    Denied(ReasonCode),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    SessionLocked,
    SessionUnlocked,
    RemoteAuthenticated {
        transport: TransportId,
        uid: u32,
        authorization: Authorization,
    },
    HandoffVerified,
    HandoffFailed {
        reason: ReasonCode,
    },
    HandoffTimeout {
        generation: u64,
    },
    TransportLost {
        transport: TransportId,
    },
    ShareGranted {
        scope: ShareScope,
        duration_secs: u32,
    },
    ShareRevoked,
    ShareExpired {
        generation: u64,
    },
    ShareApplyFailed {
        reason: ReasonCode,
    },
    RemoteSessionEnded {
        transport: TransportId,
    },
    /// Autenticação presencial confirmada antes da ativação da sessão (gancho opcional).
    LocalReclaimStarted,
    /// Sessão alvo ficou ativa no seat0 com transporte remoto ainda presente.
    SeatActivatedWhileRemote,
    /// Sem transporte, a console está numa saída aceitável (a sessão alvo bloqueada, ou o greeter quando o
    /// backend encerra a sessão remota com o transporte) e a sessão alvo está bloqueada.
    ConsoleRestoredLocked,
    ReclaimCompleted,
    InvariantViolated {
        invariant: InvariantId,
        reason: ReasonCode,
    },
    FailClosedVerified,
    FailClosedRetry,
    AgentRestarted {
        persisted: Option<HandoffState>,
        transport: Option<TransportId>,
    },
    SessionTerminated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminateReason {
    Denied(ReasonCode),
    FailClosed(ReasonCode),
    Reclaim,
    SessionGone,
    /// Outra conexão do titular assumiu a sessão.
    Replaced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    SessionLocked,
    SessionUnlocked,
    RemoteDenied,
    HandoffStarted,
    ReconnectStarted,
    HandoffVerified,
    TransportLost,
    ShareGranted,
    ShareDenied,
    ShareEnded,
    RemoteEnded,
    ReclaimStarted,
    ReclaimOrderNotGuaranteed,
    LocalRestored,
    FailClosedEntered,
    FailClosedCleared,
    InvariantIgnored,
    SessionTerminated,
    AgentRestarted,
    /// Autenticação deduzida da troca de seat feita pelo backend (sem evento próprio de autenticação).
    RemoteAuthInferred,
    /// Tela física devolvida à sessão do titular: depois de negar uma conexão que o backend já tinha levado
    /// ao greeter, ou para o acesso compartilhado aparecer no monitor.
    SeatRestored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub kind: AuditKind,
    pub severity: Severity,
    pub reason: Option<ReasonCode>,
}

/// Efeitos que o orquestrador executa; não existe variante de logoff, kill de app ou nova sessão (P4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    StartHandoffTimer {
        generation: u64,
        secs: u32,
    },
    CancelHandoffTimer,
    StartShareTimer {
        generation: u64,
        secs: u32,
    },
    CancelShareTimer,
    /// `None` encerra todos os transportes da sessão alvo.
    TerminateRemote {
        transport: Option<TransportId>,
        reason: TerminateReason,
    },
    LockSession,
    AcquireSleepInhibitor,
    ReleaseSleepInhibitor,
    ApplyPrivateAudio,
    RestoreAudio,
    SetShareMode(ShareMode),
    /// Autorização concedida: o backend tira a sessão alvo da tela física e a mostra ao transporte. O
    /// KRdp faz isso sozinho ao autenticar; o servidor próprio espera a ordem, para uma tentativa negada
    /// não tirar da tela quem está no computador.
    EngageCurtain {
        transport: TransportId,
    },
    /// Cortina verificada: a sessão desbloqueia para o remoto entrar direto, sem segunda senha.
    UnlockSession,
    AllowRemoteInput,
    ScheduleFailClosedRetry {
        secs: u32,
    },
    Audit(AuditRecord),
    DiscardInstance,
}

/// Fatos do momento que as guardas precisam; o broker os calcula a partir de logind, matriz e política.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Context {
    pub private_existing_supported: bool,
    pub shared_in_place_supported: bool,
    /// Compartilhamento que reinicia o servidor (o transporte cai e o titular reconecta).
    pub shared_reconnect_supported: bool,
    pub allow_takeover_unlocked: bool,
    pub physical_share_allowed: bool,
    pub share_max_secs: u32,
    pub handoff_timeout_secs: u32,
    pub inhibit_sleep: bool,
    pub target_active_on_seat: bool,
    pub target_locked: bool,
    /// O backend não desbloqueia a sessão sozinho: o agente desbloqueia depois de verificar a cortina.
    pub unlock_after_curtain: bool,
    /// Como no Windows, a conexão nova do titular assume a sessão remota em vez de ser negada.
    pub new_connection_takes_over: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Data {
    pub transport: Option<TransportId>,
    pub remote_uid: Option<u32>,
    pub share: Option<ShareScope>,
    pub audio_private: bool,
    pub inhibitor: bool,
    pub handoff_gen: u64,
    pub share_gen: u64,
    /// Compartilhamento por reconexão: a queda do transporte logo após a troca é esperada uma vez.
    #[serde(default)]
    pub share_reconnect: bool,
    pub fail_reason: Option<ReasonCode>,
    pub since_ms: u64,
}

/// Forma persistida em disco a cada transição.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub target: TargetSession,
    pub state: HandoffState,
    pub data: Data,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub from: HandoffState,
    pub to: HandoffState,
    pub actions: Vec<Action>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    target: TargetSession,
    state: HandoffState,
    data: Data,
}

const FAIL_CLOSED_RETRY_SECS: u32 = 1;

fn audit(kind: AuditKind, severity: Severity, reason: Option<ReasonCode>) -> Action {
    Action::Audit(AuditRecord {
        kind,
        severity,
        reason,
    })
}

impl Machine {
    pub fn new(target: TargetSession, locked: bool, now_ms: u64) -> Self {
        Self {
            target,
            state: if locked {
                HandoffState::LocalLocked
            } else {
                HandoffState::LocalActive
            },
            data: Data {
                since_ms: now_ms,
                ..Data::default()
            },
        }
    }

    pub fn from_snapshot(snapshot: Snapshot) -> Self {
        Self {
            target: snapshot.target,
            state: snapshot.state,
            data: snapshot.data,
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            target: self.target.clone(),
            state: self.state,
            data: self.data.clone(),
        }
    }

    pub fn target(&self) -> &TargetSession {
        &self.target
    }

    pub fn state(&self) -> HandoffState {
        self.state
    }

    pub fn data(&self) -> &Data {
        &self.data
    }

    pub fn privacy(&self, private_existing_supported: bool) -> PrivacyState {
        PrivacyState::derive(self.state, private_existing_supported)
    }

    pub fn step(&mut self, event: Event, ctx: &Context, now_ms: u64) -> Outcome {
        let from = self.state;
        let mut actions = Vec::new();
        let to = self.transition(event, ctx, &mut actions);
        if to != from {
            self.data.since_ms = now_ms;
        }
        self.state = to;
        Outcome { from, to, actions }
    }

    fn transition(&mut self, event: Event, ctx: &Context, out: &mut Vec<Action>) -> HandoffState {
        use HandoffState::*;
        let state = self.state;
        match event {
            // 16
            Event::SessionTerminated => {
                out.push(Action::TerminateRemote {
                    transport: None,
                    reason: TerminateReason::SessionGone,
                });
                out.push(Action::CancelHandoffTimer);
                out.push(Action::CancelShareTimer);
                if self.data.inhibitor {
                    out.push(Action::ReleaseSleepInhibitor);
                    self.data.inhibitor = false;
                }
                self.data.transport = None;
                out.push(audit(AuditKind::SessionTerminated, Severity::Info, None));
                out.push(Action::DiscardInstance);
                state
            }
            // O backend devolveu a console à sessão já bloqueada: a tela de bloqueio é saída aceitável.
            Event::ConsoleRestoredLocked if state == PrivateDisconnected => {
                if !ctx.target_locked {
                    return self.fail_closed(ReasonCode::PrivLockLayerMissing, out);
                }
                if self.data.inhibitor {
                    out.push(Action::ReleaseSleepInhibitor);
                    self.data.inhibitor = false;
                }
                out.push(audit(AuditKind::RemoteEnded, Severity::Info, None));
                LocalLocked
            }
            // 1
            Event::SessionLocked if state == LocalActive => {
                out.push(audit(AuditKind::SessionLocked, Severity::Info, None));
                LocalLocked
            }
            // 2
            Event::SessionUnlocked if state == LocalLocked && ctx.target_active_on_seat => {
                if self.data.audio_private {
                    out.push(Action::RestoreAudio);
                    self.data.audio_private = false;
                }
                out.push(audit(AuditKind::SessionUnlocked, Severity::Info, None));
                LocalActive
            }
            Event::RemoteAuthenticated {
                transport,
                uid,
                authorization,
            } => self.on_remote_authenticated(transport, uid, authorization, ctx, out),
            // 4
            Event::HandoffVerified if state == PrepareHandoff => {
                out.push(Action::CancelHandoffTimer);
                if self.data.transport.is_some() {
                    if ctx.inhibit_sleep && !self.data.inhibitor {
                        out.push(Action::AcquireSleepInhibitor);
                        self.data.inhibitor = true;
                    }
                    if ctx.unlock_after_curtain {
                        out.push(Action::UnlockSession);
                    }
                    out.push(Action::AllowRemoteInput);
                    out.push(audit(AuditKind::HandoffVerified, Severity::Info, None));
                    PrivateRemoteActive
                } else {
                    out.push(Action::LockSession);
                    out.push(audit(AuditKind::TransportLost, Severity::Info, None));
                    PrivateDisconnected
                }
            }
            // 5
            Event::HandoffTimeout { generation }
                if state == PrepareHandoff && generation == self.data.handoff_gen =>
            {
                self.fail_closed(ReasonCode::PrivHandoffTimeout, out)
            }
            Event::HandoffFailed { reason } if state == PrepareHandoff => {
                self.fail_closed(reason, out)
            }
            // O titular não voltou depois do reinício para compartilhar: a tela física deixa de mostrar a sessão.
            Event::HandoffTimeout { generation }
                if state == SharedAssistance
                    && self.data.share_reconnect
                    && self.data.transport.is_none()
                    && generation == self.data.handoff_gen =>
            {
                self.restore_private_from_share(
                    Some(ReasonCode::PrivHandoffTimeout),
                    Severity::Warning,
                    ctx,
                    out,
                )
            }
            // Retomada com o remoto ainda presente no fim do prazo: as transições 11 e 12 falham
            // fechado, e o fail-closed repete o encerramento.
            Event::HandoffTimeout { generation }
                if state == LocalReclaim
                    && self.data.transport.is_some()
                    && generation == self.data.handoff_gen =>
            {
                self.fail_closed(ReasonCode::PrivHandoffTimeout, out)
            }
            Event::TransportLost { transport } | Event::RemoteSessionEnded { transport }
                if self.data.transport.as_ref() == Some(&transport) =>
            {
                self.on_transport_gone(ctx, out)
            }
            // 8
            Event::ShareGranted {
                scope,
                duration_secs,
            } => self.on_share_granted(scope, duration_secs, ctx, out),
            // 9
            Event::ShareRevoked if state == SharedAssistance => {
                self.restore_private_from_share(None, Severity::Info, ctx, out)
            }
            Event::ShareExpired { generation }
                if state == SharedAssistance && generation == self.data.share_gen =>
            {
                self.restore_private_from_share(None, Severity::Info, ctx, out)
            }
            Event::ShareApplyFailed { reason } if state == SharedAssistance => {
                self.restore_private_from_share(Some(reason), Severity::Warning, ctx, out)
            }
            // 11
            Event::LocalReclaimStarted
                if matches!(
                    state,
                    PrepareHandoff | PrivateRemoteActive | PrivateDisconnected | SharedAssistance
                ) =>
            {
                self.start_reclaim(Severity::Info, ctx, out)
            }
            Event::SeatActivatedWhileRemote
                if matches!(
                    state,
                    PrepareHandoff | PrivateRemoteActive | PrivateDisconnected
                ) =>
            {
                // A ordem revogar→mostrar não foi garantida pelo backend; a retomada é legítima, o fato vai para auditoria.
                out.push(audit(
                    AuditKind::ReclaimOrderNotGuaranteed,
                    Severity::Warning,
                    None,
                ));
                self.start_reclaim(Severity::Warning, ctx, out)
            }
            // 12
            Event::ReclaimCompleted if state == LocalReclaim => {
                out.push(Action::CancelHandoffTimer);
                self.data.transport = None;
                self.data.remote_uid = None;
                if self.data.audio_private {
                    out.push(Action::RestoreAudio);
                    self.data.audio_private = false;
                }
                if self.data.inhibitor {
                    out.push(Action::ReleaseSleepInhibitor);
                    self.data.inhibitor = false;
                }
                out.push(audit(AuditKind::LocalRestored, Severity::Info, None));
                LocalActive
            }
            // 13
            Event::InvariantViolated { reason, .. }
                if matches!(
                    state,
                    PrepareHandoff | PrivateRemoteActive | PrivateDisconnected | SharedAssistance
                ) =>
            {
                self.fail_closed(reason, out)
            }
            Event::InvariantViolated { reason, .. } if state == FailClosed => {
                self.repeat_fail_closed(reason, out);
                FailClosed
            }
            Event::InvariantViolated { reason, .. } => {
                out.push(audit(
                    AuditKind::InvariantIgnored,
                    Severity::Info,
                    Some(reason),
                ));
                state
            }
            // 14
            Event::FailClosedVerified if state == FailClosed => {
                self.data.fail_reason = None;
                out.push(audit(AuditKind::FailClosedCleared, Severity::Warning, None));
                LocalLocked
            }
            Event::FailClosedRetry if state == FailClosed => {
                let reason = self
                    .data
                    .fail_reason
                    .unwrap_or(ReasonCode::PrivCurtainFailed);
                self.repeat_fail_closed(reason, out);
                FailClosed
            }
            // 15
            Event::AgentRestarted {
                persisted,
                transport,
            } => self.on_restart(persisted, transport, ctx, out),
            // Eventos fora de contexto (timers antigos, duplicatas) não mudam o estado.
            _ => state,
        }
    }

    fn deny(&self, transport: TransportId, reason: ReasonCode, out: &mut Vec<Action>) {
        out.push(Action::TerminateRemote {
            transport: Some(transport),
            reason: TerminateReason::Denied(reason),
        });
        out.push(audit(
            AuditKind::RemoteDenied,
            Severity::Warning,
            Some(reason),
        ));
    }

    // 3 e 7
    fn on_remote_authenticated(
        &mut self,
        transport: TransportId,
        uid: u32,
        authorization: Authorization,
        ctx: &Context,
        out: &mut Vec<Action>,
    ) -> HandoffState {
        use HandoffState::*;
        let state = self.state;
        let guard_failure = || {
            if !ctx.private_existing_supported {
                Some(ReasonCode::PrivModeUnavailable)
            } else if uid != self.target.uid {
                Some(ReasonCode::SessIdentityMismatch)
            } else if let Authorization::Denied(reason) = authorization {
                Some(reason)
            } else {
                None
            }
        };
        match state {
            LocalActive | LocalLocked => {
                let failure = guard_failure().or_else(|| {
                    (state == LocalActive && !ctx.allow_takeover_unlocked)
                        .then_some(ReasonCode::SessTakeoverDenied)
                });
                if let Some(reason) = failure {
                    // Negar antes de qualquer handoff não bloqueia o usuário presente: evita DoS por tentativa remota.
                    self.deny(transport, reason, out);
                    if state == LocalLocked {
                        out.push(Action::LockSession);
                    }
                    return state;
                }
                self.begin_handoff(transport, uid, ctx, out);
                out.push(audit(AuditKind::HandoffStarted, Severity::Info, None));
                PrepareHandoff
            }
            PrivateDisconnected => {
                if let Some(reason) = guard_failure() {
                    self.deny(transport, reason, out);
                    return state;
                }
                self.begin_handoff(transport, uid, ctx, out);
                out.push(audit(AuditKind::ReconnectStarted, Severity::Info, None));
                PrepareHandoff
            }
            SharedAssistance if self.data.share_reconnect && self.data.transport.is_none() => {
                if let Some(reason) = guard_failure() {
                    self.deny(transport, reason, out);
                    return state;
                }
                self.data.transport = Some(transport);
                self.data.remote_uid = Some(uid);
                self.data.share_reconnect = false;
                out.push(Action::CancelHandoffTimer);
                out.push(Action::AllowRemoteInput);
                out.push(audit(AuditKind::ReconnectStarted, Severity::Info, None));
                SharedAssistance
            }
            // A conexão antiga só cai se a nova passar pelas guardas, e a cortina é reverificada para ela.
            PrepareHandoff | PrivateRemoteActive
                if ctx.new_connection_takes_over
                    && self.data.transport.as_ref() != Some(&transport) =>
            {
                if let Some(reason) = guard_failure() {
                    self.deny(transport, reason, out);
                    return state;
                }
                if let Some(old) = self.data.transport.take() {
                    out.push(Action::TerminateRemote {
                        transport: Some(old),
                        reason: TerminateReason::Replaced,
                    });
                }
                self.begin_handoff(transport, uid, ctx, out);
                out.push(audit(AuditKind::ReconnectStarted, Severity::Info, None));
                PrepareHandoff
            }
            PrepareHandoff | PrivateRemoteActive | SharedAssistance => {
                if self.data.transport.as_ref() != Some(&transport) {
                    self.deny(transport, ReasonCode::SessRemoteAlreadyActive, out);
                }
                state
            }
            LocalReclaim => {
                self.deny(transport, ReasonCode::SessReclaimInProgress, out);
                state
            }
            FailClosed => {
                let reason = self
                    .data
                    .fail_reason
                    .unwrap_or(ReasonCode::PrivCurtainFailed);
                self.deny(transport, reason, out);
                state
            }
        }
    }

    fn begin_handoff(
        &mut self,
        transport: TransportId,
        uid: u32,
        ctx: &Context,
        out: &mut Vec<Action>,
    ) {
        self.data.transport = Some(transport.clone());
        self.data.remote_uid = Some(uid);
        self.data.handoff_gen += 1;
        out.push(Action::StartHandoffTimer {
            generation: self.data.handoff_gen,
            secs: ctx.handoff_timeout_secs,
        });
        if !self.data.audio_private {
            out.push(Action::ApplyPrivateAudio);
            self.data.audio_private = true;
        }
        out.push(Action::EngageCurtain { transport });
    }

    fn on_transport_gone(&mut self, ctx: &Context, out: &mut Vec<Action>) -> HandoffState {
        use HandoffState::*;
        self.data.transport = None;
        match self.state {
            PrepareHandoff => {
                out.push(Action::LockSession);
                out.push(audit(AuditKind::TransportLost, Severity::Info, None));
                PrepareHandoff
            }
            // 6 e 10: o transporte cair não encerra a sessão gráfica; a console continua com cortina.
            PrivateRemoteActive | PrivateDisconnected => {
                out.push(Action::LockSession);
                if ctx.target_active_on_seat && ctx.target_locked {
                    if self.data.inhibitor {
                        out.push(Action::ReleaseSleepInhibitor);
                        self.data.inhibitor = false;
                    }
                    out.push(audit(AuditKind::RemoteEnded, Severity::Info, None));
                    LocalLocked
                } else {
                    out.push(audit(AuditKind::TransportLost, Severity::Info, None));
                    PrivateDisconnected
                }
            }
            // O servidor reiniciou para compartilhar: o titular tem T_handoff para reconectar.
            SharedAssistance if self.data.share_reconnect => {
                self.data.handoff_gen += 1;
                out.push(Action::StartHandoffTimer {
                    generation: self.data.handoff_gen,
                    secs: ctx.handoff_timeout_secs,
                });
                out.push(audit(AuditKind::TransportLost, Severity::Info, None));
                SharedAssistance
            }
            SharedAssistance => self.restore_private_from_share(None, Severity::Info, ctx, out),
            other => other,
        }
    }

    fn on_share_granted(
        &mut self,
        scope: ShareScope,
        duration_secs: u32,
        ctx: &Context,
        out: &mut Vec<Action>,
    ) -> HandoffState {
        let state = self.state;
        let denial = if state != HandoffState::PrivateRemoteActive {
            Some(ReasonCode::PrivShareInvalidState)
        } else if !ctx.shared_in_place_supported && !ctx.shared_reconnect_supported {
            Some(ReasonCode::PrivShareUnsupported)
        } else if !ctx.physical_share_allowed
            || duration_secs == 0
            || duration_secs > ctx.share_max_secs
        {
            Some(ReasonCode::PolDenied)
        } else {
            None
        };
        if let Some(reason) = denial {
            out.push(audit(AuditKind::ShareDenied, Severity::Info, Some(reason)));
            return state;
        }
        self.data.share = Some(scope);
        self.data.share_gen += 1;
        // Sem troca no lugar o backend reinicia para compartilhar e a queda do transporte que vem a seguir é esperada.
        self.data.share_reconnect = !ctx.shared_in_place_supported;
        out.push(Action::SetShareMode(ShareMode::Shared(scope)));
        out.push(Action::StartShareTimer {
            generation: self.data.share_gen,
            secs: duration_secs,
        });
        out.push(audit(AuditKind::ShareGranted, Severity::Warning, None));
        HandoffState::SharedAssistance
    }

    /// Voltar de SHARED_ASSISTANCE passa por PREPARE_HANDOFF para que a cortina seja reverificada (P1).
    fn restore_private_from_share(
        &mut self,
        reason: Option<ReasonCode>,
        severity: Severity,
        ctx: &Context,
        out: &mut Vec<Action>,
    ) -> HandoffState {
        self.data.share = None;
        self.data.share_reconnect = false;
        out.push(Action::SetShareMode(ShareMode::Private));
        out.push(Action::CancelShareTimer);
        // Sem transporte ninguém está vendo a sessão de longe: ela volta bloqueada antes da reverificação.
        if self.data.transport.is_none() {
            out.push(Action::LockSession);
        }
        self.data.handoff_gen += 1;
        out.push(Action::StartHandoffTimer {
            generation: self.data.handoff_gen,
            secs: ctx.handoff_timeout_secs,
        });
        out.push(audit(AuditKind::ShareEnded, severity, reason));
        HandoffState::PrepareHandoff
    }

    fn start_reclaim(
        &mut self,
        severity: Severity,
        ctx: &Context,
        out: &mut Vec<Action>,
    ) -> HandoffState {
        if self.data.transport.is_some() {
            out.push(Action::TerminateRemote {
                transport: self.data.transport.clone(),
                reason: TerminateReason::Reclaim,
            });
        }
        if self.data.share.take().is_some() {
            out.push(Action::SetShareMode(ShareMode::Private));
        }
        self.data.share_reconnect = false;
        out.push(Action::CancelShareTimer);
        if self.data.transport.is_some() {
            self.arm_reclaim_timer(ctx, out);
        } else {
            out.push(Action::CancelHandoffTimer);
        }
        out.push(audit(AuditKind::ReclaimStarted, severity, None));
        HandoffState::LocalReclaim
    }

    /// O remoto tem o prazo do handoff para cair depois do pedido de encerramento: sem prazo, falha do
    /// backend deixava a retomada parada com ele conectado à sessão que o titular abriu na console.
    fn arm_reclaim_timer(&mut self, ctx: &Context, out: &mut Vec<Action>) {
        self.data.handoff_gen += 1;
        out.push(Action::StartHandoffTimer {
            generation: self.data.handoff_gen,
            secs: ctx.handoff_timeout_secs,
        });
    }

    fn fail_closed(&mut self, reason: ReasonCode, out: &mut Vec<Action>) -> HandoffState {
        out.push(Action::TerminateRemote {
            transport: None,
            reason: TerminateReason::FailClosed(reason),
        });
        out.push(Action::LockSession);
        if self.data.share.take().is_some() {
            out.push(Action::SetShareMode(ShareMode::Private));
        }
        self.data.share_reconnect = false;
        out.push(Action::CancelHandoffTimer);
        out.push(Action::CancelShareTimer);
        if self.data.inhibitor {
            out.push(Action::ReleaseSleepInhibitor);
            self.data.inhibitor = false;
        }
        if !self.data.audio_private {
            out.push(Action::ApplyPrivateAudio);
            self.data.audio_private = true;
        }
        self.data.transport = None;
        self.data.fail_reason = Some(reason);
        out.push(Action::ScheduleFailClosedRetry {
            secs: FAIL_CLOSED_RETRY_SECS,
        });
        out.push(audit(
            AuditKind::FailClosedEntered,
            Severity::Critical,
            Some(reason),
        ));
        HandoffState::FailClosed
    }

    fn repeat_fail_closed(&mut self, reason: ReasonCode, out: &mut Vec<Action>) {
        out.push(Action::TerminateRemote {
            transport: None,
            reason: TerminateReason::FailClosed(reason),
        });
        out.push(Action::LockSession);
        out.push(Action::ScheduleFailClosedRetry {
            secs: FAIL_CLOSED_RETRY_SECS,
        });
    }

    fn on_restart(
        &mut self,
        persisted: Option<HandoffState>,
        transport: Option<TransportId>,
        ctx: &Context,
        out: &mut Vec<Action>,
    ) -> HandoffState {
        use HandoffState::*;
        out.push(audit(AuditKind::AgentRestarted, Severity::Warning, None));
        // Compartilhamento físico nunca sobrevive a um reinício: volta ao privado antes de qualquer verificação.
        if self.data.share.take().is_some() {
            out.push(Action::SetShareMode(ShareMode::Private));
            out.push(Action::CancelShareTimer);
        }
        self.data.share_reconnect = false;
        // Estado em memória mais restritivo prevalece sobre o que veio do disco.
        let persisted = if self.state == FailClosed {
            Some(FailClosed)
        } else {
            persisted
        };
        match persisted {
            None => self.fail_closed(ReasonCode::PrivStateUnknown, out),
            Some(PrepareHandoff | PrivateRemoteActive | PrivateDisconnected | SharedAssistance)
                if !ctx.private_existing_supported =>
            {
                self.fail_closed(ReasonCode::PrivModeUnavailable, out)
            }
            // Transporte presente quando acreditávamos estar em uso local é inconsistência: falha fechada.
            Some(LocalActive | LocalLocked) if transport.is_some() => {
                self.fail_closed(ReasonCode::PrivStateUnknown, out)
            }
            Some(LocalActive | LocalLocked) => {
                if ctx.target_locked {
                    LocalLocked
                } else {
                    LocalActive
                }
            }
            // Reverifica em vez de derrubar: reinício limpo do agente não deve encerrar a sessão remota.
            Some(PrepareHandoff | PrivateRemoteActive | PrivateDisconnected | SharedAssistance) => {
                if persisted == Some(SharedAssistance) {
                    out.push(Action::SetShareMode(ShareMode::Private));
                }
                self.data.transport = transport;
                self.data.handoff_gen += 1;
                out.push(Action::StartHandoffTimer {
                    generation: self.data.handoff_gen,
                    secs: ctx.handoff_timeout_secs,
                });
                out.push(Action::ApplyPrivateAudio);
                self.data.audio_private = true;
                if self.data.transport.is_none() {
                    out.push(Action::LockSession);
                }
                PrepareHandoff
            }
            // O transporte achado só sai quando cai de fato: limpo aqui, a retomada concluía com o
            // remoto ainda conectado se o encerramento falhasse.
            Some(LocalReclaim) => {
                if let Some(t) = &transport {
                    out.push(Action::TerminateRemote {
                        transport: Some(t.clone()),
                        reason: TerminateReason::Reclaim,
                    });
                    self.arm_reclaim_timer(ctx, out);
                }
                self.data.transport = transport;
                LocalReclaim
            }
            Some(FailClosed) => {
                let reason = self
                    .data
                    .fail_reason
                    .unwrap_or(ReasonCode::PrivStateUnknown);
                self.fail_closed(reason, out)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn target() -> TargetSession {
        TargetSession {
            uid: 1000,
            session_id: "2".into(),
        }
    }

    fn ctx() -> Context {
        Context {
            private_existing_supported: true,
            shared_in_place_supported: true,
            shared_reconnect_supported: false,
            allow_takeover_unlocked: true,
            physical_share_allowed: true,
            share_max_secs: 3600,
            handoff_timeout_secs: 15,
            inhibit_sleep: true,
            target_active_on_seat: false,
            target_locked: true,
            unlock_after_curtain: false,
            new_connection_takes_over: false,
        }
    }

    fn t(id: &str) -> TransportId {
        TransportId(id.into())
    }

    fn auth(id: &str) -> Event {
        Event::RemoteAuthenticated {
            transport: t(id),
            uid: 1000,
            authorization: Authorization::Granted,
        }
    }

    fn has(outcome: &Outcome, pred: impl Fn(&Action) -> bool) -> bool {
        outcome.actions.iter().any(pred)
    }

    fn private_active() -> Machine {
        let mut m = Machine::new(target(), true, 0);
        m.step(auth("a"), &ctx(), 1);
        m.step(Event::HandoffVerified, &ctx(), 2);
        assert_eq!(m.state(), HandoffState::PrivateRemoteActive);
        m
    }

    #[test]
    fn happy_path_lock_connect_verify() {
        let mut m = Machine::new(target(), false, 0);
        assert_eq!(
            m.step(Event::SessionLocked, &ctx(), 1).to,
            HandoffState::LocalLocked
        );
        let o = m.step(auth("a"), &ctx(), 2);
        assert_eq!(o.to, HandoffState::PrepareHandoff);
        assert!(has(&o, |a| matches!(
            a,
            Action::StartHandoffTimer {
                generation: 1,
                secs: 15
            }
        )));
        assert!(has(&o, |a| *a == Action::ApplyPrivateAudio));
        let o = m.step(Event::HandoffVerified, &ctx(), 3);
        assert_eq!(o.to, HandoffState::PrivateRemoteActive);
        assert!(has(&o, |a| *a == Action::AcquireSleepInhibitor));
        assert_eq!(m.privacy(true), PrivacyState::PrivateActive);
    }

    /// Servidor próprio: a cortina sai só com a autorização, e o desbloqueio só depois de verificada.
    #[test]
    fn agent_unlocks_only_after_the_curtain_is_verified() {
        let c = Context {
            unlock_after_curtain: true,
            ..ctx()
        };
        let mut m = Machine::new(target(), true, 0);
        let o = m.step(auth("a"), &c, 1);
        assert_eq!(o.to, HandoffState::PrepareHandoff);
        let audio = o
            .actions
            .iter()
            .position(|a| *a == Action::ApplyPrivateAudio);
        let curtain = o
            .actions
            .iter()
            .position(|a| *a == Action::EngageCurtain { transport: t("a") });
        assert!(audio.is_some() && audio < curtain, "{:?}", o.actions);
        assert!(!has(&o, |a| *a == Action::UnlockSession));
        let o = m.step(Event::HandoffVerified, &c, 2);
        assert_eq!(o.to, HandoffState::PrivateRemoteActive);
        assert!(has(&o, |a| *a == Action::UnlockSession));
        // O desconectado volta bloqueado e só desbloqueia de novo depois da cortina reverificada.
        let o = m.step(Event::TransportLost { transport: t("a") }, &c, 3);
        assert_eq!(o.to, HandoffState::PrivateDisconnected);
        assert!(has(&o, |a| *a == Action::LockSession));
        let o = m.step(auth("b"), &c, 4);
        assert!(has(&o, |a| *a == Action::EngageCurtain { transport: t("b") }));
        assert!(!has(&o, |a| *a == Action::UnlockSession));
        // Negado: nem cortina, nem desbloqueio.
        let mut local = Machine::new(target(), false, 0);
        let o = local.step(
            Event::RemoteAuthenticated {
                transport: t("x"),
                uid: 1000,
                authorization: Authorization::Denied(ReasonCode::PolDenied),
            },
            &c,
            1,
        );
        assert!(!has(&o, |a| matches!(a, Action::EngageCurtain { .. })));
        // Backend que desbloqueia sozinho (KRdp) não recebe o desbloqueio do agente.
        let o = private_active_events();
        assert!(!o.contains(&Action::UnlockSession));
    }

    fn private_active_events() -> Vec<Action> {
        let mut m = Machine::new(target(), true, 0);
        let mut actions = m.step(auth("a"), &ctx(), 1).actions;
        actions.extend(m.step(Event::HandoffVerified, &ctx(), 2).actions);
        actions
    }

    #[test]
    fn unsupported_host_refuses_without_fallback() {
        let mut m = Machine::new(target(), true, 0);
        let mut c = ctx();
        c.private_existing_supported = false;
        let o = m.step(auth("a"), &c, 1);
        assert_eq!(o.to, HandoffState::LocalLocked);
        assert!(has(&o, |a| matches!(
            a,
            Action::TerminateRemote {
                reason: TerminateReason::Denied(ReasonCode::PrivModeUnavailable),
                ..
            }
        )));
    }

    #[test]
    fn denial_while_local_active_does_not_lock_present_user() {
        let mut m = Machine::new(target(), false, 0);
        let o = m.step(
            Event::RemoteAuthenticated {
                transport: t("x"),
                uid: 1000,
                authorization: Authorization::Denied(ReasonCode::PolDenied),
            },
            &ctx(),
            1,
        );
        assert_eq!(o.to, HandoffState::LocalActive);
        assert!(!has(&o, |a| *a == Action::LockSession));
    }

    #[test]
    fn other_uid_is_rejected() {
        let mut m = Machine::new(target(), true, 0);
        let o = m.step(
            Event::RemoteAuthenticated {
                transport: t("x"),
                uid: 1001,
                authorization: Authorization::Granted,
            },
            &ctx(),
            1,
        );
        assert_eq!(o.to, HandoffState::LocalLocked);
        assert!(has(&o, |a| matches!(
            a,
            Action::TerminateRemote {
                reason: TerminateReason::Denied(ReasonCode::SessIdentityMismatch),
                ..
            }
        )));
    }

    #[test]
    fn takeover_of_unlocked_session_respects_policy() {
        let mut m = Machine::new(target(), false, 0);
        let mut c = ctx();
        c.allow_takeover_unlocked = false;
        assert_eq!(m.step(auth("a"), &c, 1).to, HandoffState::LocalActive);
        assert_eq!(
            m.step(auth("a"), &ctx(), 2).to,
            HandoffState::PrepareHandoff
        );
    }

    #[test]
    fn handoff_timeout_fails_closed_but_stale_timer_is_ignored() {
        let mut m = Machine::new(target(), true, 0);
        m.step(auth("a"), &ctx(), 1);
        assert_eq!(
            m.step(Event::HandoffTimeout { generation: 0 }, &ctx(), 2)
                .to,
            HandoffState::PrepareHandoff
        );
        let o = m.step(Event::HandoffTimeout { generation: 1 }, &ctx(), 3);
        assert_eq!(o.to, HandoffState::FailClosed);
        assert!(has(&o, |a| matches!(
            a,
            Action::TerminateRemote {
                transport: None,
                ..
            }
        )));
        assert!(has(&o, |a| *a == Action::LockSession));
        assert_eq!(m.privacy(true), PrivacyState::ErrorFailClosed);
    }

    #[test]
    fn network_drop_keeps_privacy_and_reconnect_reverifies() {
        let mut m = private_active();
        let o = m.step(Event::TransportLost { transport: t("a") }, &ctx(), 3);
        assert_eq!(o.to, HandoffState::PrivateDisconnected);
        assert!(has(&o, |a| *a == Action::LockSession));
        let o = m.step(auth("b"), &ctx(), 4);
        assert_eq!(o.to, HandoffState::PrepareHandoff);
        assert_eq!(
            m.step(Event::HandoffVerified, &ctx(), 5).to,
            HandoffState::PrivateRemoteActive
        );
    }

    #[test]
    fn second_transport_is_denied_while_active() {
        let mut m = private_active();
        let o = m.step(auth("intruso"), &ctx(), 3);
        assert_eq!(o.to, HandoffState::PrivateRemoteActive);
        assert!(has(&o, |a| matches!(
            a,
            Action::TerminateRemote {
                transport: Some(TransportId(id)),
                reason: TerminateReason::Denied(ReasonCode::SessRemoteAlreadyActive),
            } if id == "intruso"
        )));
    }

    /// Servidor próprio: a conexão nova do titular assume a sessão, como no Windows, só com a autorização;
    /// a antiga cai e a cortina é reverificada antes do desbloqueio.
    #[test]
    fn new_connection_of_the_owner_takes_over_after_the_guards() {
        let c = Context {
            unlock_after_curtain: true,
            new_connection_takes_over: true,
            ..ctx()
        };
        let mut m = Machine::new(target(), true, 0);
        m.step(auth("a"), &c, 1);
        m.step(Event::HandoffVerified, &c, 2);
        assert_eq!(m.state(), HandoffState::PrivateRemoteActive);
        // Outra conta não assume; a negada também não derruba a conexão em curso.
        let intruder = Event::RemoteAuthenticated {
            transport: t("x"),
            uid: 1001,
            authorization: Authorization::Granted,
        };
        let o = m.step(intruder, &c, 3);
        assert_eq!(o.to, HandoffState::PrivateRemoteActive);
        assert!(!has(&o, |a| matches!(
            a,
            Action::TerminateRemote {
                reason: TerminateReason::Replaced,
                ..
            }
        )));
        let denied = Event::RemoteAuthenticated {
            transport: t("y"),
            uid: 1000,
            authorization: Authorization::Denied(ReasonCode::PolDenied),
        };
        assert_eq!(m.step(denied, &c, 4).to, HandoffState::PrivateRemoteActive);
        assert_eq!(m.data().transport, Some(t("a")));

        let o = m.step(auth("b"), &c, 5);
        assert_eq!(o.to, HandoffState::PrepareHandoff);
        assert!(has(&o, |a| *a
            == Action::TerminateRemote {
                transport: Some(t("a")),
                reason: TerminateReason::Replaced,
            }));
        assert!(has(&o, |a| *a == Action::EngageCurtain { transport: t("b") }));
        assert_eq!(m.data().transport, Some(t("b")));
        // A queda da antiga não é a da sessão: nada de bloqueio.
        let o = m.step(Event::TransportLost { transport: t("a") }, &c, 6);
        assert_eq!(o.to, HandoffState::PrepareHandoff);
        assert!(!has(&o, |a| *a == Action::LockSession));
        let o = m.step(Event::HandoffVerified, &c, 7);
        assert_eq!(o.to, HandoffState::PrivateRemoteActive);
        assert!(has(&o, |a| *a == Action::UnlockSession));
    }

    #[test]
    fn share_requires_capability_and_returns_through_verification() {
        let mut m = private_active();
        let mut c = ctx();
        c.shared_in_place_supported = false;
        assert_eq!(
            m.step(
                Event::ShareGranted {
                    scope: ShareScope::ViewOnly,
                    duration_secs: 600
                },
                &c,
                3
            )
            .to,
            HandoffState::PrivateRemoteActive
        );
        let o = m.step(
            Event::ShareGranted {
                scope: ShareScope::ViewOnly,
                duration_secs: 600,
            },
            &ctx(),
            4,
        );
        assert_eq!(o.to, HandoffState::SharedAssistance);
        assert!(has(&o, |a| *a
            == Action::SetShareMode(ShareMode::Shared(
                ShareScope::ViewOnly
            ))));
        let o = m.step(Event::ShareExpired { generation: 1 }, &ctx(), 5);
        assert_eq!(o.to, HandoffState::PrepareHandoff);
        assert!(has(&o, |a| *a == Action::SetShareMode(ShareMode::Private)));
        assert_eq!(
            m.step(Event::HandoffVerified, &ctx(), 6).to,
            HandoffState::PrivateRemoteActive
        );
    }

    fn reconnect_ctx() -> Context {
        Context {
            shared_in_place_supported: false,
            shared_reconnect_supported: true,
            ..ctx()
        }
    }

    fn grant(scope: ShareScope) -> Event {
        Event::ShareGranted {
            scope,
            duration_secs: 600,
        }
    }

    #[test]
    fn reconnect_share_waits_for_the_owner_and_keeps_sharing() {
        let mut m = private_active();
        let c = reconnect_ctx();
        let o = m.step(grant(ShareScope::Control), &c, 3);
        assert_eq!(o.to, HandoffState::SharedAssistance);
        assert!(m.data().share_reconnect);
        // O reinício do servidor derruba o transporte: continua compartilhando e espera o titular.
        let o = m.step(Event::TransportLost { transport: t("a") }, &c, 4);
        assert_eq!(o.to, HandoffState::SharedAssistance);
        assert!(has(&o, |a| matches!(a, Action::StartHandoffTimer { .. })));
        assert!(!has(&o, |a| *a == Action::SetShareMode(ShareMode::Private)));
        // Outro usuário não ocupa a vaga da reconexão.
        let intruder = Event::RemoteAuthenticated {
            transport: t("b"),
            uid: 1001,
            authorization: Authorization::Granted,
        };
        let o = m.step(intruder, &c, 5);
        assert_eq!(o.to, HandoffState::SharedAssistance);
        assert!(has(&o, |a| matches!(
            a,
            Action::TerminateRemote {
                reason: TerminateReason::Denied(ReasonCode::SessIdentityMismatch),
                ..
            }
        )));
        let o = m.step(auth("c"), &c, 6);
        assert_eq!(o.to, HandoffState::SharedAssistance);
        assert!(has(&o, |a| *a == Action::CancelHandoffTimer));
        assert_eq!(m.data().transport, Some(t("c")));
        assert!(!m.data().share_reconnect);
        // Depois da reconexão, uma nova queda volta ao privado como sempre.
        let o = m.step(Event::TransportLost { transport: t("c") }, &c, 7);
        assert_eq!(o.to, HandoffState::PrepareHandoff);
        assert!(has(&o, |a| *a == Action::SetShareMode(ShareMode::Private)));
        assert!(has(&o, |a| *a == Action::LockSession));
    }

    #[test]
    fn reconnect_share_returns_to_private_and_locks_when_owner_does_not_come_back() {
        let mut m = private_active();
        let c = reconnect_ctx();
        m.step(grant(ShareScope::ViewOnly), &c, 3);
        m.step(Event::TransportLost { transport: t("a") }, &c, 4);
        let generation = m.data().handoff_gen;
        let o = m.step(Event::HandoffTimeout { generation }, &c, 5);
        assert_eq!(o.to, HandoffState::PrepareHandoff);
        assert!(has(&o, |a| *a == Action::SetShareMode(ShareMode::Private)));
        assert!(has(&o, |a| *a == Action::LockSession));
        assert!(!m.data().share_reconnect);
        let o = m.step(Event::HandoffVerified, &c, 6);
        assert_eq!(o.to, HandoffState::PrivateDisconnected);
    }

    #[test]
    fn in_place_share_never_waits_for_reconnection() {
        let mut m = private_active();
        m.step(grant(ShareScope::Control), &ctx(), 3);
        assert!(!m.data().share_reconnect);
        let o = m.step(Event::TransportLost { transport: t("a") }, &ctx(), 4);
        assert_eq!(o.to, HandoffState::PrepareHandoff);
    }

    #[test]
    fn share_duration_above_policy_is_denied() {
        let mut m = private_active();
        let o = m.step(
            Event::ShareGranted {
                scope: ShareScope::Control,
                duration_secs: 7200,
            },
            &ctx(),
            3,
        );
        assert_eq!(o.to, HandoffState::PrivateRemoteActive);
    }

    #[test]
    fn invariant_violation_fails_closed_and_recovers_only_after_verification() {
        let mut m = private_active();
        let o = m.step(
            Event::InvariantViolated {
                invariant: InvariantId::ConsoleCurtained,
                reason: ReasonCode::PrivPhysicalOutputActive,
            },
            &ctx(),
            3,
        );
        assert_eq!(o.to, HandoffState::FailClosed);
        assert!(has(&o, |a| *a == Action::ReleaseSleepInhibitor));
        assert_eq!(m.step(auth("b"), &ctx(), 4).to, HandoffState::FailClosed);
        assert_eq!(
            m.step(Event::FailClosedVerified, &ctx(), 5).to,
            HandoffState::LocalLocked
        );
    }

    #[test]
    fn local_reclaim_revokes_remote_before_restoring() {
        let mut m = private_active();
        let o = m.step(Event::LocalReclaimStarted, &ctx(), 3);
        assert_eq!(o.to, HandoffState::LocalReclaim);
        assert!(has(&o, |a| matches!(
            a,
            Action::TerminateRemote {
                reason: TerminateReason::Reclaim,
                ..
            }
        )));
        let o = m.step(Event::ReclaimCompleted, &ctx(), 4);
        assert_eq!(o.to, HandoffState::LocalActive);
        assert!(has(&o, |a| *a == Action::RestoreAudio));
        assert!(has(&o, |a| *a == Action::ReleaseSleepInhibitor));
    }

    /// O backend não derrubou o remoto: a retomada não fica parada com ele conectado; vencido o prazo
    /// do handoff, falha fechada (transições 11 e 12 da SPEC).
    #[test]
    fn reclaim_that_does_not_end_the_remote_fails_closed_after_the_handoff_timeout() {
        let mut m = private_active();
        let o = m.step(Event::LocalReclaimStarted, &ctx(), 3);
        assert_eq!(o.to, HandoffState::LocalReclaim);
        let generation = m.data().handoff_gen;
        assert!(has(&o, |a| *a
            == Action::StartHandoffTimer {
                generation,
                secs: ctx().handoff_timeout_secs,
            }));
        // Timer de antes da retomada não conta.
        let stale = Event::HandoffTimeout {
            generation: generation - 1,
        };
        assert_eq!(m.step(stale, &ctx(), 4).to, HandoffState::LocalReclaim);
        let o = m.step(Event::HandoffTimeout { generation }, &ctx(), 5);
        assert_eq!(o.to, HandoffState::FailClosed);
        assert_eq!(m.data().fail_reason, Some(ReasonCode::PrivHandoffTimeout));

        // Remoto que caiu no prazo: o timer vencido não mexe na retomada.
        let mut m = private_active();
        m.step(Event::LocalReclaimStarted, &ctx(), 3);
        let generation = m.data().handoff_gen;
        m.step(Event::TransportLost { transport: t("a") }, &ctx(), 4);
        let o = m.step(Event::HandoffTimeout { generation }, &ctx(), 5);
        assert_eq!(o.to, HandoffState::LocalReclaim);
        let o = m.step(Event::ReclaimCompleted, &ctx(), 6);
        assert!(has(&o, |a| *a == Action::CancelHandoffTimer));
    }

    /// Reinício no meio da retomada: o transporte achado só sai quando cai de fato, senão a retomada
    /// concluiria com o remoto ainda conectado.
    #[test]
    fn restart_during_reclaim_keeps_waiting_for_the_remote_to_drop() {
        let mut m = private_active();
        m.step(Event::LocalReclaimStarted, &ctx(), 3);
        let restarted = Event::AgentRestarted {
            persisted: Some(HandoffState::LocalReclaim),
            transport: Some(t("a")),
        };
        let o = m.step(restarted, &ctx(), 4);
        assert_eq!(o.to, HandoffState::LocalReclaim);
        assert_eq!(m.data().transport, Some(t("a")));
        let generation = m.data().handoff_gen;
        assert!(has(&o, |a| matches!(
            a,
            Action::StartHandoffTimer { generation: g, .. } if *g == generation
        )));
        let o = m.step(Event::HandoffTimeout { generation }, &ctx(), 5);
        assert_eq!(o.to, HandoffState::FailClosed);
    }

    #[test]
    fn audio_stays_private_until_local_unlock() {
        let mut m = private_active();
        let mut c = ctx();
        c.target_active_on_seat = true;
        c.target_locked = true;
        assert_eq!(
            m.step(Event::RemoteSessionEnded { transport: t("a") }, &c, 3)
                .to,
            HandoffState::LocalLocked
        );
        assert!(m.data().audio_private);
        let o = m.step(Event::SessionUnlocked, &c, 4);
        assert_eq!(o.to, HandoffState::LocalActive);
        assert!(has(&o, |a| *a == Action::RestoreAudio));
    }

    #[test]
    fn restart_reverifies_remote_and_fails_closed_on_unknown_state() {
        let mut m = private_active();
        let o = m.step(
            Event::AgentRestarted {
                persisted: Some(HandoffState::PrivateRemoteActive),
                transport: Some(t("a")),
            },
            &ctx(),
            3,
        );
        assert_eq!(o.to, HandoffState::PrepareHandoff);
        let mut m = Machine::new(target(), true, 0);
        let o = m.step(
            Event::AgentRestarted {
                persisted: None,
                transport: None,
            },
            &ctx(),
            1,
        );
        assert_eq!(o.to, HandoffState::FailClosed);
    }

    #[test]
    fn session_end_discards_instance() {
        let mut m = private_active();
        let o = m.step(Event::SessionTerminated, &ctx(), 3);
        assert!(has(&o, |a| *a == Action::DiscardInstance));
        assert!(has(&o, |a| *a == Action::ReleaseSleepInhibitor));
    }

    #[test]
    fn snapshot_round_trip() {
        let m = private_active();
        let json = serde_json::to_string(&m.snapshot()).unwrap();
        let back = Machine::from_snapshot(serde_json::from_str(&json).unwrap());
        assert_eq!(back, m);
    }

    fn arb_reason() -> impl Strategy<Value = ReasonCode> {
        prop::sample::select(ReasonCode::ALL.to_vec())
    }

    fn arb_transport() -> impl Strategy<Value = TransportId> {
        prop::sample::select(vec!["a", "b", "c"]).prop_map(|s| TransportId(s.to_owned()))
    }

    fn arb_event() -> impl Strategy<Value = Event> {
        prop_oneof![
            Just(Event::SessionLocked),
            Just(Event::SessionUnlocked),
            (
                arb_transport(),
                prop::sample::select(vec![1000u32, 1001]),
                prop::option::of(arb_reason())
            )
                .prop_map(|(transport, uid, denied)| Event::RemoteAuthenticated {
                    transport,
                    uid,
                    authorization: denied.map_or(Authorization::Granted, Authorization::Denied),
                }),
            Just(Event::HandoffVerified),
            arb_reason().prop_map(|reason| Event::HandoffFailed { reason }),
            (0u64..4).prop_map(|generation| Event::HandoffTimeout { generation }),
            arb_transport().prop_map(|transport| Event::TransportLost { transport }),
            (
                prop::sample::select(vec![ShareScope::ViewOnly, ShareScope::Control]),
                0u32..5000
            )
                .prop_map(|(scope, duration_secs)| Event::ShareGranted {
                    scope,
                    duration_secs
                }),
            Just(Event::ShareRevoked),
            (0u64..4).prop_map(|generation| Event::ShareExpired { generation }),
            arb_reason().prop_map(|reason| Event::ShareApplyFailed { reason }),
            arb_transport().prop_map(|transport| Event::RemoteSessionEnded { transport }),
            Just(Event::LocalReclaimStarted),
            Just(Event::SeatActivatedWhileRemote),
            Just(Event::ConsoleRestoredLocked),
            Just(Event::ReclaimCompleted),
            (
                prop::sample::select(InvariantId::ALL.to_vec()),
                arb_reason()
            )
                .prop_map(|(invariant, reason)| Event::InvariantViolated { invariant, reason }),
            Just(Event::FailClosedVerified),
            Just(Event::FailClosedRetry),
            (
                prop::option::of(prop::sample::select(HandoffState::ALL.to_vec())),
                prop::option::of(arb_transport())
            )
                .prop_map(|(persisted, transport)| Event::AgentRestarted {
                    persisted,
                    transport
                }),
        ]
    }

    fn arb_ctx() -> impl Strategy<Value = Context> {
        (any::<[bool; 10]>(), 1u32..7200).prop_map(|(b, share_max_secs)| Context {
            private_existing_supported: b[0],
            shared_in_place_supported: b[1],
            shared_reconnect_supported: b[7],
            allow_takeover_unlocked: b[2],
            physical_share_allowed: b[3],
            share_max_secs,
            handoff_timeout_secs: 15,
            inhibit_sleep: b[4],
            target_active_on_seat: b[5],
            target_locked: b[6],
            unlock_after_curtain: b[8],
            new_connection_takes_over: b[9],
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 2000, ..ProptestConfig::default() })]

        #[test]
        fn safety_properties(start_locked in any::<bool>(), steps in prop::collection::vec((arb_event(), arb_ctx()), 1..60)) {
            let mut m = Machine::new(target(), start_locked, 0);
            for (i, (event, c)) in steps.into_iter().enumerate() {
                let outcome = m.step(event.clone(), &c, i as u64);
                let entered = |s: HandoffState| outcome.from != s && outcome.to == s;

                // P1: PRIVATE_REMOTE_ACTIVE só a partir de PREPARE_HANDOFF verificado.
                if entered(HandoffState::PrivateRemoteActive) {
                    prop_assert_eq!(outcome.from, HandoffState::PrepareHandoff);
                    prop_assert_eq!(&event, &Event::HandoffVerified);
                }
                // P2: falha de handoff e violação em estado protegido levam a FAIL_CLOSED.
                if outcome.from == HandoffState::PrepareHandoff && matches!(event, Event::HandoffFailed { .. }) {
                    prop_assert_eq!(outcome.to, HandoffState::FailClosed);
                }
                if outcome.from.is_remote() && matches!(event, Event::InvariantViolated { .. }) {
                    prop_assert_eq!(outcome.to, HandoffState::FailClosed);
                }
                // P3: SHARED_ASSISTANCE só a partir de sessão privada ativa por consentimento.
                if entered(HandoffState::SharedAssistance) {
                    prop_assert_eq!(outcome.from, HandoffState::PrivateRemoteActive);
                    let is_share_granted = matches!(event, Event::ShareGranted { .. });
                    prop_assert!(is_share_granted);
                }
                // P5: de FAIL_CLOSED só se sai para LOCAL_LOCKED.
                if outcome.from == HandoffState::FailClosed {
                    prop_assert!(matches!(outcome.to, HandoffState::FailClosed | HandoffState::LocalLocked));
                }
                // P6: entrar em FAIL_CLOSED sempre encerra o remoto e bloqueia a sessão.
                if entered(HandoffState::FailClosed) {
                    let terminated_all = has(&outcome, |a| matches!(a, Action::TerminateRemote { transport: None, .. }));
                    prop_assert!(terminated_all);
                    prop_assert!(has(&outcome, |a| *a == Action::LockSession));
                }
                // P7: escopo de compartilhamento existe exatamente em SHARED_ASSISTANCE.
                prop_assert_eq!(m.data().share.is_some(), m.state() == HandoffState::SharedAssistance);
                // P8: sessão privada ativa sempre com áudio privado.
                if m.state() == HandoffState::PrivateRemoteActive {
                    prop_assert!(m.data().audio_private);
                }
                // P9: sair de SHARED_ASSISTANCE sempre restaura o modo privado.
                if outcome.from == HandoffState::SharedAssistance && outcome.to != HandoffState::SharedAssistance {
                    prop_assert!(has(&outcome, |a| *a == Action::SetShareMode(ShareMode::Private)));
                }
                // P10: sem o modo privado nada a partir do uso local entra em estado de sessão remota.
                if !c.private_existing_supported && outcome.from.is_local() {
                    prop_assert!(!outcome.to.is_remote());
                }
                // P11: a espera pela reconexão do compartilhamento só existe em SHARED_ASSISTANCE.
                if m.data().share_reconnect {
                    prop_assert_eq!(m.state(), HandoffState::SharedAssistance);
                }
                // P12: voltar do compartilhamento sem ninguém conectado bloqueia a sessão.
                if outcome.from == HandoffState::SharedAssistance
                    && outcome.to != HandoffState::SharedAssistance
                    && m.data().transport.is_none()
                    && outcome.to != HandoffState::LocalReclaim
                    && !matches!(event, Event::AgentRestarted { .. })
                {
                    prop_assert!(has(&outcome, |a| *a == Action::LockSession));
                }
                // P13: a sessão só desbloqueia para o remoto na saída verificada de PREPARE_HANDOFF.
                if has(&outcome, |a| *a == Action::UnlockSession) {
                    prop_assert_eq!(outcome.from, HandoffState::PrepareHandoff);
                    prop_assert_eq!(outcome.to, HandoffState::PrivateRemoteActive);
                }
                // P14: o backend só tira a sessão da tela física para o transporte autorizado.
                for action in &outcome.actions {
                    if let Action::EngageCurtain { transport } = action {
                        prop_assert_eq!(outcome.to, HandoffState::PrepareHandoff);
                        prop_assert_eq!(m.data().transport.as_ref(), Some(transport));
                    }
                }
            }
        }
    }
}
