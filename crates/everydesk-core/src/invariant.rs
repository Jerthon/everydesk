use serde::{Deserialize, Serialize};

use crate::mode::CurtainMechanism;
use crate::reason::ReasonCode;
use crate::session::TargetSession;
use crate::state::HandoffState;

/// Invariantes de privacidade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum InvariantId {
    #[serde(rename = "I-1")]
    ConsoleCurtained,
    #[serde(rename = "I-2")]
    PhysicalInputDetached,
    #[serde(rename = "I-3")]
    VirtualOutputBound,
    #[serde(rename = "I-4")]
    NoPhysicalAudio,
    #[serde(rename = "I-5")]
    RemoteIdentityBound,
    #[serde(rename = "I-6")]
    NoHostCapture,
    #[serde(rename = "I-7")]
    LockLayer,
}

impl InvariantId {
    pub const ALL: [InvariantId; 7] = [
        Self::ConsoleCurtained,
        Self::PhysicalInputDetached,
        Self::VirtualOutputBound,
        Self::NoPhysicalAudio,
        Self::RemoteIdentityBound,
        Self::NoHostCapture,
        Self::LockLayer,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::ConsoleCurtained => "I-1",
            Self::PhysicalInputDetached => "I-2",
            Self::VirtualOutputBound => "I-3",
            Self::NoPhysicalAudio => "I-4",
            Self::RemoteIdentityBound => "I-5",
            Self::NoHostCapture => "I-6",
            Self::LockLayer => "I-7",
        }
    }

    /// I-7 não vale em LOCAL_LOCKED: lá um desbloqueio é retomada legítima, não violação.
    pub const fn applies_in(self, state: HandoffState) -> bool {
        use HandoffState::*;
        match self {
            Self::ConsoleCurtained | Self::PhysicalInputDetached => {
                matches!(
                    state,
                    PrivateRemoteActive | PrivateDisconnected | FailClosed
                )
            }
            Self::VirtualOutputBound => matches!(state, PrivateRemoteActive | SharedAssistance),
            Self::NoPhysicalAudio => matches!(state, PrivateRemoteActive | PrivateDisconnected),
            Self::RemoteIdentityBound => matches!(
                state,
                PrepareHandoff | PrivateRemoteActive | PrivateDisconnected | SharedAssistance
            ),
            Self::NoHostCapture => true,
            Self::LockLayer => matches!(state, PrivateDisconnected | FailClosed),
        }
    }

    /// Invariantes que dependem de uma ação assíncrona recém-emitida (bloqueio, roteamento de áudio)
    /// e por isso toleram uma janela curta após a transição.
    pub const fn needs_grace(self) -> bool {
        matches!(self, Self::NoPhysicalAudio | Self::LockLayer)
    }
}

/// Observação tri-estado: "não sei" é diferente de "não há".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Obs<T> {
    #[default]
    Unknown,
    Known(T),
}

impl<T> Obs<T> {
    pub fn known(&self) -> Option<&T> {
        match self {
            Self::Unknown => None,
            Self::Known(v) => Some(v),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeatActive {
    pub session_id: String,
    pub class: String,
}

/// Tudo o que o monitor observou num ciclo, de logind, compositor, backend e session-agent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observations {
    pub seat0_active: Obs<Option<SeatActive>>,
    pub target_active: Obs<bool>,
    pub target_locked: Obs<bool>,
    pub compositor_outputs_enabled: Obs<bool>,
    pub compositor_input_attached: Obs<bool>,
    pub stream_session: Obs<Option<String>>,
    pub transports: Obs<u32>,
    pub remote_uid: Obs<Option<u32>>,
    pub physical_audio_running: Obs<bool>,
    pub host_capture_active: Obs<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Holds,
    Violated(ReasonCode),
    Unknown,
}

fn bool_verdict(obs: &Obs<bool>, expected: bool, reason: ReasonCode) -> Verdict {
    match obs.known() {
        None => Verdict::Unknown,
        Some(v) if *v == expected => Verdict::Holds,
        Some(_) => Verdict::Violated(reason),
    }
}

pub fn evaluate(
    invariant: InvariantId,
    mechanism: Option<CurtainMechanism>,
    target: &TargetSession,
    obs: &Observations,
) -> Verdict {
    match invariant {
        InvariantId::ConsoleCurtained => match mechanism {
            // Qualquer sessão ativa no seat0 que não seja a alvo esconde a alvo, inclusive a de outro usuário;
            // exigir greeter faria um login local legítimo derrubar a sessão remota (DoS).
            Some(CurtainMechanism::SeatSwitch) => match obs.seat0_active.known() {
                None => Verdict::Unknown,
                Some(None) => Verdict::Holds,
                Some(Some(active)) if active.session_id == target.session_id => {
                    Verdict::Violated(ReasonCode::PrivPhysicalOutputActive)
                }
                Some(Some(_)) => Verdict::Holds,
            },
            Some(CurtainMechanism::CompositorOutputs) => bool_verdict(
                &obs.compositor_outputs_enabled,
                false,
                ReasonCode::PrivPhysicalOutputActive,
            ),
            None => Verdict::Unknown,
        },
        InvariantId::PhysicalInputDetached => match mechanism {
            // O logind revoga evdev/DRM de sessões inativas; a sessão alvo inativa basta.
            Some(CurtainMechanism::SeatSwitch) => {
                bool_verdict(&obs.target_active, false, ReasonCode::PrivCurtainFailed)
            }
            Some(CurtainMechanism::CompositorOutputs) => bool_verdict(
                &obs.compositor_input_attached,
                false,
                ReasonCode::PrivCurtainFailed,
            ),
            None => Verdict::Unknown,
        },
        InvariantId::VirtualOutputBound => match obs.stream_session.known() {
            None => Verdict::Unknown,
            Some(Some(id)) if *id == target.session_id => Verdict::Holds,
            Some(_) => Verdict::Violated(ReasonCode::PrivVirtualOutputMismatch),
        },
        InvariantId::NoPhysicalAudio => bool_verdict(
            &obs.physical_audio_running,
            false,
            ReasonCode::PrivPhysicalAudioActive,
        ),
        InvariantId::RemoteIdentityBound => {
            match (obs.transports.known(), obs.remote_uid.known()) {
                (None, _) => Verdict::Unknown,
                (Some(n), _) if *n > 1 => Verdict::Violated(ReasonCode::SessRemoteAlreadyActive),
                (Some(_), Some(Some(uid))) if *uid != target.uid => {
                    Verdict::Violated(ReasonCode::SessIdentityMismatch)
                }
                (Some(_), _) => Verdict::Holds,
            }
        }
        // O produto não tem caminho de captura do microfone/câmera do host; ausência de dado não é risco.
        InvariantId::NoHostCapture => match obs.host_capture_active.known() {
            Some(true) => Verdict::Violated(ReasonCode::PrivHostCaptureActive),
            _ => Verdict::Holds,
        },
        InvariantId::LockLayer => {
            bool_verdict(&obs.target_locked, true, ReasonCode::PrivLockLayerMissing)
        }
    }
}

/// Invariantes aplicáveis ao estado que não estão garantidos (violados ou desconhecidos).
pub fn check_state(
    state: HandoffState,
    mechanism: Option<CurtainMechanism>,
    target: &TargetSession,
    obs: &Observations,
) -> Vec<(InvariantId, Verdict)> {
    InvariantId::ALL
        .into_iter()
        .filter(|inv| inv.applies_in(state))
        .map(|inv| (inv, evaluate(inv, mechanism, target, obs)))
        .filter(|(_, verdict)| *verdict != Verdict::Holds)
        .collect()
}

/// Condição de saída de PREPARE_HANDOFF (transição 4): cortina, input, áudio e identidade confirmados;
/// com transporte presente também o vínculo do stream, sem ele o bloqueio da sessão.
pub fn handoff_ready(
    mechanism: Option<CurtainMechanism>,
    target: &TargetSession,
    obs: &Observations,
    transport_present: bool,
) -> Result<(), Vec<(InvariantId, Verdict)>> {
    let mut required = vec![
        InvariantId::ConsoleCurtained,
        InvariantId::PhysicalInputDetached,
        InvariantId::NoPhysicalAudio,
        InvariantId::RemoteIdentityBound,
        InvariantId::NoHostCapture,
    ];
    required.push(if transport_present {
        InvariantId::VirtualOutputBound
    } else {
        InvariantId::LockLayer
    });
    let pending: Vec<_> = required
        .into_iter()
        .map(|inv| (inv, evaluate(inv, mechanism, target, obs)))
        .filter(|(_, v)| *v != Verdict::Holds)
        .collect();
    if pending.is_empty() {
        Ok(())
    } else {
        Err(pending)
    }
}

/// Condição da transição 14: sem transporte, console sem a sessão alvo e camada de bloqueio ativa.
pub fn fail_closed_verified(
    mechanism: Option<CurtainMechanism>,
    target: &TargetSession,
    obs: &Observations,
) -> bool {
    let no_transport = matches!(obs.transports.known(), Some(0));
    let locked = evaluate(InvariantId::LockLayer, mechanism, target, obs) == Verdict::Holds;
    // Sem mecanismo declarado só a camada de bloqueio é verificável; ela basta para encerrar o fail-closed.
    let curtained = mechanism.is_none()
        || evaluate(InvariantId::ConsoleCurtained, mechanism, target, obs) == Verdict::Holds
        || obs.target_active.known() == Some(&true) && locked;
    no_transport && locked && curtained
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> TargetSession {
        TargetSession {
            uid: 1000,
            session_id: "2".into(),
        }
    }

    fn private_ok() -> Observations {
        Observations {
            seat0_active: Obs::Known(Some(SeatActive {
                session_id: "c1".into(),
                class: "greeter".into(),
            })),
            target_active: Obs::Known(false),
            target_locked: Obs::Known(false),
            compositor_outputs_enabled: Obs::Unknown,
            compositor_input_attached: Obs::Unknown,
            stream_session: Obs::Known(Some("2".into())),
            transports: Obs::Known(1),
            remote_uid: Obs::Known(Some(1000)),
            physical_audio_running: Obs::Known(false),
            host_capture_active: Obs::Known(false),
        }
    }

    const SEAT: Option<CurtainMechanism> = Some(CurtainMechanism::SeatSwitch);

    #[test]
    fn healthy_private_session_has_no_findings() {
        assert!(
            check_state(
                HandoffState::PrivateRemoteActive,
                SEAT,
                &target(),
                &private_ok()
            )
            .is_empty()
        );
        assert!(handoff_ready(SEAT, &target(), &private_ok(), true).is_ok());
    }

    #[test]
    fn target_on_console_is_a_violation() {
        let mut obs = private_ok();
        obs.seat0_active = Obs::Known(Some(SeatActive {
            session_id: "2".into(),
            class: "user".into(),
        }));
        obs.target_active = Obs::Known(true);
        let findings = check_state(HandoffState::PrivateRemoteActive, SEAT, &target(), &obs);
        assert!(findings.contains(&(
            InvariantId::ConsoleCurtained,
            Verdict::Violated(ReasonCode::PrivPhysicalOutputActive)
        )));
        assert!(findings.contains(&(
            InvariantId::PhysicalInputDetached,
            Verdict::Violated(ReasonCode::PrivCurtainFailed)
        )));
    }

    #[test]
    fn another_local_login_does_not_break_curtain() {
        let mut obs = private_ok();
        obs.seat0_active = Obs::Known(Some(SeatActive {
            session_id: "9".into(),
            class: "user".into(),
        }));
        assert_eq!(
            evaluate(InvariantId::ConsoleCurtained, SEAT, &target(), &obs),
            Verdict::Holds
        );
    }

    #[test]
    fn unknown_observations_block_handoff() {
        let mut obs = private_ok();
        obs.physical_audio_running = Obs::Unknown;
        let pending = handoff_ready(SEAT, &target(), &obs, true).unwrap_err();
        assert_eq!(
            pending,
            vec![(InvariantId::NoPhysicalAudio, Verdict::Unknown)]
        );
        assert!(handoff_ready(None, &target(), &private_ok(), true).is_err());
    }

    #[test]
    fn disconnected_handoff_requires_lock_instead_of_stream() {
        let mut obs = private_ok();
        obs.transports = Obs::Known(0);
        obs.stream_session = Obs::Known(None);
        assert!(handoff_ready(SEAT, &target(), &obs, false).is_err());
        obs.target_locked = Obs::Known(true);
        assert!(handoff_ready(SEAT, &target(), &obs, false).is_ok());
    }

    #[test]
    fn second_transport_or_foreign_uid_violates_identity() {
        let mut obs = private_ok();
        obs.transports = Obs::Known(2);
        assert_eq!(
            evaluate(InvariantId::RemoteIdentityBound, SEAT, &target(), &obs),
            Verdict::Violated(ReasonCode::SessRemoteAlreadyActive)
        );
        let mut obs = private_ok();
        obs.remote_uid = Obs::Known(Some(1001));
        assert_eq!(
            evaluate(InvariantId::RemoteIdentityBound, SEAT, &target(), &obs),
            Verdict::Violated(ReasonCode::SessIdentityMismatch)
        );
    }

    #[test]
    fn shared_assistance_does_not_require_curtain() {
        let mut obs = private_ok();
        obs.seat0_active = Obs::Known(Some(SeatActive {
            session_id: "2".into(),
            class: "user".into(),
        }));
        obs.target_active = Obs::Known(true);
        assert!(check_state(HandoffState::SharedAssistance, SEAT, &target(), &obs).is_empty());
    }

    #[test]
    fn fail_closed_verification() {
        let mut obs = private_ok();
        assert!(!fail_closed_verified(SEAT, &target(), &obs));
        obs.transports = Obs::Known(0);
        obs.target_locked = Obs::Known(true);
        assert!(fail_closed_verified(SEAT, &target(), &obs));
    }
}
