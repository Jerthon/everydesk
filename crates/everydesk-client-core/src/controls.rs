//! Controles de sessão (T-503): somente visualização, bloqueio de categorias de input,
//! expiração, inatividade e bloqueio do host ao desconectar. Ficam na camada de sessão, acima do
//! motor: valem para qualquer motor e para qualquer chamador (CLI, FFI).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use everydesk_core::ReasonCode;
use everydesk_core::policy::{PolicyDocument, PolicyProfile};
use everydesk_rdp::{InputEvent, Scancode};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::time::Instant;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputBlock {
    #[serde(default)]
    pub keyboard: bool,
    #[serde(default)]
    pub pointer: bool,
    /// Ctrl+Alt+Del e a tecla Windows/Super, inclusive pela barra de teclas especiais.
    #[serde(default)]
    pub special_keys: bool,
}

/// Política da sessão: da política do cliente e do acesso concedido (grant), sempre a mais restrita.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionControls {
    /// Acesso sem escopo `control`: nada de teclado ou mouse chega ao host.
    #[serde(default)]
    pub view_only: bool,
    #[serde(default)]
    pub block: InputBlock,
    /// Fim absoluto do acesso (`valid_until` do grant), em segundos Unix.
    #[serde(default)]
    pub expires_at_unix: Option<i64>,
    /// Duração máxima contada a partir da conexão.
    #[serde(default)]
    pub max_minutes: Option<u32>,
    /// Sem input local por este tempo, a sessão é encerrada.
    #[serde(default)]
    pub idle_minutes: Option<u32>,
    /// Antecedência do aviso de expiração.
    #[serde(default = "default_warning_secs")]
    pub warning_secs: u32,
    /// Antes de desconectar por pedido local, expiração ou inatividade, bloqueia a sessão remota
    /// (Win+L/Super+L): hosts sem agente EveryDesk não trancam a tela sozinhos.
    #[serde(default)]
    pub lock_on_disconnect: bool,
}

fn default_warning_secs() -> u32 {
    300
}

impl Default for SessionControls {
    fn default() -> Self {
        Self {
            view_only: false,
            block: InputBlock::default(),
            expires_at_unix: None,
            max_minutes: None,
            idle_minutes: None,
            warning_secs: default_warning_secs(),
            lock_on_disconnect: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ControlsError {
    #[error("'{field}' fora do intervalo {min}..={max}")]
    OutOfRange {
        field: &'static str,
        min: u32,
        max: u32,
    },
}

fn check(field: &'static str, value: Option<u32>, min: u32, max: u32) -> Result<(), ControlsError> {
    match value {
        Some(value) if !(min..=max).contains(&value) => {
            Err(ControlsError::OutOfRange { field, min, max })
        }
        _ => Ok(()),
    }
}

fn min_option<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

impl SessionControls {
    /// O perfil corporativo tranca a sessão remota ao sair, como o agente faz nos hosts Linux.
    pub fn from_policy(policy: &PolicyDocument) -> Self {
        Self {
            idle_minutes: policy.idle_timeout_minutes,
            lock_on_disconnect: policy.profile == PolicyProfile::Corporate,
            ..Self::default()
        }
    }

    /// Combina duas fontes: nenhuma delas consegue afrouxar o que a outra exige.
    pub fn stricter(self, other: Self) -> Self {
        Self {
            view_only: self.view_only || other.view_only,
            block: InputBlock {
                keyboard: self.block.keyboard || other.block.keyboard,
                pointer: self.block.pointer || other.block.pointer,
                special_keys: self.block.special_keys || other.block.special_keys,
            },
            expires_at_unix: min_option(self.expires_at_unix, other.expires_at_unix),
            max_minutes: min_option(self.max_minutes, other.max_minutes),
            idle_minutes: min_option(self.idle_minutes, other.idle_minutes),
            warning_secs: self.warning_secs.max(other.warning_secs),
            lock_on_disconnect: self.lock_on_disconnect || other.lock_on_disconnect,
        }
    }

    /// Escopos do acesso concedido: sem `control`, somente visualização.
    pub fn with_scopes<S: AsRef<str>>(mut self, scopes: &[S]) -> Self {
        if !scopes.iter().any(|scope| scope.as_ref() == "control") {
            self.view_only = true;
        }
        self
    }

    pub fn validate(&self) -> Result<(), ControlsError> {
        check("idle_minutes", self.idle_minutes, 1, 1440)?;
        check("max_minutes", self.max_minutes, 1, 10_080)?;
        check("warning_secs", Some(self.warning_secs), 10, 3600)?;
        Ok(())
    }

    /// Prazo efetivo: o menor entre o fim absoluto e a duração máxima. `Some(ZERO)` = já expirou.
    pub(crate) fn remaining(&self, now_unix: i64) -> Option<Duration> {
        let absolute = self
            .expires_at_unix
            .map(|at| Duration::from_secs(u64::try_from(at.saturating_sub(now_unix)).unwrap_or(0)));
        let relative = self
            .max_minutes
            .map(|minutes| Duration::from_secs(u64::from(minutes) * 60));
        min_option(absolute, relative)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputCategory {
    Keyboard,
    Pointer,
    SpecialKeys,
}

impl InputCategory {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Keyboard => "teclado",
            Self::Pointer => "mouse",
            Self::SpecialKeys => "teclas especiais",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Keyboard => 0,
            Self::Pointer => 1,
            Self::SpecialKeys => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    Allow,
    /// `first`: primeiro bloqueio desta categoria na sessão; só ele vai para a auditoria, para um
    /// mouse em movimento não inundar o registro.
    Block {
        category: InputCategory,
        first: bool,
        view_only: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Deadline {
    ExpiryWarning,
    Expired,
    Idle,
}

const LEFT_WIN: Scancode = Scancode::new(0x5B, true);
const RIGHT_WIN: Scancode = Scancode::new(0x5C, true);
const KEY_L: Scancode = Scancode::new(0x26, false);
const CTRL: u8 = 0x1D;
const ALT: u8 = 0x38;
/// Delete e o Del do teclado numérico têm o mesmo código; ambos formam a SAS com Ctrl+Alt.
const DELETE: u8 = 0x53;

/// Sequência que tranca a sessão no Windows, no KDE e no GNOME.
pub(crate) fn lock_sequence() -> [InputEvent; 4] {
    let key = |scancode, pressed| InputEvent::Key { scancode, pressed };
    [
        key(LEFT_WIN, true),
        key(KEY_L, true),
        key(KEY_L, false),
        key(LEFT_WIN, false),
    ]
}

#[derive(Debug)]
struct GateState {
    controls: SessionControls,
    user_view_only: bool,
    /// Lado esquerdo e direito (estendido) separados: soltar um não solta o outro no host.
    ctrl: [bool; 2],
    alt: [bool; 2],
    blocked_once: [bool; 3],
    last_activity: Instant,
    expires_at: Option<Instant>,
    warned: bool,
}

/// Estado dos controles de uma conexão, compartilhado entre `Connection`, supervisor e vigia.
#[derive(Debug)]
pub struct SessionGate {
    state: Mutex<GateState>,
    closed: watch::Sender<bool>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl SessionGate {
    pub(crate) fn new(
        controls: SessionControls,
        now: Instant,
        remaining: Option<Duration>,
    ) -> Self {
        Self {
            state: Mutex::new(GateState {
                controls,
                user_view_only: false,
                ctrl: [false; 2],
                alt: [false; 2],
                blocked_once: [false; 3],
                last_activity: now,
                expires_at: remaining.map(|left| now + left),
                warned: false,
            }),
            closed: watch::Sender::new(false),
        }
    }

    pub fn controls(&self) -> SessionControls {
        lock(&self.state).controls
    }

    pub fn view_only(&self) -> bool {
        let state = lock(&self.state);
        state.controls.view_only || state.user_view_only
    }

    /// A pessoa pode ligar e desligar o próprio modo de visualização, mas não o imposto pela
    /// política. `Ok(true)` quando o estado efetivo mudou.
    pub(crate) fn set_user_view_only(&self, on: bool) -> Result<bool, ReasonCode> {
        let mut state = lock(&self.state);
        if state.controls.view_only {
            return if on {
                Ok(false)
            } else {
                Err(ReasonCode::ViewOnly)
            };
        }
        let changed = state.user_view_only != on;
        state.user_view_only = on;
        Ok(changed)
    }

    /// Tentativas bloqueadas também contam como presença: quem só observa não está ausente.
    pub(crate) fn admit(&self, event: &InputEvent, now: Instant) -> Admission {
        let mut state = lock(&self.state);
        state.last_activity = now;
        let category = match *event {
            // Soltar teclas presas nunca é bloqueado: é o que protege o host de input fantasma.
            InputEvent::ReleaseAll => return Admission::Allow,
            InputEvent::Key { scancode, pressed } => {
                let side = usize::from(scancode.extended);
                match scancode.code {
                    CTRL => state.ctrl[side] = pressed,
                    ALT => state.alt[side] = pressed,
                    _ => {}
                }
                let sas = scancode.code == DELETE
                    && state.ctrl.contains(&true)
                    && state.alt.contains(&true);
                if scancode == LEFT_WIN || scancode == RIGHT_WIN || sas {
                    InputCategory::SpecialKeys
                } else {
                    InputCategory::Keyboard
                }
            }
            InputEvent::Unicode { .. } => InputCategory::Keyboard,
            InputEvent::MouseMove { .. }
            | InputEvent::MouseButton { .. }
            | InputEvent::Wheel { .. } => InputCategory::Pointer,
        };
        let view_only = state.controls.view_only || state.user_view_only;
        let block = state.controls.block;
        let blocked = view_only
            || match category {
                InputCategory::Keyboard => block.keyboard,
                InputCategory::Pointer => block.pointer,
                InputCategory::SpecialKeys => block.special_keys || block.keyboard,
            };
        if !blocked {
            return Admission::Allow;
        }
        let first = !std::mem::replace(&mut state.blocked_once[category.index()], true);
        Admission::Block {
            category,
            first,
            view_only,
        }
    }

    /// Quem só observa não tranca a tela de quem está usando o host.
    pub(crate) fn lock_on_disconnect(&self) -> bool {
        let state = lock(&self.state);
        state.controls.lock_on_disconnect && !(state.controls.view_only || state.user_view_only)
    }

    pub(crate) fn expired(&self, now: Instant) -> bool {
        lock(&self.state).expires_at.is_some_and(|at| now >= at)
    }

    fn idle_limit(state: &GateState) -> Option<Instant> {
        state
            .controls
            .idle_minutes
            .map(|minutes| state.last_activity + Duration::from_secs(u64::from(minutes) * 60))
    }

    pub(crate) fn next_deadline(&self, now: Instant) -> Option<(Instant, Deadline)> {
        let state = lock(&self.state);
        let mut candidates = Vec::with_capacity(3);
        if let Some(at) = state.expires_at {
            if !state.warned && now < at {
                let warning = Duration::from_secs(u64::from(state.controls.warning_secs));
                let warn_at = at.checked_sub(warning).unwrap_or(now).max(now);
                candidates.push((warn_at, Deadline::ExpiryWarning));
            }
            candidates.push((at, Deadline::Expired));
        }
        if let Some(at) = Self::idle_limit(&state) {
            candidates.push((at, Deadline::Idle));
        }
        candidates.into_iter().min_by_key(|(at, _)| *at)
    }

    /// Segundos até expirar, para o texto do aviso.
    pub(crate) fn mark_warned(&self, now: Instant) -> Option<u64> {
        let mut state = lock(&self.state);
        state.warned = true;
        state
            .expires_at
            .map(|at| at.saturating_duration_since(now).as_secs())
    }

    pub(crate) fn idle_expired(&self, now: Instant) -> bool {
        Self::idle_limit(&lock(&self.state)).is_some_and(|at| now >= at)
    }

    pub(crate) fn mark_closed(&self) {
        self.closed.send_replace(true);
    }

    pub(crate) async fn wait_closed(&self) {
        let mut closed = self.closed.subscribe();
        let _ = closed.wait_for(|closed| *closed).await;
    }
}

/// Efeitos do vigia sobre a conexão; implementado em `connection.rs`.
pub(crate) trait ControlSink: Send + Sync {
    fn warn(&self, code: ReasonCode, message: String);
    /// Registra o motivo e pede o encerramento (com bloqueio do host, se configurado).
    fn end(&self, code: ReasonCode);
}

/// O `Instant` não anda com o sistema suspenso: o fim absoluto do acesso também é conferido no relógio
/// de parede, ao menos neste intervalo, para a suspensão não estender o acesso.
const WALL_CLOCK_CHECK: Duration = Duration::from_secs(30);

/// Dispara aviso de expiração, expiração e inatividade; termina com a conexão.
pub(crate) async fn watchdog(gate: Arc<SessionGate>, sink: Arc<dyn ControlSink>) {
    loop {
        let Some((at, deadline)) = gate.next_deadline(Instant::now()) else {
            gate.wait_closed().await;
            return;
        };
        let absolute_end = gate.controls().expires_at_unix;
        let wake = match absolute_end {
            Some(_) => at.min(Instant::now() + WALL_CLOCK_CHECK),
            None => at,
        };
        tokio::select! {
            () = tokio::time::sleep_until(wake) => {}
            () = gate.wait_closed() => return,
        }
        if absolute_end.is_some_and(|end| time::OffsetDateTime::now_utc().unix_timestamp() >= end) {
            sink.end(ReasonCode::SessionExpired);
            return;
        }
        let now = Instant::now();
        if now < at {
            continue;
        }
        match deadline {
            Deadline::ExpiryWarning => {
                if let Some(left) = gate.mark_warned(now) {
                    let minutes = left.div_ceil(60).max(1);
                    sink.warn(
                        ReasonCode::SessionExpiring,
                        format!("a sessão expira em {minutes} min"),
                    );
                }
            }
            Deadline::Expired if gate.expired(now) => {
                sink.end(ReasonCode::SessionExpired);
                return;
            }
            // Houve input depois do cálculo do prazo: recalcula.
            Deadline::Idle if !gate.idle_expired(now) => {}
            Deadline::Idle => {
                sink.end(ReasonCode::SessionIdle);
                return;
            }
            Deadline::Expired => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use everydesk_rdp::MouseButton;

    use super::*;

    fn key(code: u8, extended: bool, pressed: bool) -> InputEvent {
        InputEvent::Key {
            scancode: Scancode::new(code, extended),
            pressed,
        }
    }

    fn gate(controls: SessionControls) -> SessionGate {
        SessionGate::new(controls, Instant::now(), controls.remaining(0))
    }

    #[test]
    fn view_only_blocks_everything_but_release_all() {
        let gate = gate(SessionControls {
            view_only: true,
            ..SessionControls::default()
        });
        let now = Instant::now();
        assert_eq!(gate.admit(&InputEvent::ReleaseAll, now), Admission::Allow);
        assert!(matches!(
            gate.admit(&key(0x1E, false, true), now),
            Admission::Block {
                category: InputCategory::Keyboard,
                first: true,
                view_only: true
            }
        ));
        assert!(matches!(
            gate.admit(&key(0x1E, false, false), now),
            Admission::Block { first: false, .. }
        ));
        assert!(matches!(
            gate.admit(&InputEvent::MouseMove { x: 1, y: 1 }, now),
            Admission::Block {
                category: InputCategory::Pointer,
                first: true,
                ..
            }
        ));
        assert!(!gate.lock_on_disconnect());
    }

    #[test]
    fn special_keys_are_detected_from_modifier_state() {
        let gate = gate(SessionControls {
            block: InputBlock {
                special_keys: true,
                ..InputBlock::default()
            },
            ..SessionControls::default()
        });
        let now = Instant::now();
        assert_eq!(gate.admit(&key(DELETE, true, true), now), Admission::Allow);
        assert_eq!(gate.admit(&key(DELETE, true, false), now), Admission::Allow);
        for event in InputEvent::ctrl_alt_del() {
            let admission = gate.admit(&event, now);
            if let InputEvent::Key { scancode, .. } = event
                && scancode.code == DELETE
            {
                assert!(matches!(
                    admission,
                    Admission::Block {
                        category: InputCategory::SpecialKeys,
                        ..
                    }
                ));
            } else {
                assert_eq!(admission, Admission::Allow);
            }
        }
        assert!(matches!(
            gate.admit(&key(0x5B, true, true), now),
            Admission::Block {
                category: InputCategory::SpecialKeys,
                ..
            }
        ));
        assert_eq!(
            gate.admit(
                &InputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: true
                },
                now
            ),
            Admission::Allow
        );
    }

    /// Ctrl e Alt têm tecla dos dois lados: soltar uma deixa a outra segurada no host, e o Delete
    /// seguinte ainda forma a SAS.
    #[test]
    fn releasing_one_side_keeps_the_other_modifier_held() {
        for (held, other) in [(CTRL, ALT), (ALT, CTRL)] {
            let gate = gate(SessionControls {
                block: InputBlock {
                    special_keys: true,
                    ..InputBlock::default()
                },
                ..SessionControls::default()
            });
            let now = Instant::now();
            for event in [
                key(held, false, true),
                key(held, true, true),
                key(held, true, false),
                key(other, false, true),
            ] {
                assert_eq!(gate.admit(&event, now), Admission::Allow);
            }
            assert!(matches!(
                gate.admit(&key(DELETE, true, true), now),
                Admission::Block {
                    category: InputCategory::SpecialKeys,
                    ..
                }
            ));
        }
    }

    #[test]
    fn keyboard_block_includes_special_keys() {
        let gate = gate(SessionControls {
            block: InputBlock {
                keyboard: true,
                ..InputBlock::default()
            },
            ..SessionControls::default()
        });
        let now = Instant::now();
        assert!(matches!(
            gate.admit(&key(0x5C, true, true), now),
            Admission::Block {
                category: InputCategory::SpecialKeys,
                view_only: false,
                ..
            }
        ));
        assert_eq!(
            gate.admit(
                &InputEvent::Wheel {
                    vertical: true,
                    delta: 120
                },
                now
            ),
            Admission::Allow
        );
    }

    #[test]
    fn stricter_never_relaxes() {
        let policy = SessionControls {
            idle_minutes: Some(60),
            lock_on_disconnect: true,
            ..SessionControls::default()
        };
        let grant = SessionControls {
            view_only: true,
            idle_minutes: Some(120),
            max_minutes: Some(30),
            expires_at_unix: Some(1_000),
            warning_secs: 600,
            ..SessionControls::default()
        };
        let merged = policy.stricter(grant);
        assert!(merged.view_only && merged.lock_on_disconnect);
        assert_eq!(merged.idle_minutes, Some(60));
        assert_eq!(merged.max_minutes, Some(30));
        assert_eq!(merged.expires_at_unix, Some(1_000));
        assert_eq!(merged.warning_secs, 600);
        assert_eq!(merged, grant.stricter(policy));
    }

    #[test]
    fn scopes_and_policy_profiles() {
        assert!(SessionControls::default().with_scopes(&["view"]).view_only);
        assert!(
            !SessionControls::default()
                .with_scopes(&["view", "control"])
                .view_only
        );
        let corporate =
            SessionControls::from_policy(&PolicyDocument::defaults(PolicyProfile::Corporate));
        assert_eq!(corporate.idle_minutes, Some(60));
        assert!(corporate.lock_on_disconnect);
        let personal =
            SessionControls::from_policy(&PolicyDocument::defaults(PolicyProfile::Personal));
        assert_eq!(personal, SessionControls::default());
    }

    #[test]
    fn validation_and_remaining_time() {
        let mut controls = SessionControls {
            max_minutes: Some(0),
            ..SessionControls::default()
        };
        assert!(controls.validate().is_err());
        controls.max_minutes = Some(10);
        controls.expires_at_unix = Some(1_300);
        controls.validate().unwrap();
        assert_eq!(controls.remaining(1_000), Some(Duration::from_secs(300)));
        assert_eq!(controls.remaining(2_000), Some(Duration::ZERO));
        controls.expires_at_unix = None;
        assert_eq!(controls.remaining(0), Some(Duration::from_secs(600)));
    }

    #[test]
    fn user_cannot_disable_policy_view_only() {
        let forced = gate(SessionControls {
            view_only: true,
            ..SessionControls::default()
        });
        assert_eq!(forced.set_user_view_only(false), Err(ReasonCode::ViewOnly));
        let free = gate(SessionControls::default());
        assert_eq!(free.set_user_view_only(true), Ok(true));
        assert!(free.view_only());
        assert_eq!(free.set_user_view_only(true), Ok(false));
        assert_eq!(free.set_user_view_only(false), Ok(true));
    }

    #[derive(Default)]
    struct Recorder {
        calls: StdMutex<Vec<(ReasonCode, Instant)>>,
    }

    impl ControlSink for Recorder {
        fn warn(&self, code: ReasonCode, _message: String) {
            lock(&self.calls).push((code, Instant::now()));
        }

        fn end(&self, code: ReasonCode) {
            lock(&self.calls).push((code, Instant::now()));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn watchdog_warns_then_expires() {
        let start = Instant::now();
        let controls = SessionControls {
            max_minutes: Some(10),
            warning_secs: 120,
            ..SessionControls::default()
        };
        let gate = Arc::new(SessionGate::new(controls, start, controls.remaining(0)));
        let recorder = Arc::new(Recorder::default());
        watchdog(Arc::clone(&gate), recorder.clone()).await;
        let calls = lock(&recorder.calls).clone();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, ReasonCode::SessionExpiring);
        assert_eq!(calls[0].1 - start, Duration::from_secs(480));
        assert_eq!(calls[1].0, ReasonCode::SessionExpired);
        assert_eq!(calls[1].1 - start, Duration::from_secs(600));
    }

    /// O relógio monotônico parou com o sistema suspenso e ainda vê uma hora pela frente; pelo relógio
    /// de parede, o acesso já acabou.
    #[tokio::test(start_paused = true)]
    async fn suspension_does_not_extend_the_absolute_end() {
        let start = Instant::now();
        let controls = SessionControls {
            expires_at_unix: Some(time::OffsetDateTime::now_utc().unix_timestamp() - 1),
            ..SessionControls::default()
        };
        let gate = Arc::new(SessionGate::new(
            controls,
            start,
            Some(Duration::from_secs(3600)),
        ));
        let recorder = Arc::new(Recorder::default());
        watchdog(Arc::clone(&gate), recorder.clone()).await;
        assert_eq!(
            *lock(&recorder.calls),
            [(ReasonCode::SessionExpired, start + WALL_CLOCK_CHECK)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timer_moves_with_activity() {
        let start = Instant::now();
        let controls = SessionControls {
            idle_minutes: Some(5),
            ..SessionControls::default()
        };
        let gate = Arc::new(SessionGate::new(controls, start, None));
        let recorder = Arc::new(Recorder::default());
        let task = tokio::spawn(watchdog(Arc::clone(&gate), recorder.clone()));
        tokio::time::sleep(Duration::from_secs(240)).await;
        gate.admit(&InputEvent::MouseMove { x: 3, y: 4 }, Instant::now());
        task.await.unwrap();
        let calls = lock(&recorder.calls).clone();
        assert_eq!(
            calls,
            vec![(ReasonCode::SessionIdle, start + Duration::from_secs(540))]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn watchdog_stops_when_connection_closes() {
        let gate = Arc::new(SessionGate::new(
            SessionControls::default(),
            Instant::now(),
            None,
        ));
        let recorder = Arc::new(Recorder::default());
        let task = tokio::spawn(watchdog(Arc::clone(&gate), recorder.clone()));
        tokio::task::yield_now().await;
        gate.mark_closed();
        task.await.unwrap();
        assert!(lock(&recorder.calls).is_empty());
    }

    #[test]
    fn lock_sequence_presses_and_releases_win_l() {
        let sequence = lock_sequence();
        assert_eq!(
            sequence[0],
            InputEvent::Key {
                scancode: LEFT_WIN,
                pressed: true
            }
        );
        assert_eq!(
            sequence[3],
            InputEvent::Key {
                scancode: LEFT_WIN,
                pressed: false
            }
        );
    }
}
