use serde::{Deserialize, Serialize};

use crate::reason::ReasonCode;

pub const PHYSICAL_SEAT: &str = "seat0";

/// Retrato de uma sessão do systemd-logind; classe, tipo e estado ficam como texto porque o logind os amplia entre versões.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogindSession {
    pub id: String,
    pub uid: u32,
    pub user_name: String,
    pub seat: Option<String>,
    pub class: String,
    pub session_type: String,
    pub state: String,
    pub active: bool,
    pub locked_hint: bool,
    pub remote: bool,
    pub vt: Option<u32>,
    pub leader_pid: Option<u32>,
    /// `XDG_SESSION_DESKTOP` registrado no logind (ex.: "KDE", "gnome").
    #[serde(default)]
    pub desktop: Option<String>,
}

impl LogindSession {
    pub fn is_user_class(&self) -> bool {
        matches!(self.class.as_str(), "user" | "user-early" | "user-light")
    }

    pub fn is_greeter_or_lock(&self) -> bool {
        matches!(self.class.as_str(), "greeter" | "lock-screen")
    }

    pub fn is_graphical(&self) -> bool {
        matches!(self.session_type.as_str(), "wayland" | "x11" | "mir")
    }

    pub fn on_physical_seat(&self) -> bool {
        self.seat.as_deref() == Some(PHYSICAL_SEAT)
    }

    fn is_live(&self) -> bool {
        matches!(self.state.as_str(), "online" | "active")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TargetSession {
    pub uid: u32,
    pub session_id: String,
}

/// Seleção da sessão alvo. Nunca cria sessão nem cai para REMOTE_LOGIN.
pub fn select_target(
    uid: u32,
    sessions: &[LogindSession],
    pinned_session: Option<&str>,
) -> Result<TargetSession, ReasonCode> {
    let candidates: Vec<&LogindSession> = sessions
        .iter()
        .filter(|s| {
            s.uid == uid
                && s.is_user_class()
                && s.is_graphical()
                && s.on_physical_seat()
                && s.is_live()
        })
        .collect();
    let chosen = match (candidates.as_slice(), pinned_session) {
        ([], _) => return Err(ReasonCode::SessNoUserSession),
        (_, Some(pin)) => candidates
            .iter()
            .find(|s| s.id == pin)
            .copied()
            .ok_or(ReasonCode::SessNoUserSession)?,
        ([only], None) => *only,
        (_, None) => return Err(ReasonCode::SessMultipleSessions),
    };
    Ok(TargetSession {
        uid,
        session_id: chosen.id.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(id: &str, uid: u32, class: &str, kind: &str, seat: Option<&str>) -> LogindSession {
        LogindSession {
            id: id.into(),
            uid,
            user_name: format!("u{uid}"),
            seat: seat.map(Into::into),
            class: class.into(),
            session_type: kind.into(),
            state: "active".into(),
            active: true,
            locked_hint: false,
            remote: false,
            vt: Some(2),
            leader_pid: Some(100),
            desktop: Some("KDE".into()),
        }
    }

    #[test]
    fn picks_the_single_graphical_session_on_seat0() {
        let sessions = vec![
            session("2", 1000, "user", "wayland", Some("seat0")),
            session("3", 1000, "manager", "unspecified", None),
            session("c1", 42, "greeter", "wayland", Some("seat0")),
        ];
        let target = select_target(1000, &sessions, None).unwrap();
        assert_eq!(target.session_id, "2");
    }

    #[test]
    fn never_selects_other_users_session() {
        let sessions = vec![session("2", 1001, "user", "wayland", Some("seat0"))];
        assert_eq!(
            select_target(1000, &sessions, None),
            Err(ReasonCode::SessNoUserSession)
        );
    }

    #[test]
    fn ignores_tty_and_remote_seatless_sessions() {
        let sessions = vec![
            session("5", 1000, "user", "tty", Some("seat0")),
            session("6", 1000, "user", "wayland", None),
        ];
        assert_eq!(
            select_target(1000, &sessions, None),
            Err(ReasonCode::SessNoUserSession)
        );
    }

    #[test]
    fn ambiguity_requires_pin() {
        let sessions = vec![
            session("2", 1000, "user", "wayland", Some("seat0")),
            session("7", 1000, "user", "x11", Some("seat0")),
        ];
        assert_eq!(
            select_target(1000, &sessions, None),
            Err(ReasonCode::SessMultipleSessions)
        );
        assert_eq!(
            select_target(1000, &sessions, Some("7"))
                .unwrap()
                .session_id,
            "7"
        );
        assert_eq!(
            select_target(1000, &sessions, Some("9")),
            Err(ReasonCode::SessNoUserSession)
        );
    }

    #[test]
    fn closing_sessions_are_not_candidates() {
        let mut s = session("2", 1000, "user", "wayland", Some("seat0"));
        s.state = "closing".into();
        assert_eq!(
            select_target(1000, &[s], None),
            Err(ReasonCode::SessNoUserSession)
        );
    }
}
