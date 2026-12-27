//! Cliente mínimo do systemd-logind: sessões, seat0, bloqueio e inibidores.

use everydesk_core::invariant::SeatActive;
use everydesk_core::session::{LogindSession, PHYSICAL_SEAT};
use std::time::Duration;

use zbus::proxy;
use zbus::{Connection, OwnedFd, OwnedObjectPath};

/// Sem prazo, uma resposta que nunca chega (serviço travado ou leitura do barramento parada) prende quem
/// espera para sempre; no broker isso vira travamento até o watchdog do systemd matar o agente (visto em VM).
const METHOD_TIMEOUT: Duration = Duration::from_secs(10);

async fn system_bus() -> zbus::Result<Connection> {
    zbus::connection::Builder::system()
        .method_timeout(METHOD_TIMEOUT)
        .build()
        .await
}

#[proxy(
    interface = "org.freedesktop.login1.Manager",
    default_service = "org.freedesktop.login1",
    default_path = "/org/freedesktop/login1"
)]
pub trait Manager {
    fn list_sessions(&self) -> zbus::Result<Vec<(String, u32, String, String, OwnedObjectPath)>>;

    #[zbus(name = "GetSessionByPID")]
    fn get_session_by_pid(&self, pid: u32) -> zbus::Result<OwnedObjectPath>;

    fn get_session(&self, session_id: &str) -> zbus::Result<OwnedObjectPath>;

    fn lock_session(&self, session_id: &str) -> zbus::Result<()>;

    fn unlock_session(&self, session_id: &str) -> zbus::Result<()>;

    fn activate_session(&self, session_id: &str) -> zbus::Result<()>;

    fn inhibit(&self, what: &str, who: &str, why: &str, mode: &str) -> zbus::Result<OwnedFd>;

    #[zbus(property)]
    fn idle_action(&self) -> zbus::Result<String>;

    #[zbus(signal)]
    fn session_new(&self, session_id: String, object_path: OwnedObjectPath) -> zbus::Result<()>;

    #[zbus(signal)]
    fn session_removed(&self, session_id: String, object_path: OwnedObjectPath)
    -> zbus::Result<()>;
}

#[proxy(
    interface = "org.freedesktop.login1.Session",
    default_service = "org.freedesktop.login1"
)]
pub trait Session {
    #[zbus(property)]
    fn id(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn user(&self) -> zbus::Result<(u32, OwnedObjectPath)>;

    #[zbus(property)]
    fn name(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn seat(&self) -> zbus::Result<(String, OwnedObjectPath)>;

    #[zbus(property)]
    fn class(&self) -> zbus::Result<String>;

    #[zbus(property, name = "Type")]
    fn session_type(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn state(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn active(&self) -> zbus::Result<bool>;

    #[zbus(property)]
    fn locked_hint(&self) -> zbus::Result<bool>;

    #[zbus(property)]
    fn remote(&self) -> zbus::Result<bool>;

    #[zbus(property, name = "VTNr")]
    fn vtnr(&self) -> zbus::Result<u32>;

    #[zbus(property)]
    fn leader(&self) -> zbus::Result<u32>;

    #[zbus(property)]
    fn desktop(&self) -> zbus::Result<String>;
}

#[proxy(
    interface = "org.freedesktop.login1.Seat",
    default_service = "org.freedesktop.login1"
)]
pub trait Seat {
    #[zbus(property)]
    fn active_session(&self) -> zbus::Result<(String, OwnedObjectPath)>;
}

#[derive(Debug, Clone)]
pub struct Logind {
    conn: Connection,
}

impl Logind {
    pub async fn system() -> zbus::Result<Self> {
        Ok(Self {
            conn: system_bus().await?,
        })
    }

    pub fn from_connection(conn: Connection) -> Self {
        Self { conn }
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    async fn manager(&self) -> zbus::Result<ManagerProxy<'_>> {
        ManagerProxy::new(&self.conn).await
    }

    async fn session_proxy(&self, path: OwnedObjectPath) -> zbus::Result<SessionProxy<'_>> {
        SessionProxy::builder(&self.conn).path(path).build().await
    }

    async fn read_session(&self, path: OwnedObjectPath) -> zbus::Result<LogindSession> {
        let s = self.session_proxy(path).await?;
        let seat = s.seat().await.map(|(id, _)| id).unwrap_or_default();
        let vt = s.vtnr().await.unwrap_or(0);
        let leader = s.leader().await.unwrap_or(0);
        let desktop = s.desktop().await.unwrap_or_default();
        Ok(LogindSession {
            id: s.id().await?,
            uid: s.user().await?.0,
            user_name: s.name().await.unwrap_or_default(),
            seat: (!seat.is_empty()).then_some(seat),
            class: s.class().await.unwrap_or_default(),
            session_type: s.session_type().await.unwrap_or_default(),
            state: s.state().await.unwrap_or_default(),
            active: s.active().await.unwrap_or(false),
            locked_hint: s.locked_hint().await.unwrap_or(false),
            remote: s.remote().await.unwrap_or(false),
            vt: (vt > 0).then_some(vt),
            leader_pid: (leader > 0).then_some(leader),
            desktop: (!desktop.is_empty()).then_some(desktop),
        })
    }

    pub async fn sessions(&self) -> zbus::Result<Vec<LogindSession>> {
        let listed = self.manager().await?.list_sessions().await?;
        let mut sessions = Vec::with_capacity(listed.len());
        for (_, _, _, _, path) in listed {
            // Sessões podem sumir entre a listagem e a leitura; isso não é erro do agente.
            if let Ok(session) = self.read_session(path).await {
                sessions.push(session);
            }
        }
        Ok(sessions)
    }

    pub async fn session(&self, session_id: &str) -> zbus::Result<LogindSession> {
        let path = self.manager().await?.get_session(session_id).await?;
        self.read_session(path).await
    }

    /// Sessão ativa no seat físico; `None` quando o seat não tem sessão ativa.
    pub async fn seat0_active(&self) -> zbus::Result<Option<SeatActive>> {
        let seat = SeatProxy::builder(&self.conn)
            .path(format!("/org/freedesktop/login1/seat/{PHYSICAL_SEAT}"))
            .build()
            .await?;
        let (session_id, path) = seat.active_session().await?;
        if session_id.is_empty() {
            return Ok(None);
        }
        let class = self
            .session_proxy(path)
            .await?
            .class()
            .await
            .unwrap_or_default();
        Ok(Some(SeatActive { session_id, class }))
    }

    pub async fn lock_session(&self, session_id: &str) -> zbus::Result<()> {
        self.manager().await?.lock_session(session_id).await
    }

    /// Mesmo polkit do bloqueio (`org.freedesktop.login1.lock-sessions`).
    pub async fn unlock_session(&self, session_id: &str) -> zbus::Result<()> {
        self.manager().await?.unlock_session(session_id).await
    }

    /// Troca o seat para a sessão (polkit `org.freedesktop.login1.chvt`).
    pub async fn activate_session(&self, session_id: &str) -> zbus::Result<()> {
        self.manager().await?.activate_session(session_id).await
    }

    /// O inibidor vale enquanto o descritor existir; soltar o `OwnedFd` libera a suspensão.
    /// Conexão própria e descartável: a resposta traz um FD, e se ele não chegar (o SELinux descarta o FD em
    /// silêncio quando falta permissão) o zbus encerra a conexão inteira. Na conexão compartilhada isso
    /// cegaria o monitor de invariantes e levaria toda sessão privada ao fail-closed (visto em VM).
    pub async fn inhibit_sleep(&self, why: &str) -> zbus::Result<OwnedFd> {
        let conn = system_bus().await?;
        ManagerProxy::new(&conn)
            .await?
            .inhibit("sleep", "EveryDesk", why, "block")
            .await
    }

    pub async fn session_id_by_pid(&self, pid: u32) -> zbus::Result<String> {
        let path = self.manager().await?.get_session_by_pid(pid).await?;
        self.session_proxy(path).await?.id().await
    }

    pub async fn idle_action(&self) -> zbus::Result<String> {
        self.manager().await?.idle_action().await
    }
}
