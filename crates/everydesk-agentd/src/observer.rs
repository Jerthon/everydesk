use std::ffi::CString;
use std::fs;

use async_trait::async_trait;
use everydesk_broker::Observer;
use everydesk_core::invariant::SeatActive;
use everydesk_core::session::LogindSession;
use everydesk_core::unattended::{MinuteOfDay, Weekday};
use everydesk_probe::logind::Logind;
use nix::unistd::{Gid, Uid, User};

#[derive(Debug, Clone)]
pub struct SystemObserver {
    logind: Logind,
}

impl SystemObserver {
    pub fn new(logind: Logind) -> Self {
        Self { logind }
    }
}

pub fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "desconhecido".to_owned())
}

/// Consulta NSS (inclui SSSD/AD); nomes `DOMINIO\usuario` e UPN são resolvidos pelo próprio SSSD.
pub fn resolve_uid(user: &str) -> Option<u32> {
    User::from_name(user).ok().flatten().map(|u| u.uid.as_raw())
}

pub fn user_name(uid: u32) -> Option<String> {
    User::from_uid(Uid::from_raw(uid))
        .ok()
        .flatten()
        .map(|u| u.name)
}

pub fn user_gids(uid: u32) -> Vec<u32> {
    let Some(user) = User::from_uid(Uid::from_raw(uid)).ok().flatten() else {
        return Vec::new();
    };
    let Ok(name) = CString::new(user.name.clone()) else {
        return vec![user.gid.as_raw()];
    };
    nix::unistd::getgrouplist(&name, user.gid)
        .map(|groups| groups.into_iter().map(Gid::as_raw).collect())
        .unwrap_or_else(|_| vec![user.gid.as_raw()])
}

/// Hora local para janelas de acesso; sem fuso confiável cai para UTC em vez de falhar aberto.
pub fn local_time() -> (Weekday, MinuteOfDay) {
    let now = time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
    let weekday = Weekday::from_iso(now.weekday().number_from_monday()).unwrap_or(Weekday::Mon);
    let minute = MinuteOfDay::new(now.hour(), now.minute()).unwrap_or_else(|| {
        MinuteOfDay::new(0, 0).unwrap_or_else(|| unreachable!("00:00 é sempre válido"))
    });
    (weekday, minute)
}

#[async_trait]
impl Observer for SystemObserver {
    async fn sessions(&self) -> Result<Vec<LogindSession>, String> {
        self.logind.sessions().await.map_err(|e| e.to_string())
    }

    async fn seat0_active(&self) -> Result<Option<SeatActive>, String> {
        self.logind.seat0_active().await.map_err(|e| e.to_string())
    }

    fn resolve_uid(&self, user: &str) -> Option<u32> {
        resolve_uid(user)
    }

    fn user_gids(&self, uid: u32) -> Vec<u32> {
        user_gids(uid)
    }

    fn local_time(&self) -> (Weekday, MinuteOfDay) {
        local_time()
    }

    fn boot_id(&self) -> String {
        boot_id()
    }

    fn physical_outputs_enabled(&self) -> Option<bool> {
        let (_, connectors) = everydesk_probe::sysinfo::scan_drm(std::path::Path::new("/"));
        physical_outputs_enabled(&connectors)
    }
}

/// DPMS desligado mantém o conector acionado (ADR-015), então só "disabled" conta como saída fora;
/// conector sem o atributo deixa a observação desconhecida em vez de presumir.
pub fn physical_outputs_enabled(
    connectors: &[everydesk_probe::sysinfo::DrmConnector],
) -> Option<bool> {
    let mut all_known = true;
    for connector in connectors {
        match connector.enabled {
            Some(true) => return Some(true),
            Some(false) => {}
            None => all_known = false,
        }
    }
    all_known.then_some(false)
}

#[cfg(test)]
mod tests {
    use everydesk_probe::sysinfo::DrmConnector;

    use super::*;

    fn connector(enabled: Option<bool>) -> DrmConnector {
        DrmConnector {
            name: "card1-HDMI-A-1".into(),
            card: "card1".into(),
            connected: true,
            enabled,
        }
    }

    #[test]
    fn any_enabled_connector_counts_and_missing_data_is_unknown() {
        assert_eq!(physical_outputs_enabled(&[]), Some(false));
        assert_eq!(
            physical_outputs_enabled(&[connector(Some(false)), connector(Some(true))]),
            Some(true)
        );
        assert_eq!(
            physical_outputs_enabled(&[connector(Some(false))]),
            Some(false)
        );
        assert_eq!(physical_outputs_enabled(&[connector(None)]), None);
    }
}
