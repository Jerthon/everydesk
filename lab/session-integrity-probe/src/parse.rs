use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::snapshot::{CanaryState, SessionInfo};

#[derive(Debug, Deserialize)]
pub struct ListedSession {
    pub session: String,
    pub uid: u32,
}

#[derive(Debug, PartialEq)]
pub struct ProcStat {
    pub comm: String,
    pub starttime_ticks: u64,
}

// Campos extras variam entre versões do systemd (leader/class/idle surgiram no
// 256); só sessão e UID são necessários aqui, o resto vem do show-session.
pub fn list_sessions(json: &str) -> Result<Vec<ListedSession>> {
    serde_json::from_str(json).context("saída de `loginctl list-sessions --json=short` inválida")
}

pub fn show_session(text: &str) -> Result<SessionInfo> {
    let props: HashMap<&str, &str> = text
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    let required = |key: &str| {
        props
            .get(key)
            .copied()
            .with_context(|| format!("propriedade {key} ausente em show-session"))
    };
    let optional = |key: &str| props.get(key).copied().filter(|v| !v.is_empty());
    Ok(SessionInfo {
        id: required("Id")?.to_string(),
        uid: required("User")?.parse().context("User não numérico")?,
        seat: optional("Seat").map(str::to_string),
        // VTNr=0 e Leader=0 são como o logind representa "nenhum".
        vt: optional("VTNr")
            .and_then(|v| v.parse().ok())
            .filter(|&v| v != 0),
        session_type: required("Type")?.to_string(),
        class: required("Class")?.to_string(),
        state: required("State")?.to_string(),
        active: yes_no(required("Active")?)?,
        locked_hint: optional("LockedHint")
            .map(yes_no)
            .transpose()?
            .unwrap_or(false),
        leader: optional("Leader")
            .and_then(|v| v.parse().ok())
            .filter(|&v| v != 0),
        timestamp: optional("Timestamp").map(str::to_string),
        timestamp_monotonic_us: optional("TimestampMonotonic").and_then(|v| v.parse().ok()),
        scope: optional("Scope").map(str::to_string),
        remote: optional("Remote").map(yes_no).transpose()?,
        service: optional("Service").map(str::to_string),
    })
}

fn yes_no(value: &str) -> Result<bool> {
    match value {
        "yes" => Ok(true),
        "no" => Ok(false),
        other => bail!("booleano inesperado do logind: {other:?}"),
    }
}

pub fn proc_status_uid(text: &str) -> Option<u32> {
    text.lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|real| real.parse().ok())
}

pub fn proc_stat(text: &str) -> Option<ProcStat> {
    // O comm pode conter espaços e ')' (ex.: "Web Content (x)"); só o último ')' delimita.
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close < open {
        return None;
    }
    let starttime_ticks = text[close + 1..].split_whitespace().nth(19)?.parse().ok()?;
    Some(ProcStat {
        comm: text[open + 1..close].to_string(),
        starttime_ticks,
    })
}

// Em hierarquia híbrida ou v1 pura não existe a linha "0::"; a hierarquia
// name=systemd carrega o mesmo caminho de unidade.
pub fn cgroup_path(text: &str) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    let v2 = lines.iter().find_map(|line| line.strip_prefix("0::"));
    let v1 = || {
        lines
            .iter()
            .find_map(|line| line.split_once(":name=systemd:").map(|(_, path)| path))
    };
    v2.or_else(v1).map(str::to_string)
}

pub fn unit_of(cgroup: &str) -> Option<String> {
    cgroup
        .rsplit('/')
        .find(|part| part.ends_with(".scope") || part.ends_with(".service"))
        .map(str::to_string)
}

pub fn is_connector_name(name: &str) -> bool {
    name.strip_prefix("card")
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(index, connector)| {
            !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit()) && !connector.is_empty()
        })
}

pub fn canary_state(text: &str) -> Result<CanaryState> {
    serde_json::from_str(text.trim()).context("resposta do canário de estado inválida")
}

// Impede que um ID vindo da linha de comando ou do loginctl vire opção do loginctl.
pub fn validate_session_id(id: &str) -> Result<()> {
    let valid = !id.is_empty()
        && !id.starts_with('-')
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !valid {
        bail!("ID de sessão inválido: {id:?}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lista_sessoes_do_systemd_atual_e_antigo() {
        let atual = list_sessions(include_str!("../fixtures/list-sessions-v259.json")).unwrap();
        assert_eq!(atual.len(), 3);
        assert_eq!(atual[0].session, "3");
        assert_eq!(atual[0].uid, 1001);
        assert_eq!(atual[2].session, "c1");

        let antigo = list_sessions(include_str!("../fixtures/list-sessions-v255.json")).unwrap();
        assert_eq!(antigo.len(), 1);
        assert_eq!(antigo[0].uid, 1001);
    }

    #[test]
    fn rejeita_tabela_em_vez_de_json() {
        // `-o json` do loginctl muda o formato do journal, não da listagem: vem tabela.
        assert!(list_sessions("SESSION  UID USER\n      3 1001 usuario-lab\n").is_err());
    }

    #[test]
    fn show_session_wayland() {
        let info = show_session(include_str!("../fixtures/show-session-wayland.txt")).unwrap();
        assert_eq!(info.id, "3");
        assert_eq!(info.uid, 1001);
        assert_eq!(info.seat.as_deref(), Some("seat0"));
        assert_eq!(info.vt, Some(2));
        assert_eq!(info.session_type, "wayland");
        assert_eq!(info.class, "user");
        assert_eq!(info.state, "active");
        assert!(info.active);
        assert!(!info.locked_hint);
        assert_eq!(info.leader, Some(2310));
        assert_eq!(info.timestamp_monotonic_us, Some(21_456_789));
        assert_eq!(info.scope.as_deref(), Some("session-3.scope"));
        assert_eq!(info.remote, Some(false));
        assert_eq!(info.service.as_deref(), Some("sddm"));
    }

    #[test]
    fn show_session_manager_sem_seat_nem_vt() {
        let info = show_session(include_str!("../fixtures/show-session-manager.txt")).unwrap();
        assert_eq!(info.seat, None);
        assert_eq!(info.vt, None);
        assert_eq!(info.scope, None);
        assert_eq!(info.class, "manager");
        assert!(info.locked_hint);
    }

    #[test]
    fn show_session_incompleto_falha() {
        assert!(show_session("Id=3\nUser=1001\n").is_err());
        let corrompido = include_str!("../fixtures/show-session-wayland.txt")
            .replace("Active=yes", "Active=talvez");
        assert!(show_session(&corrompido).is_err());
    }

    #[test]
    fn proc_status_usa_uid_real() {
        assert_eq!(
            proc_status_uid(include_str!("../fixtures/proc-status.txt")),
            Some(1001)
        );
        assert_eq!(proc_status_uid("Name:\tx\n"), None);
    }

    #[test]
    fn proc_stat_com_comm_cheio_de_parenteses() {
        let stat = proc_stat(include_str!("../fixtures/proc-stat-comm-parenteses.txt")).unwrap();
        assert_eq!(stat.comm, "(sd-pam)");
        assert_eq!(stat.starttime_ticks, 2_412_345);

        let tricky = "77 (a) b) R 1 77 77 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 999 0 0";
        assert_eq!(
            proc_stat(tricky),
            Some(ProcStat {
                comm: "a) b".into(),
                starttime_ticks: 999
            })
        );
        assert_eq!(proc_stat("4242 (curto) S 1"), None);
    }

    #[test]
    fn cgroup_v2_hibrido_e_v1() {
        let v2 = cgroup_path(include_str!("../fixtures/cgroup-v2.txt")).unwrap();
        assert_eq!(
            v2,
            "/user.slice/user-1001.slice/user@1001.service/session.slice/plasma-kwin_wayland.service"
        );
        assert_eq!(unit_of(&v2).as_deref(), Some("plasma-kwin_wayland.service"));

        let hibrido = cgroup_path(include_str!("../fixtures/cgroup-hibrido.txt")).unwrap();
        assert_eq!(hibrido, "/user.slice/user-1001.slice/session-3.scope");
        assert_eq!(unit_of(&hibrido).as_deref(), Some("session-3.scope"));

        let v1 = cgroup_path(include_str!("../fixtures/cgroup-v1.txt")).unwrap();
        assert_eq!(v1, "/user.slice/user-1001.slice/session-3.scope");
        assert_eq!(unit_of("/"), None);
    }

    #[test]
    fn nomes_de_conectores_drm() {
        assert!(is_connector_name("card1-HDMI-A-1"));
        assert!(is_connector_name("card0-DP-2"));
        assert!(!is_connector_name("card1"));
        assert!(!is_connector_name("renderD128"));
        assert!(!is_connector_name("cardX-DP-1"));
        assert!(!is_connector_name("version"));
    }

    #[test]
    fn resposta_do_canario() {
        let state = canary_state(include_str!("../fixtures/canario.json")).unwrap();
        assert_eq!(state.pid, 4321);
        assert_eq!(state.counter, 1234);
        assert!(canary_state("{\"pid\": 1}").is_err());
    }

    #[test]
    fn ids_de_sessao_validos_e_maliciosos() {
        for ok in ["3", "c1", "session_2", "42-a"] {
            assert!(validate_session_id(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-p", "--property=Name", "3 4", "3;id", "../3"] {
            assert!(validate_session_id(bad).is_err(), "{bad}");
        }
    }
}
