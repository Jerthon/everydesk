use std::fs;
use std::io::Read;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::parse;

pub const SCHEMA: u32 = 1;

const SHOW_PROPERTIES: [&str; 15] = [
    "Id",
    "User",
    "Seat",
    "VTNr",
    "Type",
    "Class",
    "State",
    "Active",
    "LockedHint",
    "Leader",
    "Timestamp",
    "TimestampMonotonic",
    "Scope",
    "Remote",
    "Service",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Snapshot {
    pub schema: u32,
    pub taken_at_unix_ms: u64,
    pub boot_id: String,
    pub uid: u32,
    pub target: Option<SessionInfo>,
    pub target_error: Option<String>,
    pub uid_sessions: Vec<SessionInfo>,
    pub processes: Vec<ProcessInfo>,
    pub drm_connectors: Vec<DrmConnector>,
    pub canary: Option<CanaryState>,
    pub canary_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SessionInfo {
    pub id: String,
    pub uid: u32,
    pub seat: Option<String>,
    pub vt: Option<u32>,
    #[serde(rename = "type")]
    pub session_type: String,
    pub class: String,
    pub state: String,
    pub active: bool,
    pub locked_hint: bool,
    pub leader: Option<u32>,
    pub timestamp: Option<String>,
    pub timestamp_monotonic_us: Option<u64>,
    pub scope: Option<String>,
    pub remote: Option<bool>,
    pub service: Option<String>,
}

impl SessionInfo {
    // Sem a propriedade Scope (systemd antigo) o logind usa este nome por convenção.
    pub fn scope_name(&self) -> String {
        self.scope
            .clone()
            .unwrap_or_else(|| format!("session-{}.scope", self.id))
    }

    pub fn is_graphical(&self) -> bool {
        matches!(self.session_type.as_str(), "wayland" | "x11" | "mir")
    }
}

// Só o comm, nunca a linha de comando: argumentos podem carregar caminhos e
// dados do usuário que a evidência não precisa (minimização, LGPD).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    pub starttime_ticks: u64,
    pub cgroup: String,
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DrmConnector {
    pub name: String,
    pub status: String,
    pub enabled: Option<String>,
    pub dpms: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CanaryState {
    pub pid: u32,
    pub starttime_ticks: u64,
    pub uptime_ms: u64,
    pub counter: u64,
    pub doc_sha256: String,
}

#[derive(Debug)]
pub struct Options {
    pub uid: u32,
    pub session: Option<String>,
    pub canary_socket: PathBuf,
}

pub fn take(opts: &Options) -> Result<Snapshot> {
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .context("lendo boot_id")?
        .trim()
        .to_string();
    // `-o json` mudaria só o formato do journal; a listagem em JSON é `--json`.
    let listed = parse::list_sessions(&loginctl(&["list-sessions", "--json=short"])?)?;
    let mut uid_sessions = Vec::new();
    for listed in listed.iter().filter(|s| s.uid == opts.uid) {
        match show_session(&listed.session) {
            Ok(info) => uid_sessions.push(info),
            // A sessão pode ter terminado entre a listagem e a consulta.
            Err(err) => eprintln!("aviso: sessão {} ignorada: {err:#}", listed.session),
        }
    }

    let (target, target_error) = match &opts.session {
        Some(id) => match show_session(id) {
            Ok(info) => (Some(info), None),
            Err(err) => (None, Some(format!("{err:#}"))),
        },
        None => match select_target(&uid_sessions) {
            Ok(info) => (Some(info.clone()), None),
            Err(msg) => (None, Some(msg)),
        },
    };
    let scope = target.as_ref().map(SessionInfo::scope_name);
    let processes = collect_processes(opts.uid, scope.as_deref())?;
    let drm_connectors = collect_drm();
    let (canary, canary_error) = match query_canary(&opts.canary_socket) {
        Ok(state) => (Some(state), None),
        Err(err) => (None, Some(format!("{err:#}"))),
    };

    Ok(Snapshot {
        schema: SCHEMA,
        taken_at_unix_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or_default(),
        boot_id,
        uid: opts.uid,
        target,
        target_error,
        uid_sessions,
        processes,
        drm_connectors,
        canary,
        canary_error,
    })
}

// Mesmo critério do broker, para que a sonda observe a sessão que o
// produto escolheria e não uma qualquer do usuário.
pub fn select_target(sessions: &[SessionInfo]) -> Result<&SessionInfo, String> {
    let candidates: Vec<&SessionInfo> = sessions
        .iter()
        .filter(|s| {
            s.class == "user"
                && matches!(s.session_type.as_str(), "wayland" | "x11")
                && s.seat.as_deref() == Some("seat0")
                && matches!(s.state.as_str(), "active" | "online")
        })
        .collect();
    match candidates.as_slice() {
        [one] => Ok(one),
        [] => Err(
            "nenhuma sessão gráfica do UID no seat0; informe --session".into(),
        ),
        many => {
            let ids: Vec<&str> = many.iter().map(|s| s.id.as_str()).collect();
            Err(format!(
                "{} sessões candidatas ({}); informe --session",
                many.len(),
                ids.join(", ")
            ))
        }
    }
}

fn loginctl(args: &[&str]) -> Result<String> {
    let output = Command::new("loginctl")
        .arg("--no-pager")
        .args(args)
        .output()
        .context("executando loginctl")?;
    if !output.status.success() {
        bail!(
            "loginctl {} falhou: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    String::from_utf8(output.stdout).context("saída do loginctl não é UTF-8")
}

fn show_session(id: &str) -> Result<SessionInfo> {
    parse::validate_session_id(id)?;
    let mut args = vec!["show-session"];
    for property in SHOW_PROPERTIES {
        args.extend(["-p", property]);
    }
    args.extend(["--", id]);
    parse::show_session(&loginctl(&args)?)
}

fn collect_processes(uid: u32, scope: Option<&str>) -> Result<Vec<ProcessInfo>> {
    let marker = scope.map(|s| format!("/{s}"));
    let mut processes = Vec::new();
    for entry in fs::read_dir("/proc").context("listando /proc")?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if let Some(info) = read_process(pid, uid, marker.as_deref()) {
            processes.push(info);
        }
    }
    processes.sort_by_key(|p| p.pid);
    Ok(processes)
}

// Processos terminam a qualquer momento durante a varredura; leitura que falha
// significa processo que já não existe, não erro da sonda.
fn read_process(pid: u32, uid: u32, scope_marker: Option<&str>) -> Option<ProcessInfo> {
    let base = Path::new("/proc").join(pid.to_string());
    let proc_uid = parse::proc_status_uid(&fs::read_to_string(base.join("status")).ok()?)?;
    let cgroup = parse::cgroup_path(&fs::read_to_string(base.join("cgroup")).ok()?)?;
    // O líder da sessão (ex.: gdm-session-worker) roda como root dentro do
    // scope; filtrar só por UID o deixaria de fora.
    let in_scope = scope_marker.is_some_and(|m| in_cgroup(&cgroup, m));
    if proc_uid != uid && !in_scope {
        return None;
    }
    let stat = parse::proc_stat(&fs::read_to_string(base.join("stat")).ok()?)?;
    Some(ProcessInfo {
        pid,
        uid: proc_uid,
        comm: stat.comm,
        starttime_ticks: stat.starttime_ticks,
        scope: parse::unit_of(&cgroup),
        cgroup,
    })
}

pub fn in_cgroup(cgroup: &str, marker: &str) -> bool {
    cgroup.ends_with(marker) || cgroup.contains(&format!("{marker}/"))
}

fn collect_drm() -> Vec<DrmConnector> {
    // Host sem DRM (VM sem GPU) não é erro: só não há conectores a registrar.
    let Ok(dir) = fs::read_dir("/sys/class/drm") else {
        return Vec::new();
    };
    let mut connectors: Vec<DrmConnector> = dir
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !parse::is_connector_name(&name) {
                return None;
            }
            let read = |file: &str| {
                fs::read_to_string(entry.path().join(file))
                    .ok()
                    .map(|v| v.trim().to_string())
            };
            Some(DrmConnector {
                status: read("status")?,
                enabled: read("enabled"),
                dpms: read("dpms"),
                name,
            })
        })
        .collect();
    connectors.sort_by(|a, b| a.name.cmp(&b.name));
    connectors
}

fn query_canary(path: &Path) -> Result<CanaryState> {
    let stream =
        UnixStream::connect(path).with_context(|| format!("conectando a {}", path.display()))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut text = String::new();
    // Limite de leitura: o socket pertence ao usuário de teste, não à sonda.
    stream
        .take(64 * 1024)
        .read_to_string(&mut text)
        .context("lendo resposta do canário")?;
    parse::canary_state(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(
        id: &str,
        session_type: &str,
        class: &str,
        seat: Option<&str>,
        state: &str,
    ) -> SessionInfo {
        let mut info =
            parse::show_session(include_str!("../fixtures/show-session-wayland.txt")).unwrap();
        info.id = id.to_string();
        info.session_type = session_type.to_string();
        info.class = class.to_string();
        info.seat = seat.map(str::to_string);
        info.state = state.to_string();
        info
    }

    #[test]
    fn seleciona_unica_sessao_grafica_no_seat0() {
        let sessions = vec![
            session("3", "wayland", "user", Some("seat0"), "active"),
            session("4", "unspecified", "manager", None, "active"),
            session("7", "tty", "user", None, "online"),
        ];
        assert_eq!(select_target(&sessions).unwrap().id, "3");
    }

    #[test]
    fn recusa_zero_ou_varias_candidatas() {
        assert!(select_target(&[session("7", "tty", "user", None, "online")]).is_err());
        assert!(
            select_target(&[session("3", "wayland", "user", Some("seat0"), "closing")]).is_err()
        );
        let duas = vec![
            session("3", "wayland", "user", Some("seat0"), "active"),
            session("9", "x11", "user", Some("seat0"), "online"),
        ];
        let err = select_target(&duas).unwrap_err();
        assert!(err.contains("3, 9"), "{err}");
    }

    #[test]
    fn pertinencia_ao_scope() {
        let marker = "/session-3.scope";
        assert!(in_cgroup(
            "/user.slice/user-1001.slice/session-3.scope",
            marker
        ));
        assert!(in_cgroup(
            "/user.slice/user-1001.slice/session-3.scope/sub",
            marker
        ));
        assert!(!in_cgroup(
            "/user.slice/user-1001.slice/session-33.scope",
            marker
        ));
    }

    #[test]
    fn snapshot_serializa_ida_e_volta() {
        let snap: Snapshot =
            serde_json::from_str(include_str!("../fixtures/snapshot-antes.json")).unwrap();
        let text = serde_json::to_string(&snap).unwrap();
        assert_eq!(serde_json::from_str::<Snapshot>(&text).unwrap(), snap);
        assert_eq!(
            snap.target.as_ref().unwrap().scope_name(),
            "session-3.scope"
        );
    }
}
