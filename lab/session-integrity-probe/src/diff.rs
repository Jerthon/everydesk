use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use serde::Serialize;

use crate::snapshot::{ProcessInfo, Snapshot, in_cgroup};

// Cinco ticks de 100 ms: com margem para escalonamento, o contador tem de ter andado.
const COUNTER_STALL_MS: u64 = 500;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Finding {
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct DiffReport {
    pub result: &'static str,
    pub failures: Vec<Finding>,
    pub warnings: Vec<Finding>,
    pub info: Vec<Finding>,
    pub protected_processes: usize,
    pub before_taken_at_unix_ms: u64,
    pub after_taken_at_unix_ms: u64,
}

impl DiffReport {
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }

    pub fn summary(&self) -> String {
        let mut text = format!(
            "RESULTADO: {} ({} falha(s), {} aviso(s)); processos protegidos verificados: {}\n",
            if self.passed() { "PASSOU" } else { "FALHOU" },
            self.failures.len(),
            self.warnings.len(),
            self.protected_processes
        );
        for (label, findings) in [
            ("FALHA", &self.failures),
            ("AVISO", &self.warnings),
            ("INFO", &self.info),
        ] {
            for f in findings {
                let _ = writeln!(text, "  [{label}] {}: {}", f.code, f.message);
            }
        }
        text
    }
}

#[derive(Default)]
struct Findings {
    failures: Vec<Finding>,
    warnings: Vec<Finding>,
    info: Vec<Finding>,
}

impl Findings {
    fn fail(&mut self, code: &'static str, message: String) {
        self.failures.push(Finding { code, message });
    }
    fn warn(&mut self, code: &'static str, message: String) {
        self.warnings.push(Finding { code, message });
    }
    fn note(&mut self, code: &'static str, message: String) {
        self.info.push(Finding { code, message });
    }
}

pub fn diff(before: &Snapshot, after: &Snapshot) -> DiffReport {
    let mut f = Findings::default();
    if before.boot_id != after.boot_id {
        f.fail(
            "BOOT_ALTERADO",
            "o host reiniciou entre os snapshots (boot_id diferente)".into(),
        );
    }
    if before.uid != after.uid {
        f.fail(
            "UID_ALTERADO",
            format!(
                "snapshots de UIDs diferentes: {} → {}",
                before.uid, after.uid
            ),
        );
    }
    check_target(before, after, &mut f);
    check_new_sessions(before, after, &mut f);
    let protected_processes = check_processes(before, after, &mut f);
    check_canary(before, after, &mut f);
    check_connectors(before, after, &mut f);

    DiffReport {
        result: if f.failures.is_empty() {
            "PASS"
        } else {
            "FAIL"
        },
        failures: f.failures,
        warnings: f.warnings,
        info: f.info,
        protected_processes,
        before_taken_at_unix_ms: before.taken_at_unix_ms,
        after_taken_at_unix_ms: after.taken_at_unix_ms,
    }
}

fn check_target(before: &Snapshot, after: &Snapshot, f: &mut Findings) {
    let (b, a) = match (&before.target, &after.target) {
        (Some(b), Some(a)) => (b, a),
        (None, _) => {
            let reason = before
                .target_error
                .as_deref()
                .unwrap_or("motivo não registrado");
            f.fail(
                "ALVO_AUSENTE",
                format!("snapshot inicial sem sessão alvo: {reason}"),
            );
            return;
        }
        (Some(b), None) => {
            let reason = after
                .target_error
                .as_deref()
                .unwrap_or("motivo não registrado");
            f.fail(
                "ALVO_AUSENTE",
                format!(
                    "sessão alvo {} não encontrada no snapshot final: {reason}",
                    b.id
                ),
            );
            return;
        }
    };
    if b.id != a.id {
        f.fail(
            "SESSAO_ALTERADA",
            format!("sessão alvo mudou: {} → {}", b.id, a.id),
        );
    }
    for (label, snap, target) in [("inicial", before, b), ("final", after, a)] {
        if target.uid != snap.uid {
            f.fail(
                "UID_ALTERADO",
                format!(
                    "sessão alvo {} pertence ao UID {} e não ao {} (snapshot {label})",
                    target.id, target.uid, snap.uid
                ),
            );
        }
    }
    // IDs do logind não se repetem no mesmo boot; líder ou carimbo diferente com
    // o mesmo ID indica snapshot adulterado ou sessão recriada.
    if b.id == a.id
        && (b.leader != a.leader || b.timestamp_monotonic_us != a.timestamp_monotonic_us)
    {
        f.fail(
            "SESSAO_RECRIADA",
            format!(
                "sessão {} com outro líder/carimbo: leader {:?} → {:?}, timestamp {:?} → {:?}",
                b.id, b.leader, a.leader, b.timestamp_monotonic_us, a.timestamp_monotonic_us
            ),
        );
    }
    // Active/LockedHint mudam legitimamente no handoff (troca de sessão no seat).
    if (b.state.as_str(), b.active, b.locked_hint) != (a.state.as_str(), a.active, a.locked_hint) {
        f.note(
            "ESTADO_SESSAO",
            format!(
                "State {} → {}, Active {} → {}, LockedHint {} → {}",
                b.state, a.state, b.active, a.active, b.locked_hint, a.locked_hint
            ),
        );
    }
}

fn check_new_sessions(before: &Snapshot, after: &Snapshot, f: &mut Findings) {
    let known: HashSet<&str> = before.uid_sessions.iter().map(|s| s.id.as_str()).collect();
    for s in after
        .uid_sessions
        .iter()
        .filter(|s| !known.contains(s.id.as_str()))
    {
        let description = format!(
            "sessão {} (type={}, class={}, seat={})",
            s.id,
            s.session_type,
            s.class,
            s.seat.as_deref().unwrap_or("-")
        );
        // Sessão tty (ex.: SSH da automação) não compete com a sessão gráfica.
        if s.is_graphical() {
            f.fail("NOVA_SESSAO_GRAFICA", format!("nova {description}"));
        } else {
            f.note("NOVA_SESSAO", format!("nova {description}"));
        }
    }
    let current: HashSet<&str> = after.uid_sessions.iter().map(|s| s.id.as_str()).collect();
    for s in before
        .uid_sessions
        .iter()
        .filter(|s| !current.contains(s.id.as_str()))
    {
        f.note(
            "SESSAO_ENCERRADA",
            format!("sessão {} (type={}) encerrada", s.id, s.session_type),
        );
    }
}

// Protegidos: tudo no scope da sessão (inclusive o líder como root) e os
// serviços do session.slice do usuário, onde o Plasma/GNOME com systemd roda
// compositor e shell. Apps em app.slice vêm e vão legitimamente.
fn is_protected(p: &ProcessInfo, uid: u32, scope_marker: Option<&str>) -> bool {
    let session_slice = format!("/user@{uid}.service/session.slice/");
    scope_marker.is_some_and(|m| in_cgroup(&p.cgroup, m))
        || (p.uid == uid && p.cgroup.contains(&session_slice))
}

fn check_processes(before: &Snapshot, after: &Snapshot, f: &mut Findings) -> usize {
    let marker = before
        .target
        .as_ref()
        .map(|t| format!("/{}", t.scope_name()));
    let protected: Vec<&ProcessInfo> = before
        .processes
        .iter()
        .filter(|p| is_protected(p, before.uid, marker.as_deref()))
        .collect();
    let current: HashMap<u32, &ProcessInfo> = after.processes.iter().map(|p| (p.pid, p)).collect();
    for p in &protected {
        let unit = p.scope.as_deref().unwrap_or(&p.cgroup);
        match current.get(&p.pid) {
            None => f.fail(
                "PROCESSO_SUMIU",
                format!("pid {} ({}) de {unit} não existe mais", p.pid, p.comm),
            ),
            // Mesmo PID com outro starttime é reuso de PID por um processo novo.
            Some(now) if now.starttime_ticks != p.starttime_ticks => f.fail(
                "PROCESSO_REINICIOU",
                format!(
                    "pid {} ({}) de {unit} reiniciou: starttime {} → {} ({})",
                    p.pid, p.comm, p.starttime_ticks, now.starttime_ticks, now.comm
                ),
            ),
            Some(_) => {}
        }
    }
    if protected.is_empty() {
        f.warn(
            "SEM_PROCESSOS_PROTEGIDOS",
            "nenhum processo no scope da sessão nem no session.slice; reinícios não seriam detectados".into(),
        );
    }
    protected.len()
}

fn check_canary(before: &Snapshot, after: &Snapshot, f: &mut Findings) {
    match (&before.canary, &after.canary) {
        (Some(b), Some(a)) => {
            if b.pid != a.pid {
                f.fail(
                    "CANARIO_PID",
                    format!("PID do canário mudou: {} → {}", b.pid, a.pid),
                );
            }
            if b.starttime_ticks != a.starttime_ticks {
                f.fail(
                    "CANARIO_REINICIOU",
                    format!(
                        "starttime do canário mudou: {} → {}",
                        b.starttime_ticks, a.starttime_ticks
                    ),
                );
            }
            if a.uptime_ms < b.uptime_ms || a.counter < b.counter {
                f.fail(
                    "CANARIO_CONTADOR",
                    format!(
                        "estado do canário regrediu: contador {} → {}, uptime {} ms → {} ms",
                        b.counter, a.counter, b.uptime_ms, a.uptime_ms
                    ),
                );
            } else if a.counter == b.counter && a.uptime_ms - b.uptime_ms >= COUNTER_STALL_MS {
                f.fail(
                    "CANARIO_CONTADOR",
                    format!(
                        "contador parado em {} por {} ms de uptime",
                        a.counter,
                        a.uptime_ms - b.uptime_ms
                    ),
                );
            }
            if b.doc_sha256 != a.doc_sha256 {
                f.fail(
                    "CANARIO_DOCUMENTO",
                    "documento não salvo do canário foi perdido ou alterado".into(),
                );
            }
        }
        (Some(_), None) => {
            let reason = after
                .canary_error
                .as_deref()
                .unwrap_or("motivo não registrado");
            f.fail(
                "CANARIO_AUSENTE",
                format!("canário de estado não responde no snapshot final: {reason}"),
            );
        }
        (None, Some(_)) => f.warn(
            "CANARIO_NAO_VERIFICADO",
            "canário presente só no snapshot final; continuidade não verificada".into(),
        ),
        (None, None) => f.warn(
            "CANARIO_NAO_VERIFICADO",
            "canário de estado ausente nos dois snapshots".into(),
        ),
    }
}

fn check_connectors(before: &Snapshot, after: &Snapshot, f: &mut Findings) {
    let old: HashMap<&str, _> = before
        .drm_connectors
        .iter()
        .map(|c| (c.name.as_str(), c))
        .collect();
    let new: HashMap<&str, _> = after
        .drm_connectors
        .iter()
        .map(|c| (c.name.as_str(), c))
        .collect();
    let mut names: Vec<&str> = old.keys().chain(new.keys()).copied().collect();
    names.sort_unstable();
    names.dedup();
    for name in names {
        match (old.get(name), new.get(name)) {
            (Some(b), Some(a)) if b != a => f.note(
                "CONECTOR_ALTERADO",
                format!(
                    "{name}: status {} → {}, enabled {:?} → {:?}, dpms {:?} → {:?}",
                    b.status, a.status, b.enabled, a.enabled, b.dpms, a.dpms
                ),
            ),
            (Some(_), None) => f.note("CONECTOR_ALTERADO", format!("{name} desapareceu")),
            (None, Some(a)) => f.note("CONECTOR_ALTERADO", format!("{name} surgiu ({})", a.status)),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::SessionInfo;

    fn antes() -> Snapshot {
        serde_json::from_str(include_str!("../fixtures/snapshot-antes.json")).unwrap()
    }

    // Estado esperado após um handoff bem-sucedido: mesma sessão, agora inativa
    // no seat (console no greeter), canário avançou, conector físico desligado.
    fn depois_ok() -> Snapshot {
        let mut snap = antes();
        snap.taken_at_unix_ms += 30_000;
        let target = snap.target.as_mut().unwrap();
        target.active = false;
        target.state = "online".into();
        snap.uid_sessions[0] = target.clone();
        let canary = snap.canary.as_mut().unwrap();
        canary.uptime_ms += 30_000;
        canary.counter += 300;
        snap.drm_connectors[0].enabled = Some("disabled".into());
        snap
    }

    fn codes(report: &DiffReport) -> Vec<&'static str> {
        report.failures.iter().map(|f| f.code).collect()
    }

    #[test]
    fn handoff_sem_perdas_passa() {
        let report = diff(&antes(), &depois_ok());
        assert!(report.passed(), "{}", report.summary());
        assert_eq!(report.result, "PASS");
        assert_eq!(report.protected_processes, 4);
        assert!(report.info.iter().any(|i| i.code == "ESTADO_SESSAO"));
        assert!(report.info.iter().any(|i| i.code == "CONECTOR_ALTERADO"));
    }

    #[test]
    fn detecta_reinicio_de_processo_por_reuso_de_pid() {
        let mut depois = depois_ok();
        let kwin = depois
            .processes
            .iter_mut()
            .find(|p| p.comm == "kwin_wayland")
            .unwrap();
        kwin.starttime_ticks += 777;
        let report = diff(&antes(), &depois);
        assert_eq!(codes(&report), vec!["PROCESSO_REINICIOU"]);
        assert_eq!(report.result, "FAIL");
    }

    #[test]
    fn detecta_processo_protegido_que_sumiu_inclusive_lider_root() {
        let mut depois = depois_ok();
        depois.processes.retain(|p| p.comm != "sddm-helper");
        assert_eq!(codes(&diff(&antes(), &depois)), vec!["PROCESSO_SUMIU"]);
    }

    #[test]
    fn processo_fora_do_escopo_pode_terminar() {
        let mut depois = depois_ok();
        depois.processes.retain(|p| p.comm != "konsole");
        assert!(diff(&antes(), &depois).passed());
    }

    #[test]
    fn detecta_nova_sessao_grafica_mas_nao_sessao_tty() {
        let mut depois = depois_ok();
        let mut ssh: SessionInfo = depois.uid_sessions[0].clone();
        ssh.id = "8".into();
        ssh.session_type = "tty".into();
        ssh.seat = None;
        depois.uid_sessions.push(ssh);
        assert!(diff(&antes(), &depois).passed());

        let mut grafica = depois.uid_sessions[0].clone();
        grafica.id = "9".into();
        depois.uid_sessions.push(grafica);
        assert_eq!(codes(&diff(&antes(), &depois)), vec!["NOVA_SESSAO_GRAFICA"]);
    }

    #[test]
    fn detecta_troca_de_sessao_alvo_e_de_uid() {
        let mut depois = depois_ok();
        depois.target.as_mut().unwrap().id = "9".into();
        assert!(codes(&diff(&antes(), &depois)).contains(&"SESSAO_ALTERADA"));

        let mut depois = depois_ok();
        depois.target.as_mut().unwrap().uid = 1002;
        assert_eq!(codes(&diff(&antes(), &depois)), vec!["UID_ALTERADO"]);

        let mut depois = depois_ok();
        depois.uid = 1002;
        assert!(codes(&diff(&antes(), &depois)).contains(&"UID_ALTERADO"));
    }

    #[test]
    fn detecta_sessao_recriada_e_alvo_ausente() {
        let mut depois = depois_ok();
        depois.target.as_mut().unwrap().leader = Some(9999);
        assert_eq!(codes(&diff(&antes(), &depois)), vec!["SESSAO_RECRIADA"]);

        let mut depois = depois_ok();
        depois.target = None;
        depois.target_error = Some("No session '3' known".into());
        assert_eq!(codes(&diff(&antes(), &depois)), vec!["ALVO_AUSENTE"]);
    }

    #[test]
    fn detecta_reboot() {
        let mut depois = depois_ok();
        depois.boot_id = "00000000-0000-4000-8000-000000000000".into();
        assert!(codes(&diff(&antes(), &depois)).contains(&"BOOT_ALTERADO"));
    }

    #[test]
    fn canario_reiniciado_regredido_parado_ou_ausente() {
        let mut depois = depois_ok();
        let canary = depois.canary.as_mut().unwrap();
        canary.pid = 5555;
        canary.starttime_ticks = 1;
        canary.counter = 3;
        canary.uptime_ms = 300;
        canary.doc_sha256 = "f".repeat(64);
        let found = codes(&diff(&antes(), &depois));
        for code in [
            "CANARIO_PID",
            "CANARIO_REINICIOU",
            "CANARIO_CONTADOR",
            "CANARIO_DOCUMENTO",
        ] {
            assert!(found.contains(&code), "{code} em {found:?}");
        }

        let mut parado = depois_ok();
        parado.canary.as_mut().unwrap().counter = antes().canary.unwrap().counter;
        assert_eq!(codes(&diff(&antes(), &parado)), vec!["CANARIO_CONTADOR"]);

        let mut ausente = depois_ok();
        ausente.canary = None;
        ausente.canary_error = Some("conexão recusada".into());
        assert_eq!(codes(&diff(&antes(), &ausente)), vec!["CANARIO_AUSENTE"]);
    }

    #[test]
    fn snapshots_seguidos_com_contador_igual_nao_falham() {
        let mut depois = antes();
        depois.canary.as_mut().unwrap().uptime_ms += 40;
        assert!(diff(&antes(), &depois).passed());
    }

    #[test]
    fn sem_canario_gera_aviso_e_nao_falha() {
        let mut a = antes();
        a.canary = None;
        let mut d = depois_ok();
        d.canary = None;
        let report = diff(&a, &d);
        assert!(report.passed());
        assert_eq!(report.warnings[0].code, "CANARIO_NAO_VERIFICADO");
    }

    #[test]
    fn resumo_legivel_lista_falhas() {
        let mut depois = depois_ok();
        depois.processes.retain(|p| p.comm != "plasmashell");
        let summary = diff(&antes(), &depois).summary();
        assert!(summary.starts_with("RESULTADO: FALHOU"));
        assert!(summary.contains("[FALHA] PROCESSO_SUMIU"));
    }
}
