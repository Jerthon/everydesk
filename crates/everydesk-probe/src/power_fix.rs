//! Assistente de energia (T-205): o que tira o host do ar e como corrigir com consentimento.
//!
//! Roda como o próprio usuário, na sessão dele: quem suspende por inatividade na prática é o ambiente
//! gráfico (PowerDevil, gsd-power), e o assistente não pede privilégio. O que exige administrador
//! (logind) vira instrução, nunca alteração silenciosa.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::exec::CommandRunner;
use crate::power::PowerReport;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Desktop {
    Kde,
    Gnome,
    Other,
}

impl Desktop {
    /// `XDG_CURRENT_DESKTOP` pode listar vários nomes separados por `:` (ex.: `ubuntu:GNOME`).
    pub fn detect(xdg_current_desktop: Option<&str>) -> Self {
        let names = xdg_current_desktop.unwrap_or_default().to_ascii_lowercase();
        if names.split(':').any(|n| n == "kde") {
            Self::Kde
        } else if names.split(':').any(|n| n == "gnome") {
            Self::Gnome
        } else {
            Self::Other
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Finding {
    /// O ambiente gráfico suspende por inatividade na tomada.
    DesktopIdleSuspend { desktop: Desktop, current: String },
    /// Fechar a tampa na tomada suspende (só em máquina com tampa).
    LidSuspends { desktop: Desktop, current: String },
    /// `IdleAction` do logind suspende: só o administrador muda.
    LogindIdleSuspend { value: String },
    /// Conexão cabeada ativa sem Wake-on-LAN por pacote mágico.
    WakeOnLanDisabled {
        connection: String,
        uuid: String,
        current: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    pub program: String,
    pub args: Vec<String>,
}

impl Step {
    fn new(program: &str, args: &[&str]) -> Self {
        Self {
            program: program.into(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Fix {
    pub finding: Finding,
    pub description: String,
    pub steps: Vec<Step>,
    /// Preenchido quando a correção exige administrador; o assistente só mostra o texto.
    pub admin_instructions: Option<String>,
}

/// Valores do enum de ação do PowerDevil (powerdevilenums.h): 0 nenhuma, 1 suspender, 32 bloquear tela.
const KDE_NO_ACTION: &str = "0";
const KDE_SUSPEND: &str = "1";
const KDE_LOCK_SCREEN: &str = "32";

fn kde_read(key: &str) -> Step {
    Step::new(
        "kreadconfig6",
        &[
            "--file",
            "powerdevilrc",
            "--group",
            "AC",
            "--group",
            "SuspendAndShutdown",
            "--key",
            key,
        ],
    )
}

fn kde_write(key: &str, value: &str) -> Step {
    Step::new(
        "kwriteconfig6",
        &[
            "--file",
            "powerdevilrc",
            "--group",
            "AC",
            "--group",
            "SuspendAndShutdown",
            "--key",
            key,
            value,
        ],
    )
}

/// Sem isto o PowerDevil só lê a configuração nova no próximo login.
fn kde_reload() -> Step {
    Step::new(
        "busctl",
        &[
            "--user",
            "call",
            "org.kde.Solid.PowerManagement",
            "/org/kde/Solid/PowerManagement",
            "org.kde.Solid.PowerManagement",
            "reparseConfiguration",
        ],
    )
}

const GNOME_POWER: &str = "org.gnome.settings-daemon.plugins.power";

fn gnome_get(key: &str) -> Step {
    Step::new("gsettings", &["get", GNOME_POWER, key])
}

fn gnome_set(key: &str, value: &str) -> Step {
    Step::new("gsettings", &["set", GNOME_POWER, key, value])
}

async fn run(runner: &dyn CommandRunner, step: &Step) -> Option<String> {
    let args: Vec<&str> = step.args.iter().map(String::as_str).collect();
    let out = runner.run(&step.program, &args, None).await.ok()?;
    out.success().then(|| out.stdout.trim().to_owned())
}

pub fn has_lid(root: &Path) -> bool {
    std::fs::read_dir(root.join("proc/acpi/button/lid"))
        .map(|mut d| d.next().is_some())
        .unwrap_or(false)
}

/// Lê o estado atual. Chave ausente no PowerDevil conta como suspensão: o padrão do Plasma pode suspender,
/// e gravar o valor explicitamente é o único jeito de ter certeza.
pub async fn assess(
    runner: &dyn CommandRunner,
    desktop: Desktop,
    logind: &PowerReport,
    lid: bool,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    match desktop {
        Desktop::Kde => {
            let idle = run(runner, &kde_read("AutoSuspendAction")).await;
            if idle.as_deref().unwrap_or_default() != KDE_NO_ACTION {
                findings.push(Finding::DesktopIdleSuspend {
                    desktop,
                    current: idle
                        .filter(|v| !v.is_empty())
                        .unwrap_or_else(|| "padrão do Plasma".into()),
                });
            }
            if lid {
                let action = run(runner, &kde_read("LidAction")).await;
                if !matches!(action.as_deref(), Some(KDE_NO_ACTION | KDE_LOCK_SCREEN)) {
                    findings.push(Finding::LidSuspends {
                        desktop,
                        current: action
                            .filter(|v| !v.is_empty())
                            .unwrap_or_else(|| "padrão do Plasma".into()),
                    });
                }
            }
        }
        Desktop::Gnome => {
            let value = run(
                runner,
                &Step::new(
                    "gsettings",
                    &[
                        "get",
                        "org.gnome.settings-daemon.plugins.power",
                        "sleep-inactive-ac-type",
                    ],
                ),
            )
            .await;
            if let Some(v) = value
                && v.trim_matches('\'') != "nothing"
            {
                findings.push(Finding::DesktopIdleSuspend {
                    desktop,
                    current: v.trim_matches('\'').to_owned(),
                });
            }
        }
        Desktop::Other => {}
    }
    if logind.will_suspend {
        findings.push(Finding::LogindIdleSuspend {
            value: logind.idle_action.clone().unwrap_or_default(),
        });
    }
    findings.extend(wake_on_lan(runner).await);
    findings
}

/// Conexões cabeadas ativas e o valor do `wake-on-lan` de cada uma.
async fn wired_connections(runner: &dyn CommandRunner) -> Vec<(String, String, String)> {
    let Some(active) = run(
        runner,
        &Step::new(
            "nmcli",
            &[
                "-t",
                "-f",
                "NAME,UUID,TYPE",
                "connection",
                "show",
                "--active",
            ],
        ),
    )
    .await
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in active.lines() {
        // Formato -t do nmcli: campos separados por ':', com ':' literal escapado como '\:'.
        let fields: Vec<String> = split_terse(line);
        let [name, uuid, kind] = fields.as_slice() else {
            continue;
        };
        if kind != "802-3-ethernet" {
            continue;
        }
        let current = run(
            runner,
            &Step::new(
                "nmcli",
                &[
                    "-g",
                    "802-3-ethernet.wake-on-lan",
                    "connection",
                    "show",
                    uuid,
                ],
            ),
        )
        .await
        .unwrap_or_default();
        out.push((name.clone(), uuid.clone(), current));
    }
    out
}

fn wakes_on_magic(current: &str) -> bool {
    current.split(',').any(|f| f.trim() == "magic")
}

async fn wake_on_lan(runner: &dyn CommandRunner) -> Vec<Finding> {
    wired_connections(runner)
        .await
        .into_iter()
        .filter(|(_, _, current)| !wakes_on_magic(current))
        .map(|(connection, uuid, current)| Finding::WakeOnLanDisabled {
            connection,
            uuid,
            current,
        })
        .collect()
}

fn split_terse(line: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next) = chars.next()
                    && let Some(last) = fields.last_mut()
                {
                    last.push(next);
                }
            }
            ':' => fields.push(String::new()),
            _ => {
                if let Some(last) = fields.last_mut() {
                    last.push(c);
                }
            }
        }
    }
    fields
}

pub fn plan(findings: &[Finding]) -> Vec<Fix> {
    findings
        .iter()
        .map(|f| match f {
            Finding::DesktopIdleSuspend {
                desktop: Desktop::Kde,
                ..
            } => Fix {
                finding: f.clone(),
                description: "Plasma: não suspender por inatividade na tomada".into(),
                steps: vec![kde_write("AutoSuspendAction", KDE_NO_ACTION), kde_reload()],
                admin_instructions: None,
            },
            Finding::DesktopIdleSuspend { .. } => Fix {
                finding: f.clone(),
                description: "GNOME: não suspender por inatividade na tomada".into(),
                steps: vec![Step::new(
                    "gsettings",
                    &[
                        "set",
                        "org.gnome.settings-daemon.plugins.power",
                        "sleep-inactive-ac-type",
                        "nothing",
                    ],
                )],
                admin_instructions: None,
            },
            // Bloquear em vez de nada: a tampa fechada continua protegendo a console e o host segue no ar.
            Finding::LidSuspends { .. } => Fix {
                finding: f.clone(),
                description: "Plasma: tampa fechada na tomada bloqueia a tela em vez de suspender"
                    .into(),
                steps: vec![kde_write("LidAction", KDE_LOCK_SCREEN), kde_reload()],
                admin_instructions: None,
            },
            Finding::LogindIdleSuspend { value } => Fix {
                finding: f.clone(),
                description: format!("logind suspende por inatividade (IdleAction={value})"),
                steps: Vec::new(),
                admin_instructions: Some(
                    "Como administrador: crie /etc/systemd/logind.conf.d/50-everydesk.conf com \
                     \"[Login]\\nIdleAction=ignore\" e rode `systemctl kill -s HUP systemd-logind`."
                        .into(),
                ),
            },
            Finding::WakeOnLanDisabled {
                connection, uuid, ..
            } => Fix {
                finding: f.clone(),
                description: format!(
                    "Wake-on-LAN por pacote mágico na conexão \"{connection}\" (vale na próxima ativação; a BIOS também precisa permitir)"
                ),
                steps: vec![Step::new(
                    "nmcli",
                    &[
                        "connection",
                        "modify",
                        uuid,
                        "802-3-ethernet.wake-on-lan",
                        "magic",
                    ],
                )],
                admin_instructions: None,
            },
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Applied {
    pub description: String,
    pub ok: bool,
    pub detail: Option<String>,
}

/// Aplica só os passos sem administrador; recarregar o PowerDevil falhar não desfaz a gravação.
pub async fn apply(runner: &dyn CommandRunner, fixes: &[Fix]) -> Vec<Applied> {
    let mut out = Vec::new();
    for fix in fixes {
        if fix.steps.is_empty() {
            out.push(Applied {
                description: fix.description.clone(),
                ok: false,
                detail: fix.admin_instructions.clone(),
            });
            continue;
        }
        let (ok, detail) = run_steps(runner, &fix.steps).await;
        out.push(Applied {
            description: fix.description.clone(),
            ok,
            detail,
        });
    }
    out
}

/// Para no primeiro passo que falha; recarregar o PowerDevil falhar não desfaz a gravação.
pub async fn run_steps(runner: &dyn CommandRunner, steps: &[Step]) -> (bool, Option<String>) {
    for (i, step) in steps.iter().enumerate() {
        let args: Vec<&str> = step.args.iter().map(String::as_str).collect();
        match runner.run(&step.program, &args, None).await {
            Ok(o) if o.success() => {}
            Ok(o) if i > 0 && step.program == "busctl" => {
                return (
                    true,
                    Some(format!(
                        "gravado; o Plasma aplica no próximo login ({})",
                        o.stderr.trim()
                    )),
                );
            }
            Ok(o) => {
                return (
                    false,
                    Some(format!("{} falhou: {}", step.program, o.stderr.trim())),
                );
            }
            Err(e) => return (false, Some(format!("{}: {e}", step.program))),
        }
    }
    (true, None)
}

/// Ação da tampa fechada na tomada que a tela Energia oferece (T-239).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LidChoice {
    Nothing,
    Lock,
    Suspend,
}

impl LidChoice {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "nothing" => Some(Self::Nothing),
            "lock" => Some(Self::Lock),
            "suspend" => Some(Self::Suspend),
            _ => None,
        }
    }

    fn kde_value(self) -> &'static str {
        match self {
            Self::Nothing => KDE_NO_ACTION,
            Self::Lock => KDE_LOCK_SCREEN,
            Self::Suspend => KDE_SUSPEND,
        }
    }

    fn from_kde(value: &str) -> Option<Self> {
        match value {
            KDE_NO_ACTION => Some(Self::Nothing),
            KDE_LOCK_SCREEN => Some(Self::Lock),
            KDE_SUSPEND => Some(Self::Suspend),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WakeOnLanState {
    pub connection: String,
    pub uuid: String,
    pub enabled: bool,
}

/// O que a tela Energia mostra e muda como o próprio usuário, sem administrador (T-239).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PowerSettings {
    pub desktop: Desktop,
    /// O ambiente gráfico guarda a suspensão por inatividade na sessão (Plasma e GNOME).
    pub idle_supported: bool,
    /// Minutos sem uso até suspender na tomada; `0` é nunca e `None` é o padrão do ambiente.
    pub idle_minutes: Option<u32>,
    pub has_lid: bool,
    /// Só o Plasma guarda a ação da tampa na sessão; no GNOME ela fica no logind, com o administrador.
    pub lid_supported: bool,
    /// `None`: padrão do ambiente, ou uma ação que a tela não oferece.
    pub lid: Option<LidChoice>,
    pub wake_on_lan: Vec<WakeOnLanState>,
    /// `IdleAction` do logind quando ele suspende sozinho: só o administrador muda.
    pub logind_idle_action: Option<String>,
}

fn minutes_of(seconds: Option<String>) -> Option<u32> {
    let secs: u32 = seconds?.split_whitespace().last()?.parse().ok()?;
    Some((secs / 60).max(1))
}

pub async fn settings(
    runner: &dyn CommandRunner,
    desktop: Desktop,
    logind: &PowerReport,
    lid: bool,
) -> PowerSettings {
    let idle_minutes = match desktop {
        Desktop::Kde => match run(runner, &kde_read("AutoSuspendAction")).await.as_deref() {
            None | Some("") => None,
            Some(KDE_NO_ACTION) => Some(0),
            Some(_) => minutes_of(run(runner, &kde_read("AutoSuspendIdleTimeoutSec")).await),
        },
        Desktop::Gnome => match run(runner, &gnome_get("sleep-inactive-ac-type"))
            .await
            .as_deref()
            .map(|v| v.trim_matches('\''))
        {
            None => None,
            Some("nothing") => Some(0),
            Some(_) => minutes_of(run(runner, &gnome_get("sleep-inactive-ac-timeout")).await),
        },
        Desktop::Other => None,
    };
    let lid_supported = lid && desktop == Desktop::Kde;
    let lid_choice = if lid_supported {
        run(runner, &kde_read("LidAction"))
            .await
            .and_then(|v| LidChoice::from_kde(&v))
    } else {
        None
    };
    PowerSettings {
        desktop,
        idle_supported: desktop != Desktop::Other,
        idle_minutes,
        has_lid: lid,
        lid_supported,
        lid: lid_choice,
        wake_on_lan: wired_connections(runner)
            .await
            .into_iter()
            .map(|(connection, uuid, current)| WakeOnLanState {
                connection,
                uuid,
                enabled: wakes_on_magic(&current),
            })
            .collect(),
        logind_idle_action: logind
            .will_suspend
            .then(|| logind.idle_action.clone().unwrap_or_default()),
    }
}

/// Suspender depois de `minutes` sem uso na tomada (`0` = nunca); `None` fora do Plasma e do GNOME.
pub fn idle_steps(desktop: Desktop, minutes: u32) -> Option<Vec<Step>> {
    let seconds = minutes.saturating_mul(60).to_string();
    match desktop {
        Desktop::Kde if minutes == 0 => Some(vec![
            kde_write("AutoSuspendAction", KDE_NO_ACTION),
            kde_reload(),
        ]),
        Desktop::Kde => Some(vec![
            kde_write("AutoSuspendAction", KDE_SUSPEND),
            kde_write("AutoSuspendIdleTimeoutSec", &seconds),
            kde_reload(),
        ]),
        Desktop::Gnome if minutes == 0 => {
            Some(vec![gnome_set("sleep-inactive-ac-type", "nothing")])
        }
        Desktop::Gnome => Some(vec![
            gnome_set("sleep-inactive-ac-timeout", &seconds),
            gnome_set("sleep-inactive-ac-type", "suspend"),
        ]),
        Desktop::Other => None,
    }
}

/// Ação da tampa: só o Plasma guarda na sessão.
pub fn lid_steps(desktop: Desktop, choice: LidChoice) -> Option<Vec<Step>> {
    (desktop == Desktop::Kde)
        .then(|| vec![kde_write("LidAction", choice.kde_value()), kde_reload()])
}

/// Desligar volta ao padrão do NetworkManager; vale na próxima ativação da conexão.
pub fn wake_on_lan_steps(uuid: &str, enabled: bool) -> Vec<Step> {
    vec![Step::new(
        "nmcli",
        &[
            "connection",
            "modify",
            uuid,
            "802-3-ethernet.wake-on-lan",
            if enabled { "magic" } else { "default" },
        ],
    )]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::FakeRunner;

    const KDE_IDLE: &str = "kreadconfig6 --file powerdevilrc --group AC --group SuspendAndShutdown --key AutoSuspendAction";
    const KDE_LID: &str =
        "kreadconfig6 --file powerdevilrc --group AC --group SuspendAndShutdown --key LidAction";
    const NM_ACTIVE: &str = "nmcli -t -f NAME,UUID,TYPE connection show --active";

    #[test]
    fn desktop_detection_handles_lists() {
        assert_eq!(Desktop::detect(Some("KDE")), Desktop::Kde);
        assert_eq!(Desktop::detect(Some("ubuntu:GNOME")), Desktop::Gnome);
        assert_eq!(Desktop::detect(None), Desktop::Other);
    }

    #[test]
    fn terse_split_unescapes_colons() {
        assert_eq!(
            split_terse(r"Cabo\: escritório:1234-ab:802-3-ethernet"),
            vec!["Cabo: escritório", "1234-ab", "802-3-ethernet"]
        );
    }

    #[tokio::test]
    async fn kde_defaults_and_wol_are_reported_and_fixed() {
        let runner = FakeRunner::new();
        runner.respond(KDE_IDLE, 0, "\n");
        runner.respond(KDE_LID, 0, "1\n");
        runner.respond(
            NM_ACTIVE,
            0,
            "Cabo:uuid-1:802-3-ethernet\nCasa:uuid-2:802-11-wireless\n",
        );
        runner.respond(
            "nmcli -g 802-3-ethernet.wake-on-lan connection show uuid-1",
            0,
            "default\n",
        );
        for line in [
            "kwriteconfig6 --file powerdevilrc --group AC --group SuspendAndShutdown --key AutoSuspendAction 0",
            "kwriteconfig6 --file powerdevilrc --group AC --group SuspendAndShutdown --key LidAction 32",
            "busctl --user call org.kde.Solid.PowerManagement /org/kde/Solid/PowerManagement org.kde.Solid.PowerManagement reparseConfiguration",
            "nmcli connection modify uuid-1 802-3-ethernet.wake-on-lan magic",
        ] {
            runner.respond(line, 0, "");
        }
        let findings = assess(&runner, Desktop::Kde, &PowerReport::default(), true).await;
        assert_eq!(findings.len(), 3, "{findings:?}");
        let fixes = plan(&findings);
        let applied = apply(&runner, &fixes).await;
        assert!(applied.iter().all(|a| a.ok), "{applied:?}");
        let calls = runner.calls();
        assert!(
            calls
                .iter()
                .any(|c| c.ends_with("--key AutoSuspendAction 0"))
        );
        assert!(calls.iter().any(|c| c.ends_with("--key LidAction 32")));
        assert!(
            calls
                .iter()
                .any(|c| c == "nmcli connection modify uuid-1 802-3-ethernet.wake-on-lan magic")
        );
    }

    #[tokio::test]
    async fn configured_hosts_have_nothing_to_fix() {
        let runner = FakeRunner::new();
        runner.respond(KDE_IDLE, 0, "0\n");
        runner.respond(NM_ACTIVE, 0, "Cabo:uuid-1:802-3-ethernet\n");
        runner.respond(
            "nmcli -g 802-3-ethernet.wake-on-lan connection show uuid-1",
            0,
            "magic\n",
        );
        let findings = assess(&runner, Desktop::Kde, &PowerReport::default(), false).await;
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[tokio::test]
    async fn logind_needs_admin_and_is_never_applied() {
        let runner = FakeRunner::new();
        let report = PowerReport {
            idle_action: Some("suspend".into()),
            will_suspend: true,
            ..PowerReport::default()
        };
        let findings = assess(&runner, Desktop::Other, &report, false).await;
        let fixes = plan(&findings);
        assert!(fixes[0].steps.is_empty() && fixes[0].admin_instructions.is_some());
        let applied = apply(&runner, &fixes).await;
        assert!(!applied[0].ok);
        assert!(runner.calls().iter().all(|c| !c.contains("logind")));
    }

    #[tokio::test]
    async fn gnome_suspend_is_switched_off() {
        let runner = FakeRunner::new();
        runner.respond(
            "gsettings get org.gnome.settings-daemon.plugins.power sleep-inactive-ac-type",
            0,
            "'suspend'\n",
        );
        runner.respond(
            "gsettings set org.gnome.settings-daemon.plugins.power sleep-inactive-ac-type nothing",
            0,
            "",
        );
        let findings = assess(&runner, Desktop::Gnome, &PowerReport::default(), false).await;
        let applied = apply(&runner, &plan(&findings)).await;
        assert!(applied[0].ok);
        assert!(
            runner
                .calls()
                .iter()
                .any(|c| c.ends_with("sleep-inactive-ac-type nothing"))
        );
    }

    const KDE_TIMEOUT: &str = "kreadconfig6 --file powerdevilrc --group AC --group SuspendAndShutdown --key AutoSuspendIdleTimeoutSec";

    #[tokio::test]
    async fn kde_settings_read_timeout_lid_and_wake_on_lan() {
        let runner = FakeRunner::new();
        runner.respond(KDE_IDLE, 0, "1\n");
        runner.respond(KDE_TIMEOUT, 0, "1800\n");
        runner.respond(KDE_LID, 0, "32\n");
        runner.respond(
            NM_ACTIVE,
            0,
            "Cabo\\: escritório:uuid-1:802-3-ethernet\nCasa:uuid-2:802-11-wireless\n",
        );
        runner.respond(
            "nmcli -g 802-3-ethernet.wake-on-lan connection show uuid-1",
            0,
            "phy, magic\n",
        );
        let logind = PowerReport {
            idle_action: Some("suspend".into()),
            will_suspend: true,
            ..PowerReport::default()
        };
        let got = settings(&runner, Desktop::Kde, &logind, true).await;
        assert_eq!(got.idle_minutes, Some(30));
        assert!(got.lid_supported);
        assert_eq!(got.lid, Some(LidChoice::Lock));
        assert_eq!(
            got.wake_on_lan,
            vec![WakeOnLanState {
                connection: "Cabo: escritório".into(),
                uuid: "uuid-1".into(),
                enabled: true,
            }]
        );
        assert_eq!(got.logind_idle_action.as_deref(), Some("suspend"));
    }

    #[tokio::test]
    async fn kde_without_keys_is_the_plasma_default_and_never_is_zero() {
        let runner = FakeRunner::new();
        runner.respond(KDE_IDLE, 0, "\n");
        let got = settings(&runner, Desktop::Kde, &PowerReport::default(), false).await;
        assert_eq!(got.idle_minutes, None);
        assert!(!got.lid_supported && got.lid.is_none());
        runner.respond(KDE_IDLE, 0, "0\n");
        let got = settings(&runner, Desktop::Kde, &PowerReport::default(), false).await;
        assert_eq!(got.idle_minutes, Some(0));
    }

    #[tokio::test]
    async fn gnome_settings_read_type_and_timeout_without_lid_control() {
        let runner = FakeRunner::new();
        runner.respond(
            "gsettings get org.gnome.settings-daemon.plugins.power sleep-inactive-ac-type",
            0,
            "'suspend'\n",
        );
        runner.respond(
            "gsettings get org.gnome.settings-daemon.plugins.power sleep-inactive-ac-timeout",
            0,
            "900\n",
        );
        let got = settings(&runner, Desktop::Gnome, &PowerReport::default(), true).await;
        assert_eq!(got.idle_minutes, Some(15));
        assert!(got.has_lid && !got.lid_supported);
        assert!(got.logind_idle_action.is_none());
    }

    #[test]
    fn steps_write_what_each_desktop_reads() {
        let line = |s: &Step| format!("{} {}", s.program, s.args.join(" "));
        let kde: Vec<String> = idle_steps(Desktop::Kde, 60)
            .unwrap()
            .iter()
            .map(line)
            .collect();
        assert_eq!(
            kde[..2],
            [
                "kwriteconfig6 --file powerdevilrc --group AC --group SuspendAndShutdown --key AutoSuspendAction 1",
                "kwriteconfig6 --file powerdevilrc --group AC --group SuspendAndShutdown --key AutoSuspendIdleTimeoutSec 3600",
            ]
        );
        assert!(kde[2].starts_with("busctl --user call org.kde.Solid.PowerManagement"));
        let never: Vec<String> = idle_steps(Desktop::Gnome, 0)
            .unwrap()
            .iter()
            .map(line)
            .collect();
        assert_eq!(
            never,
            [
                "gsettings set org.gnome.settings-daemon.plugins.power sleep-inactive-ac-type nothing"
            ]
        );
        let gnome: Vec<String> = idle_steps(Desktop::Gnome, 30)
            .unwrap()
            .iter()
            .map(line)
            .collect();
        assert_eq!(
            gnome,
            [
                "gsettings set org.gnome.settings-daemon.plugins.power sleep-inactive-ac-timeout 1800",
                "gsettings set org.gnome.settings-daemon.plugins.power sleep-inactive-ac-type suspend",
            ]
        );
        assert!(idle_steps(Desktop::Other, 30).is_none());
        assert!(lid_steps(Desktop::Gnome, LidChoice::Lock).is_none());
        assert!(
            line(&lid_steps(Desktop::Kde, LidChoice::Suspend).unwrap()[0])
                .ends_with("--key LidAction 1")
        );
        assert_eq!(
            line(&wake_on_lan_steps("uuid-1", false)[0]),
            "nmcli connection modify uuid-1 802-3-ethernet.wake-on-lan default"
        );
    }

    #[tokio::test]
    async fn failing_step_stops_and_reports() {
        let runner = FakeRunner::new();
        let (ok, detail) = run_steps(&runner, &wake_on_lan_steps("uuid-1", true)).await;
        assert!(!ok);
        assert!(detail.unwrap().starts_with("nmcli falhou"));
    }
}
