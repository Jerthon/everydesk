//! Detecção do ambiente do host Linux.

pub mod agent_api;
pub mod certs;
pub mod domain;
pub mod exec;
pub mod firewall;
pub mod logind;
pub mod net;
pub mod packages;
pub mod permission_store;
pub mod power;
pub mod power_fix;
pub mod sysinfo;
pub mod transport;
pub mod vpn;

use std::fs;
use std::path::{Path, PathBuf};

use everydesk_core::environment::{BackendInstall, Component, EnvironmentFingerprint};
use everydesk_core::mode::BackendId;
use everydesk_core::session::LogindSession;
use serde::{Deserialize, Serialize};

use crate::exec::CommandRunner;
use crate::packages::names;
use crate::power::PowerReport;
use crate::sysinfo::DrmConnector;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub fingerprint: EnvironmentFingerprint,
    pub drm_connectors: Vec<DrmConnector>,
    pub power: PowerReport,
}

#[derive(Debug, Clone)]
pub struct ProbeContext<'a> {
    pub root: PathBuf,
    pub runner: &'a dyn CommandRunner,
}

impl<'a> ProbeContext<'a> {
    pub fn system(runner: &'a dyn CommandRunner) -> Self {
        Self {
            root: PathBuf::from("/"),
            runner,
        }
    }
}

/// Nome canônico do compositor a partir do desktop da sessão; a matriz casa por esse nome.
pub fn compositor_name(desktop: &str, session_type: &str) -> Option<&'static str> {
    let desktop = desktop.to_ascii_lowercase();
    if desktop.contains("kde") || desktop.contains("plasma") {
        Some(if session_type == "x11" {
            "kwin_x11"
        } else {
            "kwin_wayland"
        })
    } else if desktop.contains("gnome") {
        Some("gnome-shell")
    } else {
        None
    }
}

/// Nome da unit do display manager (`plasmalogin`, `sddm`, `gdm`...), pelo link do systemd.
pub fn display_manager_name(root: &Path) -> Option<String> {
    let target = fs::read_link(root.join("etc/systemd/system/display-manager.service")).ok()?;
    let file = target.file_name()?.to_string_lossy().into_owned();
    Some(file.trim_end_matches(".service").to_owned())
}

/// Display managers com `org.freedesktop.DisplayManager.Seat.SwitchToGreeter`, por onde o modo privado
/// do servidor próprio e do KRdp leva a tela física para a tela de login. O GDM só tem
/// `org.gnome.DisplayManager`: o KRdp não troca o seat com ele, e o servidor próprio troca como o
/// "Trocar usuário".
const SEAT_SWITCH_DMS: &[&str] = &["plasmalogin", "sddm"];

pub fn display_manager_switches_seat(root: &Path) -> bool {
    display_manager_name(root).is_some_and(|dm| SEAT_SWITCH_DMS.contains(&dm.as_str()))
}

pub async fn backend_installs(ctx: &ProbeContext<'_>) -> Vec<BackendInstall> {
    let manager = packages::detect(&ctx.root);
    let mut installs = Vec::new();
    for (backend, candidates) in [
        (BackendId::Krdp, names::KRDP),
        (BackendId::Grd, names::GRD),
        (BackendId::Xrdp, names::XRDP),
    ] {
        if let Some(version) = packages::installed_version(ctx.runner, manager, candidates).await {
            installs.push(BackendInstall { backend, version });
        }
    }
    installs
}

/// Coleta completa; `target` é a sessão gráfica do titular quando houver (desktop e tipo vêm dela).
pub async fn collect(
    ctx: &ProbeContext<'_>,
    target: Option<&LogindSession>,
    idle_action: Option<String>,
) -> ProbeReport {
    let (distro_id, distro_version) = sysinfo::os_release(&ctx.root);
    let (gpus, drm_connectors) = sysinfo::scan_drm(&ctx.root);
    let manager = packages::detect(&ctx.root);
    let desktop = target.and_then(|s| {
        s.desktop
            .clone()
            .or_else(|| sysinfo::running_desktop(&ctx.root, s.uid).map(str::to_owned))
    });
    let session_type = target.map(|s| s.session_type.clone());
    let compositor = match (desktop.as_deref(), session_type.as_deref()) {
        (Some(d), Some(t)) => match compositor_name(d, t) {
            Some(name) => {
                let candidates = if name.starts_with("kwin") {
                    names::KWIN
                } else {
                    names::MUTTER
                };
                Some(Component {
                    name: name.to_owned(),
                    version: packages::installed_version(ctx.runner, manager, candidates).await,
                })
            }
            None => None,
        },
        _ => None,
    };
    let display_manager = match display_manager_name(&ctx.root) {
        Some(name) => {
            let candidates: &[&str] = match name.as_str() {
                "gdm" | "gdm3" => names::GDM,
                "sddm" => names::SDDM,
                n if n.starts_with("plasma") => names::PLASMALOGIN,
                _ => &[],
            };
            let version = if candidates.is_empty() {
                None
            } else {
                packages::installed_version(ctx.runner, manager, candidates).await
            };
            Some(Component { name, version })
        }
        None => None,
    };
    let fingerprint = EnvironmentFingerprint {
        distro_id,
        distro_version,
        kernel: sysinfo::kernel_release(&ctx.root),
        desktop: desktop.map(|d| normalize_desktop(&d)),
        session_type,
        compositor,
        display_manager,
        gpus,
        backends: backend_installs(ctx).await,
        mac: sysinfo::mac_status(&ctx.root),
    };
    ProbeReport {
        fingerprint,
        drm_connectors,
        power: power::report(&ctx.root, idle_action),
    }
}

/// `XDG_SESSION_DESKTOP` varia ("KDE", "plasma", "gnome", "GNOME-Classic"); a matriz usa "KDE" e "GNOME".
pub fn normalize_desktop(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("kde") || lower.contains("plasma") {
        "KDE".to_owned()
    } else if lower.contains("gnome") {
        "GNOME".to_owned()
    } else {
        raw.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::FakeRunner;
    use crate::packages::PackageManager;

    #[test]
    fn compositor_names() {
        assert_eq!(compositor_name("KDE", "wayland"), Some("kwin_wayland"));
        assert_eq!(compositor_name("plasma", "x11"), Some("kwin_x11"));
        assert_eq!(compositor_name("GNOME", "wayland"), Some("gnome-shell"));
        assert_eq!(compositor_name("i3", "x11"), None);
        assert_eq!(normalize_desktop("plasma"), "KDE");
    }

    #[tokio::test]
    async fn collect_on_fixture_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/os-release"), "ID=fedora\nVERSION_ID=44\n").unwrap();
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::write(root.join("usr/bin/rpm"), "").unwrap();
        let fake = FakeRunner::new();
        fake.respond("rpm -q --qf %{VERSION} krdp", 0, "6.7.4");
        fake.respond("rpm -q --qf %{VERSION} kwin", 0, "6.7.4");
        let session = LogindSession {
            id: "2".into(),
            uid: 1000,
            user_name: "u".into(),
            seat: Some("seat0".into()),
            class: "user".into(),
            session_type: "wayland".into(),
            state: "active".into(),
            active: true,
            locked_hint: false,
            remote: false,
            vt: Some(2),
            leader_pid: None,
            desktop: Some("KDE".into()),
        };
        let ctx = ProbeContext {
            root: root.to_path_buf(),
            runner: &fake,
        };
        let report = collect(&ctx, Some(&session), None).await;
        let fp = report.fingerprint;
        assert_eq!(fp.distro_id, "fedora");
        assert_eq!(fp.desktop.as_deref(), Some("KDE"));
        assert_eq!(fp.compositor.unwrap().version.as_deref(), Some("6.7.4"));
        assert_eq!(
            fp.backends,
            vec![BackendInstall {
                backend: BackendId::Krdp,
                version: "6.7.4".into()
            }]
        );
        assert_eq!(PackageManager::Rpm, packages::detect(root));
    }
}
