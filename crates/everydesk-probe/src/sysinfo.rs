use std::collections::HashMap;
use std::fs;
use std::path::Path;

use everydesk_core::environment::{GpuInfo, GpuVendor, MacStatus};
use serde::{Deserialize, Serialize};

/// Campos de `/etc/os-release` com aspas e escapes removidos.
pub fn parse_os_release(content: &str) -> HashMap<String, String> {
    content
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let (key, value) = line.split_once('=')?;
            let value = value.trim();
            let value = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                .unwrap_or(value);
            Some((key.trim().to_owned(), value.replace("\\\"", "\"")))
        })
        .collect()
}

pub fn os_release_fields(root: &Path) -> HashMap<String, String> {
    let content = fs::read_to_string(root.join("etc/os-release"))
        .or_else(|_| fs::read_to_string(root.join("usr/lib/os-release")))
        .unwrap_or_default();
    parse_os_release(&content)
}

pub fn os_release(root: &Path) -> (String, String) {
    let fields = os_release_fields(root);
    (
        fields
            .get("ID")
            .cloned()
            .unwrap_or_else(|| "unknown".to_owned()),
        fields.get("VERSION_ID").cloned().unwrap_or_default(),
    )
}

pub fn kernel_release(root: &Path) -> String {
    fs::read_to_string(root.join("proc/sys/kernel/osrelease"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

pub fn mac_status(root: &Path) -> MacStatus {
    match fs::read_to_string(root.join("sys/fs/selinux/enforce")) {
        Ok(v) if v.trim() == "1" => return MacStatus::SelinuxEnforcing,
        Ok(_) => return MacStatus::SelinuxPermissive,
        Err(_) => {}
    }
    if root.join("sys/kernel/security/apparmor").exists() {
        MacStatus::AppArmor
    } else {
        MacStatus::None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrmConnector {
    pub name: String,
    pub card: String,
    pub connected: bool,
    pub enabled: Option<bool>,
}

/// GPUs e conectores físicos em `/sys/class/drm`; conectores servem ao diagnóstico de hotplug, não à matriz.
pub fn scan_drm(root: &Path) -> (Vec<GpuInfo>, Vec<DrmConnector>) {
    let base = root.join("sys/class/drm");
    let Ok(entries) = fs::read_dir(&base) else {
        return (Vec::new(), Vec::new());
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let mut gpus = Vec::new();
    let mut connectors = Vec::new();
    for name in names {
        let path = base.join(&name);
        let Some(rest) = name.strip_prefix("card") else {
            continue;
        };
        if rest.chars().all(|c| c.is_ascii_digit()) {
            let vendor_id = fs::read_to_string(path.join("device/vendor"))
                .ok()
                .and_then(|v| u16::from_str_radix(v.trim().trim_start_matches("0x"), 16).ok());
            let driver = fs::read_link(path.join("device/driver"))
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .unwrap_or_else(|| "unknown".to_owned());
            let driver_version =
                fs::read_to_string(root.join("sys/module").join(&driver).join("version"))
                    .ok()
                    .map(|v| v.trim().to_owned());
            gpus.push(GpuInfo {
                vendor: vendor_id.map_or(GpuVendor::Other, GpuVendor::from_pci_vendor),
                driver,
                driver_version,
            });
        } else if let Some((card, _)) = name.split_once('-') {
            if name.contains("Writeback") {
                continue;
            }
            let read = |file: &str| {
                fs::read_to_string(path.join(file))
                    .ok()
                    .map(|s| s.trim().to_owned())
            };
            let Some(status) = read("status") else {
                continue;
            };
            connectors.push(DrmConnector {
                name: name.clone(),
                card: card.to_owned(),
                connected: status == "connected",
                enabled: read("enabled").map(|e| e == "enabled"),
            });
        }
    }
    (gpus, connectors)
}

/// Desktop pelo processo do compositor do UID: o logind deixa `Desktop` vazio quando o GDM inicia o Plasma.
/// `comm` e `status` são legíveis para qualquer usuário, então funciona também no agente sem privilégios.
pub fn running_desktop(root: &Path, uid: u32) -> Option<&'static str> {
    let entries = fs::read_dir(root.join("proc")).ok()?;
    for entry in entries.filter_map(Result::ok) {
        // Só processos: /proc/irq e /proc/pressure têm tipos próprios no SELinux e entrar neles vira AVC.
        if entry.file_name().to_string_lossy().parse::<u32>().is_err() {
            continue;
        }
        let path = entry.path();
        let Ok(comm) = fs::read_to_string(path.join("comm")) else {
            continue;
        };
        let desktop = match comm.trim() {
            "kwin_wayland" | "kwin_x11" => "KDE",
            "gnome-shell" => "GNOME",
            _ => continue,
        };
        if process_uid(&path) == Some(uid) {
            return Some(desktop);
        }
    }
    None
}

/// Processos do UID com esse `comm`, também legíveis no agente sem privilégios (o `exe` de outro
/// usuário não seria). Só entradas numéricas, pelo mesmo motivo de [`running_desktop`].
pub fn pids_named(root: &Path, comm: &str, uid: u32) -> Vec<i32> {
    let Ok(entries) = fs::read_dir(root.join("proc")) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let pid: i32 = entry.file_name().to_string_lossy().parse().ok()?;
            let path = entry.path();
            let named = fs::read_to_string(path.join("comm")).ok()?.trim() == comm;
            (named && process_uid(&path) == Some(uid)).then_some(pid)
        })
        .collect()
}

/// UID real, a primeira coluna de `Uid:` em `/proc/<pid>/status`.
fn process_uid(path: &Path) -> Option<u32> {
    fs::read_to_string(path.join("status"))
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn os_release_parsing() {
        let fields = parse_os_release(
            "NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=44\n# c\nVARIANT_ID='workstation'\n",
        );
        assert_eq!(fields["ID"], "fedora");
        assert_eq!(fields["VERSION_ID"], "44");
        assert_eq!(fields["NAME"], "Fedora Linux");
        assert_eq!(fields["VARIANT_ID"], "workstation");
    }

    #[test]
    fn drm_scan_reads_gpu_and_connectors() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let card = root.join("sys/class/drm/card1/device");
        fs::create_dir_all(&card).unwrap();
        fs::write(card.join("vendor"), "0x8086\n").unwrap();
        let drivers = root.join("sys/bus/pci/drivers/i915");
        fs::create_dir_all(&drivers).unwrap();
        symlink(&drivers, card.join("driver")).unwrap();
        let hdmi = root.join("sys/class/drm/card1-HDMI-A-1");
        fs::create_dir_all(&hdmi).unwrap();
        fs::write(hdmi.join("status"), "connected\n").unwrap();
        fs::write(hdmi.join("enabled"), "disabled\n").unwrap();
        fs::create_dir_all(root.join("sys/class/drm/renderD128")).unwrap();

        let (gpus, connectors) = scan_drm(root);
        assert_eq!(gpus.len(), 1);
        assert_eq!(gpus[0].vendor, GpuVendor::Intel);
        assert_eq!(gpus[0].driver, "i915");
        assert_eq!(connectors.len(), 1);
        assert!(connectors[0].connected);
        assert_eq!(connectors[0].enabled, Some(false));
    }

    #[test]
    fn mac_detection() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(mac_status(dir.path()), MacStatus::None);
        fs::create_dir_all(dir.path().join("sys/fs/selinux")).unwrap();
        fs::write(dir.path().join("sys/fs/selinux/enforce"), "1").unwrap();
        assert_eq!(mac_status(dir.path()), MacStatus::SelinuxEnforcing);
    }

    #[test]
    fn desktop_from_compositor_process() {
        let dir = tempfile::tempdir().unwrap();
        let mk = |pid: &str, comm: &str, uid: u32| {
            let p = dir.path().join("proc").join(pid);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("comm"), format!("{comm}\n")).unwrap();
            fs::write(
                p.join("status"),
                format!("Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
            )
            .unwrap();
        };
        mk("10", "gnome-shell", 42);
        mk("11", "kwin_wayland", 1000);
        mk("irq", "kwin_wayland", 7);
        assert_eq!(running_desktop(dir.path(), 1000), Some("KDE"));
        assert_eq!(running_desktop(dir.path(), 42), Some("GNOME"));
        assert_eq!(running_desktop(dir.path(), 7), None);
        assert_eq!(pids_named(dir.path(), "kwin_wayland", 1000), vec![11]);
        assert!(pids_named(dir.path(), "kwin_wayland", 7).is_empty());
    }

    #[test]
    fn real_host_scan_does_not_panic() {
        let _ = scan_drm(Path::new("/"));
        let _ = os_release(Path::new("/"));
        let _ = kernel_release(Path::new("/"));
    }
}
