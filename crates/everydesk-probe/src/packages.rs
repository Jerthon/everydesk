use std::path::Path;

use crate::exec::CommandRunner;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageManager {
    Rpm,
    Dpkg,
    Unknown,
}

pub fn detect(root: &Path) -> PackageManager {
    let rpm = root.join("usr/bin/rpm").exists();
    let dpkg = root.join("usr/bin/dpkg-query").exists();
    match (rpm, dpkg) {
        // Os dois convivem (alien, build de pacotes), e o banco do estranho à distribuição fica vazio.
        (true, true) if debian_family(root) => PackageManager::Dpkg,
        (true, _) => PackageManager::Rpm,
        (false, true) => PackageManager::Dpkg,
        (false, false) => PackageManager::Unknown,
    }
}

fn debian_family(root: &Path) -> bool {
    let fields = crate::sysinfo::os_release_fields(root);
    ["ID", "ID_LIKE"]
        .into_iter()
        .filter_map(|key| fields.get(key))
        .flat_map(|value| value.split_whitespace())
        .any(|id| id == "debian" || id == "ubuntu")
}

/// Versão instalada do primeiro pacote candidato presente; nomes mudam entre Fedora e KDE Neon.
pub async fn installed_version(
    runner: &dyn CommandRunner,
    manager: PackageManager,
    candidates: &[&str],
) -> Option<String> {
    for package in candidates {
        let output = match manager {
            PackageManager::Rpm => {
                runner
                    .run("rpm", &["-q", "--qf", "%{VERSION}", package], None)
                    .await
            }
            PackageManager::Dpkg => {
                runner
                    .run(
                        "dpkg-query",
                        &["-W", r"-f=${db:Status-Status} ${Version}\n", package],
                        None,
                    )
                    .await
            }
            PackageManager::Unknown => return None,
        };
        let Ok(out) = output else { continue };
        if !out.success() {
            continue;
        }
        let version = match manager {
            PackageManager::Dpkg => out.stdout.lines().find_map(dpkg_installed_version),
            _ => Some(out.stdout.trim()),
        };
        if let Some(version) = version
            && !version.is_empty()
            && !version.contains(' ')
        {
            return Some(version.to_owned());
        }
    }
    None
}

/// Removido sem expurgo (`config-files`), o dpkg-query ainda imprime a versão e sai com 0.
fn dpkg_installed_version(line: &str) -> Option<&str> {
    let (status, version) = line.split_once(' ')?;
    matches!(
        status,
        "installed" | "triggers-pending" | "triggers-awaited"
    )
    .then(|| version.trim())
}

pub mod names {
    pub const KRDP: &[&str] = &["krdp"];
    pub const GRD: &[&str] = &["gnome-remote-desktop"];
    pub const XRDP: &[&str] = &["xrdp"];
    pub const KWIN: &[&str] = &["kwin", "kwin-wayland", "kwin-common"];
    pub const MUTTER: &[&str] = &["mutter"];
    pub const GDM: &[&str] = &["gdm", "gdm3"];
    pub const SDDM: &[&str] = &["sddm"];
    pub const PLASMALOGIN: &[&str] = &["plasma-login-manager", "plasmalogin"];
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::FakeRunner;

    #[tokio::test]
    async fn first_installed_candidate_wins() {
        let fake = FakeRunner::new();
        fake.respond(
            "rpm -q --qf %{VERSION} kwin",
            1,
            "package kwin is not installed",
        );
        fake.respond("rpm -q --qf %{VERSION} kwin-wayland", 0, "6.7.4");
        let v = installed_version(&fake, PackageManager::Rpm, names::KWIN).await;
        assert_eq!(v.as_deref(), Some("6.7.4"));
    }

    /// O `rpm` instalado num KDE Neon (alien, build de RPM) tem banco vazio: consultado no lugar do dpkg,
    /// todos os backends apareceriam ausentes.
    #[test]
    fn both_managers_installed_follow_the_distribution() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(root.join("usr/bin/rpm"), "").unwrap();
        std::fs::write(root.join("usr/bin/dpkg-query"), "").unwrap();
        std::fs::write(
            root.join("etc/os-release"),
            "ID=neon\nID_LIKE=\"ubuntu debian\"\n",
        )
        .unwrap();
        assert_eq!(detect(root), PackageManager::Dpkg);
        std::fs::write(root.join("etc/os-release"), "ID=fedora\n").unwrap();
        assert_eq!(detect(root), PackageManager::Rpm);
    }

    /// Pacote removido sem expurgo fica em `config-files`, e o dpkg-query ainda imprime a versão com
    /// código 0 (conferido no Ubuntu 24.04): o backend apareceria instalado sem o binário.
    #[tokio::test]
    async fn dpkg_counts_only_installed_packages() {
        let query = r"dpkg-query -W -f=${db:Status-Status} ${Version}\n xrdp";
        let fake = FakeRunner::new();
        fake.respond(query, 0, "config-files 0.10.1-1\n");
        assert_eq!(
            installed_version(&fake, PackageManager::Dpkg, names::XRDP).await,
            None
        );
        for status in ["installed", "triggers-pending"] {
            fake.respond(query, 0, &format!("{status} 0.10.1-1\n"));
            assert_eq!(
                installed_version(&fake, PackageManager::Dpkg, names::XRDP)
                    .await
                    .as_deref(),
                Some("0.10.1-1")
            );
        }
        // Multiarch: uma linha por arquitetura; vale a instalada.
        fake.respond(query, 0, "config-files 0.9.0-1\ninstalled 0.10.1-1\n");
        assert_eq!(
            installed_version(&fake, PackageManager::Dpkg, names::XRDP)
                .await
                .as_deref(),
            Some("0.10.1-1")
        );
    }

    #[tokio::test]
    async fn not_installed_is_none() {
        let fake = FakeRunner::new();
        assert_eq!(
            installed_version(&fake, PackageManager::Dpkg, names::XRDP).await,
            None
        );
    }
}
