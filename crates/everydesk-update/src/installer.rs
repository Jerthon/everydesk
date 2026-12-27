//! Aplicação do pacote por plataforma. Só o Windows instala por conta própria (MSI); no Linux os pacotes
//! vêm do repositório assinado e o dnf/apt é quem atualiza e faz rollback.

use std::path::Path;

use crate::UpdateError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallStatus {
    pub reboot_required: bool,
}

pub trait Installer {
    fn install(&self, package: &Path, log: &Path) -> Result<InstallStatus, UpdateError>;
}

/// Linux/macOS sem atualizador próprio: recusa explícita em vez de tentar instalar por fora do gerenciador.
#[derive(Debug, Default, Clone, Copy)]
pub struct PackageManager;

impl Installer for PackageManager {
    fn install(&self, _package: &Path, _log: &Path) -> Result<InstallStatus, UpdateError> {
        Err(UpdateError::ManagedByPackageManager)
    }
}

/// Instalação silenciosa via msiexec. O MSI do produto permite downgrade (`AllowDowngrades`) para que o
/// rollback reinstale o pacote anterior em cache.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct MsiInstaller;

#[cfg(windows)]
impl Installer for MsiInstaller {
    fn install(&self, package: &Path, log: &Path) -> Result<InstallStatus, UpdateError> {
        let status = std::process::Command::new(msiexec_path())
            .arg("/i")
            .arg(package)
            .args(["/qn", "/norestart", "/l*v"])
            .arg(log)
            .status()?;
        interpret_msiexec(status.code())
    }
}

/// Caminho absoluto: resolver `msiexec` pelo PATH permitiria sequestro por um executável plantado.
#[cfg(windows)]
fn msiexec_path() -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    root.join("System32").join("msiexec.exe")
}

/// Códigos documentados do Windows Installer; os demais viram falha com o código no texto.
pub fn interpret_msiexec(code: Option<i32>) -> Result<InstallStatus, UpdateError> {
    match code {
        Some(0) => Ok(InstallStatus {
            reboot_required: false,
        }),
        Some(3010 | 1641) => Ok(InstallStatus {
            reboot_required: true,
        }),
        Some(code) => {
            let meaning = match code {
                1602 => "cancelado",
                1603 => "erro fatal durante a instalação",
                1618 => "outra instalação em andamento",
                1619 => "pacote não pôde ser aberto",
                1638 => "outra versão do produto já instalada",
                _ => "erro do Windows Installer",
            };
            Err(UpdateError::Install(format!(
                "msiexec saiu com {code} ({meaning})"
            )))
        }
        None => Err(UpdateError::Install(
            "msiexec encerrado sem código de saída".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msiexec_codes() {
        assert!(!interpret_msiexec(Some(0)).unwrap().reboot_required);
        assert!(interpret_msiexec(Some(3010)).unwrap().reboot_required);
        assert!(interpret_msiexec(Some(1641)).unwrap().reboot_required);
        assert!(matches!(
            interpret_msiexec(Some(1603)),
            Err(UpdateError::Install(m)) if m.contains("1603")
        ));
        assert!(interpret_msiexec(None).is_err());
        assert!(matches!(
            PackageManager.install(Path::new("x"), Path::new("y")),
            Err(UpdateError::ManagedByPackageManager)
        ));
    }
}
