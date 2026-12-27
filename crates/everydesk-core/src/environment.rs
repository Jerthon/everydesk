use serde::{Deserialize, Serialize};

use crate::mode::BackendId;

/// Impressão do ambiente usada para casar a matriz de compatibilidade.
/// Não contém dados pessoais: nada de nomes de usuário ou hostnames.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentFingerprint {
    pub distro_id: String,
    pub distro_version: String,
    pub kernel: String,
    pub desktop: Option<String>,
    pub session_type: Option<String>,
    pub compositor: Option<Component>,
    pub display_manager: Option<Component>,
    #[serde(default)]
    pub gpus: Vec<GpuInfo>,
    #[serde(default)]
    pub backends: Vec<BackendInstall>,
    #[serde(default)]
    pub mac: MacStatus,
}

impl EnvironmentFingerprint {
    pub fn backend_version(&self, backend: BackendId) -> Option<&str> {
        self.backends
            .iter()
            .find(|b| b.backend == backend)
            .map(|b| b.version.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    pub name: String,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuVendor {
    Intel,
    Amd,
    Nvidia,
    Virtio,
    Other,
}

impl GpuVendor {
    pub fn from_pci_vendor(id: u16) -> Self {
        match id {
            0x8086 => Self::Intel,
            0x1002 | 0x1022 => Self::Amd,
            0x10de => Self::Nvidia,
            0x1af4 => Self::Virtio,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuInfo {
    pub vendor: GpuVendor,
    pub driver: String,
    pub driver_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendInstall {
    pub backend: BackendId,
    pub version: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MacStatus {
    SelinuxEnforcing,
    SelinuxPermissive,
    AppArmor,
    None,
    #[default]
    Unknown,
}
