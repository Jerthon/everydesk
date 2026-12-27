use everydesk_core::policy::{DirectionalPolicy, PolicyDocument, PolicyProfile};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// Configuração do cliente, fora do perfil porque vale para todas as conexões. As redes
/// internas alimentam a rota `ExternalOnly`, que o core não modela no perfil.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSettings {
    pub schema_version: u32,
    pub policy: PolicyProfile,
    #[serde(default)]
    pub internal_networks: Vec<IpNet>,
    #[serde(default = "default_vpn_prefixes")]
    pub vpn_interface_prefixes: Vec<String>,
    #[serde(default = "enabled")]
    pub auto_reconnect: bool,
    /// Vai ao servidor no handshake; por isso não é o nome da máquina nem da pessoa.
    #[serde(default = "default_client_name")]
    pub client_name: String,
    /// Redireção de unidade escolhida pelo usuário; só vale no perfil pessoal (no corporativo a
    /// política vem do administrador/CP).
    #[serde(default)]
    pub file_transfer: Option<everydesk_core::transfer::FileTransferPolicy>,
}

fn default_vpn_prefixes() -> Vec<String> {
    ["wg", "tun", "tap", "ppp", "utun", "ipsec"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn enabled() -> bool {
    true
}

fn default_client_name() -> String {
    "EVERYDESK".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SettingsError {
    #[error("schema_version {0} não suportado")]
    UnsupportedSchema(u32),
    #[error("nome do cliente deve ter de 1 a 15 caracteres ASCII")]
    InvalidClientName,
    #[error("transferência de arquivos: {0}")]
    FileTransfer(String),
}

impl Default for ClientSettings {
    fn default() -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION,
            policy: PolicyProfile::Personal,
            internal_networks: Vec::new(),
            vpn_interface_prefixes: default_vpn_prefixes(),
            auto_reconnect: true,
            client_name: default_client_name(),
            file_transfer: None,
        }
    }
}

impl ClientSettings {
    pub const SCHEMA_VERSION: u32 = 1;

    pub fn validate(&self) -> Result<(), SettingsError> {
        if self.schema_version != Self::SCHEMA_VERSION {
            return Err(SettingsError::UnsupportedSchema(self.schema_version));
        }
        let name_ok = (1..=15).contains(&self.client_name.len())
            && self.client_name.chars().all(|c| c.is_ascii_graphic());
        if !name_ok {
            return Err(SettingsError::InvalidClientName);
        }
        if let Some(transfer) = &self.file_transfer {
            transfer.validate().map_err(SettingsError::FileTransfer)?;
        }
        Ok(())
    }

    /// Defaults do perfil de política; com Control Plane, o documento viria dele.
    pub fn policy_document(&self) -> PolicyDocument {
        let mut doc = PolicyDocument::defaults(self.policy);
        if self.policy == PolicyProfile::Personal
            && let Some(transfer) = &self.file_transfer
        {
            doc.file_transfer = transfer.clone();
        }
        doc
    }

    pub fn allow_tofu(&self) -> bool {
        self.policy_document().allow_tofu
    }

    pub fn clipboard_policy(&self) -> DirectionalPolicy {
        self.policy_document().clipboard
    }

    /// No perfil corporativo, refixar certificado é ação do Control Plane/admin.
    pub fn manual_pin_allowed(&self) -> bool {
        self.policy == PolicyProfile::Personal
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corporate_forbids_tofu_and_clipboard() {
        let settings = ClientSettings {
            policy: PolicyProfile::Corporate,
            ..ClientSettings::default()
        };
        assert!(!settings.allow_tofu());
        assert!(!settings.manual_pin_allowed());
        let clipboard = settings.clipboard_policy();
        assert!(!clipboard.client_to_host && !clipboard.host_to_client);
        assert!(ClientSettings::default().allow_tofu());
    }

    #[test]
    fn minimal_json_gets_defaults() {
        let settings: ClientSettings =
            serde_json::from_str(r#"{"schema_version":1,"policy":"personal"}"#).unwrap();
        assert_eq!(settings, ClientSettings::default());
        settings.validate().unwrap();
    }

    #[test]
    fn rejects_invalid_client_name() {
        let settings = ClientSettings {
            client_name: "nome muito longo para o rdp".to_owned(),
            ..ClientSettings::default()
        };
        assert_eq!(settings.validate(), Err(SettingsError::InvalidClientName));
    }
}
