//! Política de transferência de arquivos por redireção de unidade (T-501).
//!
//! Desligada por padrão nos dois perfis: redireção de unidade é o caminho mais curto para tirar
//! dados de um host corporativo.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    ClientToHost,
    HostToClient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum TransferViolation {
    #[error("direção não permitida pela política")]
    DirectionBlocked,
    #[error("extensão não permitida pela política")]
    ExtensionBlocked,
    #[error("arquivo acima do limite da política")]
    TooLarge,
    #[error("não é arquivo comum (link ou dispositivo)")]
    NotRegularFile,
    #[error("pasta de troca com entradas demais; o que não foi conferido foi removido")]
    TooManyEntries,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTransferPolicy {
    #[serde(default)]
    pub client_to_host: bool,
    #[serde(default)]
    pub host_to_client: bool,
    #[serde(default = "default_max_mb")]
    pub max_file_mb: u32,
    /// Vazio: qualquer extensão que não esteja bloqueada.
    #[serde(default)]
    pub allowed_extensions: Vec<String>,
    #[serde(default = "default_blocked")]
    pub blocked_extensions: Vec<String>,
}

fn default_max_mb() -> u32 {
    100
}

/// Executáveis e scripts: o risco é o arquivo rodar do outro lado, não o tamanho.
fn default_blocked() -> Vec<String> {
    [
        "exe", "msi", "bat", "cmd", "com", "scr", "ps1", "vbs", "js", "jar", "dll", "sh",
        "appimage", "run", "deb", "rpm", "lnk",
    ]
    .map(String::from)
    .to_vec()
}

impl Default for FileTransferPolicy {
    fn default() -> Self {
        Self {
            client_to_host: false,
            host_to_client: false,
            max_file_mb: default_max_mb(),
            allowed_extensions: Vec::new(),
            blocked_extensions: default_blocked(),
        }
    }
}

fn extension_ok(ext: &str) -> bool {
    (1..=16).contains(&ext.len()) && ext.chars().all(|c| c.is_ascii_alphanumeric())
}

impl FileTransferPolicy {
    pub fn enabled(&self) -> bool {
        self.client_to_host || self.host_to_client
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(1..=4096).contains(&self.max_file_mb) {
            return Err("max_file_mb deve estar entre 1 e 4096".into());
        }
        if let Some(bad) = self
            .allowed_extensions
            .iter()
            .chain(&self.blocked_extensions)
            .find(|e| !extension_ok(e))
        {
            return Err(format!(
                "extensão inválida: {bad} (sem ponto, só letras e números)"
            ));
        }
        Ok(())
    }

    /// `extension` sem ponto, como veio do nome do arquivo; a comparação ignora maiúsculas.
    pub fn check(
        &self,
        direction: TransferDirection,
        extension: Option<&str>,
        size: u64,
    ) -> Result<(), TransferViolation> {
        let direction_ok = match direction {
            TransferDirection::ClientToHost => self.client_to_host,
            TransferDirection::HostToClient => self.host_to_client,
        };
        if !direction_ok {
            return Err(TransferViolation::DirectionBlocked);
        }
        let ext = extension.map(str::to_ascii_lowercase).unwrap_or_default();
        let blocked = self
            .blocked_extensions
            .iter()
            .any(|b| b.eq_ignore_ascii_case(&ext));
        let allowed = self.allowed_extensions.is_empty()
            || self
                .allowed_extensions
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&ext));
        if blocked || !allowed {
            return Err(TransferViolation::ExtensionBlocked);
        }
        if size > u64::from(self.max_file_mb) * 1024 * 1024 {
            return Err(TransferViolation::TooLarge);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open() -> FileTransferPolicy {
        FileTransferPolicy {
            client_to_host: true,
            host_to_client: true,
            ..FileTransferPolicy::default()
        }
    }

    #[test]
    fn default_is_off() {
        let p = FileTransferPolicy::default();
        assert!(!p.enabled());
        assert_eq!(
            p.check(TransferDirection::HostToClient, Some("pdf"), 1),
            Err(TransferViolation::DirectionBlocked)
        );
    }

    #[test]
    fn executables_are_blocked_case_insensitive() {
        assert_eq!(
            open().check(TransferDirection::ClientToHost, Some("EXE"), 1),
            Err(TransferViolation::ExtensionBlocked)
        );
        assert!(
            open()
                .check(TransferDirection::ClientToHost, Some("pdf"), 1)
                .is_ok()
        );
    }

    #[test]
    fn allowlist_and_size_limit() {
        let mut p = open();
        p.allowed_extensions = vec!["pdf".into(), "png".into()];
        p.max_file_mb = 1;
        assert_eq!(
            p.check(TransferDirection::HostToClient, Some("docx"), 1),
            Err(TransferViolation::ExtensionBlocked)
        );
        assert_eq!(
            p.check(TransferDirection::HostToClient, None, 1),
            Err(TransferViolation::ExtensionBlocked)
        );
        assert_eq!(
            p.check(
                TransferDirection::HostToClient,
                Some("png"),
                2 * 1024 * 1024
            ),
            Err(TransferViolation::TooLarge)
        );
        assert!(
            p.check(TransferDirection::HostToClient, Some("png"), 1024)
                .is_ok()
        );
    }

    #[test]
    fn validation_rejects_odd_extensions_and_limits() {
        let mut p = open();
        p.blocked_extensions.push(".exe".into());
        assert!(p.validate().is_err());
        let mut p = open();
        p.max_file_mb = 0;
        assert!(p.validate().is_err());
        assert!(open().validate().is_ok());
    }
}
