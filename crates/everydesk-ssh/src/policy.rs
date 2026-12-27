use everydesk_core::ReasonCode;
use everydesk_core::policy::PolicyProfile;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    /// Cliente → host.
    Upload,
    /// Host → cliente.
    Download,
}

/// Transferência de arquivos do SFTP: direções, tamanho e extensões.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SftpPolicy {
    pub enabled: bool,
    pub upload: bool,
    pub download: bool,
    pub max_file_bytes: u64,
    /// Extensões recusadas nos dois sentidos, comparadas sem ponto e sem diferenciar caixa.
    #[serde(default)]
    pub blocked_extensions: Vec<String>,
}

/// Política do SSH, separada da do RDP: um acesso pode liberar terminal sem liberar desktop e
/// vice-versa (escopos `terminal` e `file` do Control Plane).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshPolicy {
    pub terminal_allowed: bool,
    pub allow_tofu: bool,
    pub sftp: SftpPolicy,
    /// Encerra o terminal sem tráfego nos dois sentidos por este tempo.
    #[serde(default)]
    pub idle_timeout_minutes: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("idle_timeout_minutes fora de 1..=1440")]
    IdleOutOfRange,
    #[error("max_file_bytes deve ser maior que zero")]
    ZeroFileLimit,
    #[error("extensão bloqueada inválida: {0}")]
    InvalidExtension(String),
}

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;

impl SshPolicy {
    /// Como no RDP, o perfil corporativo nasce fechado: sem TOFU e sem transferência
    /// até o Control Plane liberar.
    pub fn defaults(profile: PolicyProfile) -> Self {
        match profile {
            PolicyProfile::Personal => Self {
                terminal_allowed: true,
                allow_tofu: true,
                sftp: SftpPolicy {
                    enabled: true,
                    upload: true,
                    download: true,
                    max_file_bytes: 4 * GIB,
                    blocked_extensions: Vec::new(),
                },
                idle_timeout_minutes: None,
            },
            PolicyProfile::Corporate => Self {
                terminal_allowed: true,
                allow_tofu: false,
                sftp: SftpPolicy {
                    enabled: false,
                    upload: false,
                    download: false,
                    max_file_bytes: 100 * MIB,
                    blocked_extensions: Vec::new(),
                },
                idle_timeout_minutes: Some(60),
            },
        }
    }

    /// Escopos do acesso concedido (`terminal`, `file`) só restringem, nunca ampliam a política.
    pub fn restrict_to_scopes<S: AsRef<str>>(mut self, scopes: &[S]) -> Self {
        let has = |wanted: &str| scopes.iter().any(|scope| scope.as_ref() == wanted);
        self.terminal_allowed &= has("terminal");
        if !has("file") {
            self.sftp.enabled = false;
            self.sftp.upload = false;
            self.sftp.download = false;
        }
        self
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if let Some(minutes) = self.idle_timeout_minutes
            && !(1..=1440).contains(&minutes)
        {
            return Err(PolicyError::IdleOutOfRange);
        }
        if self.sftp.max_file_bytes == 0 {
            return Err(PolicyError::ZeroFileLimit);
        }
        for extension in &self.sftp.blocked_extensions {
            let clean = normalize_extension(extension);
            let valid = !clean.is_empty()
                && clean.len() <= 16
                && clean.chars().all(|c| c.is_ascii_alphanumeric());
            if !valid {
                return Err(PolicyError::InvalidExtension(extension.clone()));
            }
        }
        Ok(())
    }

    /// O nome do arquivo só é usado aqui, para a extensão; nunca entra em auditoria.
    pub fn check_transfer(
        &self,
        direction: TransferDirection,
        path: &str,
        size: Option<u64>,
    ) -> Result<(), ReasonCode> {
        let sftp = &self.sftp;
        let allowed = sftp.enabled
            && match direction {
                TransferDirection::Upload => sftp.upload,
                TransferDirection::Download => sftp.download,
            };
        if !allowed {
            return Err(ReasonCode::SftpForbidden);
        }
        if let Some(extension) = extension_of(path)
            && sftp
                .blocked_extensions
                .iter()
                .any(|blocked| normalize_extension(blocked) == extension)
        {
            return Err(ReasonCode::SftpForbidden);
        }
        if size.is_some_and(|size| size > sftp.max_file_bytes) {
            return Err(ReasonCode::SftpTooLarge);
        }
        Ok(())
    }

    /// Criar diretório ou apagar arquivo altera o host: exige a mesma permissão do envio.
    pub fn check_remote_change(&self) -> Result<(), ReasonCode> {
        if self.sftp.enabled && self.sftp.upload {
            Ok(())
        } else {
            Err(ReasonCode::SftpForbidden)
        }
    }
}

fn normalize_extension(raw: &str) -> String {
    raw.trim().trim_start_matches('.').to_ascii_lowercase()
}

/// Última extensão do nome; arquivos ocultos sem outro ponto (`.bashrc`) não têm extensão.
fn extension_of(path: &str) -> Option<String> {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let stem = name.trim_start_matches('.');
    let (_, extension) = stem.rsplit_once('.')?;
    (!extension.is_empty()).then(|| extension.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corporate_starts_closed() {
        let policy = SshPolicy::defaults(PolicyProfile::Corporate);
        policy.validate().unwrap();
        assert!(!policy.allow_tofu);
        assert_eq!(
            policy.check_transfer(TransferDirection::Download, "a.txt", Some(1)),
            Err(ReasonCode::SftpForbidden)
        );
        SshPolicy::defaults(PolicyProfile::Personal)
            .validate()
            .unwrap();
    }

    #[test]
    fn scopes_only_restrict() {
        let policy = SshPolicy::defaults(PolicyProfile::Personal).restrict_to_scopes(&["view"]);
        assert!(!policy.terminal_allowed && !policy.sftp.enabled);
        let policy =
            SshPolicy::defaults(PolicyProfile::Corporate).restrict_to_scopes(&["terminal", "file"]);
        assert!(policy.terminal_allowed);
        assert!(
            !policy.sftp.enabled,
            "escopo não liga o que a política desligou"
        );
    }

    #[test]
    fn direction_size_and_extension_are_enforced() {
        let mut policy = SshPolicy::defaults(PolicyProfile::Personal);
        policy.sftp.download = false;
        policy.sftp.max_file_bytes = 10;
        policy.sftp.blocked_extensions = vec![".EXE".to_owned()];
        policy.validate().unwrap();
        assert_eq!(
            policy.check_transfer(TransferDirection::Download, "x.txt", Some(1)),
            Err(ReasonCode::SftpForbidden)
        );
        assert_eq!(
            policy.check_transfer(TransferDirection::Upload, "/tmp/Setup.Exe", Some(1)),
            Err(ReasonCode::SftpForbidden)
        );
        assert_eq!(
            policy.check_transfer(TransferDirection::Upload, "dados.csv", Some(11)),
            Err(ReasonCode::SftpTooLarge)
        );
        assert_eq!(
            policy.check_transfer(TransferDirection::Upload, ".bashrc", Some(10)),
            Ok(())
        );
    }

    #[test]
    fn extension_parsing() {
        assert_eq!(extension_of("/a/b/arquivo.tar.GZ").as_deref(), Some("gz"));
        assert_eq!(extension_of("C:\\x\\run.bat").as_deref(), Some("bat"));
        assert_eq!(extension_of(".profile"), None);
        assert_eq!(extension_of("sem_extensao"), None);
        assert_eq!(extension_of("ponto."), None);
    }

    #[test]
    fn invalid_policy_values_are_rejected() {
        let mut policy = SshPolicy::defaults(PolicyProfile::Personal);
        policy.idle_timeout_minutes = Some(0);
        assert_eq!(policy.validate(), Err(PolicyError::IdleOutOfRange));
        policy.idle_timeout_minutes = None;
        policy.sftp.blocked_extensions = vec!["e x e".to_owned()];
        assert!(matches!(
            policy.validate(),
            Err(PolicyError::InvalidExtension(_))
        ));
    }
}
