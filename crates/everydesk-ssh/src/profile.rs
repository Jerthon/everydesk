use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::hostkey::HostKeyPin;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshAuthMethod {
    Password,
    /// Chave privada guardada no cofre do sistema (namespace `ssh`).
    PrivateKey,
}

/// Perfil SSH, separado dos perfis RDP. Nunca guarda segredo: senha e chave ficam no cofre.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshProfile {
    pub schema_version: u32,
    pub id: Uuid,
    pub name: String,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub username: String,
    pub auth: SshAuthMethod,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<HostKeyPin>,
    /// Vai ao servidor como `TERM`.
    #[serde(default = "default_term")]
    pub term: String,
}

fn default_port() -> u16 {
    22
}

fn default_term() -> String {
    "xterm-256color".to_owned()
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("E/S em {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("perfil SSH inválido: {0}")]
    Invalid(String),
    #[error("arquivo malformado {path}: {detail}")]
    Malformed { path: PathBuf, detail: String },
    #[error("perfil SSH não encontrado: {0}")]
    NotFound(String),
    #[error("mais de um perfil SSH com o nome {0}; use o id")]
    Ambiguous(String),
}

impl SshProfile {
    pub const SCHEMA_VERSION: u32 = 1;

    pub fn new(
        name: impl Into<String>,
        host: impl Into<String>,
        username: impl Into<String>,
        auth: SshAuthMethod,
    ) -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION,
            id: Uuid::new_v4(),
            name: name.into(),
            host: host.into(),
            port: default_port(),
            username: username.into(),
            auth,
            host_key: None,
            term: default_term(),
        }
    }

    /// Validação na borda: o perfil pode vir de importação ou da UI.
    pub fn validate(&self) -> Result<(), StoreError> {
        let invalid = |what: &str| Err(StoreError::Invalid(what.to_owned()));
        if self.schema_version != Self::SCHEMA_VERSION {
            return invalid("schema_version não suportado");
        }
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
            return invalid("nome deve ter de 1 a 64 caracteres, sem controle");
        }
        let host_ok = !self.host.is_empty()
            && self.host.len() <= 253
            && self
                .host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-:_%".contains(c));
        if !host_ok {
            return invalid("host deve ser nome DNS ou IP, sem usuário nem porta");
        }
        if self.port == 0 {
            return invalid("porta 0");
        }
        let user = self.username.trim();
        if user.is_empty() || user.len() > 256 || user.chars().any(char::is_control) {
            return invalid("usuário deve ter de 1 a 256 caracteres, sem controle");
        }
        let term_ok = (1..=32).contains(&self.term.len())
            && self
                .term
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c));
        if !term_ok {
            return invalid("TERM inválido");
        }
        if let Some(pin) = &self.host_key
            && HostKeyPin::parse(&pin.algorithm, &pin.sha256).is_err()
        {
            return invalid("chave de host fixada inválida");
        }
        Ok(())
    }
}

/// Perfis SSH em JSON, um arquivo por perfil, em `ssh-profiles/` ao lado dos perfis RDP.
#[derive(Debug, Clone)]
pub struct SshProfileStore {
    dir: PathBuf,
}

impl SshProfileStore {
    /// `root` é o diretório de configuração do cliente (`ProfileRepository::root`).
    pub fn open(root: impl AsRef<Path>) -> Result<Self, StoreError> {
        let store = Self {
            dir: root.as_ref().join("ssh-profiles"),
        };
        create_private_dir(&store.dir)?;
        Ok(store)
    }

    fn path(&self, id: Uuid) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// Arquivo ilegível é ignorado com aviso para não esconder os demais perfis.
    pub fn list(&self) -> Result<Vec<SshProfile>, StoreError> {
        let io_error = |source| StoreError::Io {
            path: self.dir.clone(),
            source,
        };
        let mut profiles = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(io_error)? {
            let path = entry.map_err(io_error)?.path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            match read_profile(&path) {
                Ok(profile) => profiles.push(profile),
                Err(e) => {
                    tracing::warn!(arquivo = %path.display(), erro = %e, "perfil SSH ignorado")
                }
            }
        }
        profiles.sort_by_cached_key(|p| p.name.to_lowercase());
        Ok(profiles)
    }

    pub fn get(&self, id: Uuid) -> Result<SshProfile, StoreError> {
        let path = self.path(id);
        if !path.exists() {
            return Err(StoreError::NotFound(id.to_string()));
        }
        read_profile(&path)
    }

    /// Aceita o id ou o nome exato, sem diferenciar maiúsculas.
    pub fn find(&self, needle: &str) -> Result<SshProfile, StoreError> {
        if let Ok(id) = Uuid::parse_str(needle.trim()) {
            return self.get(id);
        }
        let mut matches = self
            .list()?
            .into_iter()
            .filter(|p| p.name.eq_ignore_ascii_case(needle.trim()));
        match (matches.next(), matches.next()) {
            (Some(profile), None) => Ok(profile),
            (Some(_), Some(_)) => Err(StoreError::Ambiguous(needle.to_owned())),
            (None, _) => Err(StoreError::NotFound(needle.to_owned())),
        }
    }

    pub fn save(&self, profile: &SshProfile) -> Result<(), StoreError> {
        profile.validate()?;
        write_private_json(&self.path(profile.id), profile)
    }

    /// O segredo no cofre é removido por quem chama (`forget_secret`), que tem acesso ao cofre.
    pub fn delete(&self, id: Uuid) -> Result<(), StoreError> {
        let path = self.path(id);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Err(StoreError::NotFound(id.to_string()))
            }
            Err(source) => Err(StoreError::Io { path, source }),
        }
    }

    pub fn pin_host_key(&self, id: Uuid, pin: HostKeyPin) -> Result<SshProfile, StoreError> {
        let mut profile = self.get(id)?;
        profile.host_key = Some(pin);
        self.save(&profile)?;
        Ok(profile)
    }

    /// Ação explícita da pessoa (perfil pessoal) depois de conferir a nova chave fora de banda.
    pub fn forget_host_key(&self, id: Uuid) -> Result<SshProfile, StoreError> {
        let mut profile = self.get(id)?;
        profile.host_key = None;
        self.save(&profile)?;
        Ok(profile)
    }
}

fn read_profile(path: &Path) -> Result<SshProfile, StoreError> {
    let text = fs::read_to_string(path).map_err(|source| StoreError::Io {
        path: path.to_owned(),
        source,
    })?;
    let profile: SshProfile = serde_json::from_str(&text).map_err(|e| StoreError::Malformed {
        path: path.to_owned(),
        detail: e.to_string(),
    })?;
    profile.validate()?;
    Ok(profile)
}

fn create_private_dir(dir: &Path) -> Result<(), StoreError> {
    let io_error = |source| StoreError::Io {
        path: dir.to_owned(),
        source,
    };
    fs::create_dir_all(dir).map_err(io_error)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io_error)?;
    }
    Ok(())
}

/// Grava num temporário do mesmo diretório e renomeia: um perfil nunca fica pela metade.
fn write_private_json(path: &Path, value: &impl Serialize) -> Result<(), StoreError> {
    let io_error = |source| StoreError::Io {
        path: path.to_owned(),
        source,
    };
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let text = serde_json::to_string_pretty(value).map_err(|e| StoreError::Malformed {
        path: path.to_owned(),
        detail: e.to_string(),
    })?;
    let mut temp = tempfile_in(dir).map_err(io_error)?;
    temp.1.write_all(text.as_bytes()).map_err(io_error)?;
    temp.1.sync_all().map_err(io_error)?;
    fs::rename(&temp.0, path).map_err(io_error)
}

fn tempfile_in(dir: &Path) -> io::Result<(PathBuf, fs::File)> {
    let path = dir.join(format!(".{}.tmp", Uuid::new_v4().simple()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.open(&path)?;
    Ok((path, file))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_round_trip_and_pin() {
        let dir = tempfile::tempdir().unwrap();
        let store = SshProfileStore::open(dir.path()).unwrap();
        let profile = SshProfile::new(
            "Servidor",
            "srv.empresa.example",
            "maria",
            SshAuthMethod::Password,
        );
        store.save(&profile).unwrap();
        assert_eq!(store.find("servidor").unwrap(), profile);
        let pin = HostKeyPin {
            algorithm: "ssh-ed25519".to_owned(),
            sha256: "ab".repeat(32),
        };
        let pinned = store.pin_host_key(profile.id, pin.clone()).unwrap();
        assert_eq!(pinned.host_key, Some(pin));
        assert_eq!(store.forget_host_key(profile.id).unwrap().host_key, None);
        store.delete(profile.id).unwrap();
        assert!(matches!(
            store.get(profile.id),
            Err(StoreError::NotFound(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let store = SshProfileStore::open(dir.path()).unwrap();
        let profile = SshProfile::new("x", "10.0.0.1", "root", SshAuthMethod::PrivateKey);
        store.save(&profile).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.path().join("ssh-profiles")), 0o700);
        assert_eq!(mode(&store.path(profile.id)), 0o600);
    }

    #[test]
    fn validation_rejects_injection_prone_values() {
        let base = SshProfile::new("x", "host.example", "user", SshAuthMethod::Password);
        let mut bad = base.clone();
        bad.host = "user@host".to_owned();
        assert!(bad.validate().is_err());
        let mut bad = base.clone();
        bad.term = "xterm\nrm".to_owned();
        assert!(bad.validate().is_err());
        let mut bad = base.clone();
        bad.username = "a\u{7}b".to_owned();
        assert!(bad.validate().is_err());
        let mut ok = base;
        ok.host = "fe80::1%eth0".to_owned();
        ok.validate().unwrap();
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let json = serde_json::to_string(&SshProfile::new("x", "h", "u", SshAuthMethod::Password))
            .unwrap()
            .replace("\"term\"", "\"password\":\"x\",\"term\"");
        assert!(serde_json::from_str::<SshProfile>(&json).is_err());
    }
}
