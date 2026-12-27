use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use everydesk_core::cert::normalize_fingerprint;
use everydesk_core::profile::{ConnectionProfile, ProfileError};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::settings::{ClientSettings, SettingsError};

#[derive(Debug, thiserror::Error)]
pub enum RepoError {
    #[error("E/S em {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("perfil inválido: {0}")]
    Invalid(#[from] ProfileError),
    #[error("configuração inválida: {0}")]
    InvalidSettings(#[from] SettingsError),
    #[error("arquivo malformado {path}: {detail}")]
    Malformed { path: PathBuf, detail: String },
    #[error("perfil não encontrado: {0}")]
    NotFound(String),
    #[error("mais de um perfil com o nome {0}; use o id")]
    Ambiguous(String),
    #[error("impressão SHA-256 inválida")]
    InvalidFingerprint,
    #[error("diretório de configuração do usuário indisponível")]
    NoConfigDir,
}

/// Perfis em JSON no diretório de configuração do usuário, um arquivo por perfil. Perfis nunca
/// têm segredos; as impressões fixadas do gateway e o vínculo com os destinos do Control Plane
/// ficam ao lado porque o perfil do core ainda não tem campo para eles.
#[derive(Debug, Clone)]
pub struct ProfileRepository {
    root: PathBuf,
}

#[derive(Debug, Serialize, Deserialize)]
struct ExportEnvelope {
    format: String,
    version: u32,
    profile: ConnectionProfile,
}

const EXPORT_FORMAT: &str = "everydesk-profile";

impl ProfileRepository {
    pub fn open_default() -> Result<Self, RepoError> {
        let dirs = directories::ProjectDirs::from("org", "EveryDesk", "EveryDesk")
            .ok_or(RepoError::NoConfigDir)?;
        Self::open(dirs.config_dir())
    }

    pub fn open(root: impl Into<PathBuf>) -> Result<Self, RepoError> {
        let repo = Self { root: root.into() };
        create_private_dir(&repo.profiles_dir())?;
        Ok(repo)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn profiles_dir(&self) -> PathBuf {
        self.root.join("profiles")
    }

    fn profile_path(&self, id: Uuid) -> PathBuf {
        self.profiles_dir().join(format!("{id}.json"))
    }

    fn settings_path(&self) -> PathBuf {
        self.root.join("settings.json")
    }

    fn gateway_pins_path(&self) -> PathBuf {
        self.root.join("gateway-pins.json")
    }

    fn cp_profiles_path(&self) -> PathBuf {
        self.root.join("cp-profiles.json")
    }

    /// Arquivos ilegíveis são ignorados com aviso para que um perfil corrompido não esconda os demais.
    pub fn list(&self) -> Result<Vec<ConnectionProfile>, RepoError> {
        let dir = self.profiles_dir();
        let entries = fs::read_dir(&dir).map_err(|source| RepoError::Io {
            path: dir.clone(),
            source,
        })?;
        let mut profiles = Vec::new();
        for entry in entries {
            let path = entry
                .map_err(|source| RepoError::Io {
                    path: dir.clone(),
                    source,
                })?
                .path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            match read_profile(&path) {
                Ok(profile) => profiles.push(profile),
                Err(e) => tracing::warn!(arquivo = %path.display(), erro = %e, "perfil ignorado"),
            }
        }
        profiles.sort_by_cached_key(|p| p.name.to_lowercase());
        Ok(profiles)
    }

    pub fn get(&self, id: Uuid) -> Result<ConnectionProfile, RepoError> {
        let path = self.profile_path(id);
        if !path.exists() {
            return Err(RepoError::NotFound(id.to_string()));
        }
        read_profile(&path)
    }

    /// Aceita o id ou o nome exato (sem diferenciar maiúsculas).
    pub fn find(&self, needle: &str) -> Result<ConnectionProfile, RepoError> {
        if let Ok(id) = Uuid::parse_str(needle.trim()) {
            return self.get(id);
        }
        let mut matches = self
            .list()?
            .into_iter()
            .filter(|p| p.name.eq_ignore_ascii_case(needle.trim()));
        match (matches.next(), matches.next()) {
            (Some(profile), None) => Ok(profile),
            (Some(_), Some(_)) => Err(RepoError::Ambiguous(needle.to_owned())),
            (None, _) => Err(RepoError::NotFound(needle.to_owned())),
        }
    }

    pub fn save(&self, profile: &ConnectionProfile) -> Result<(), RepoError> {
        profile.validate()?;
        write_json(&self.profile_path(profile.id), profile)
    }

    pub fn remove(&self, id: Uuid) -> Result<(), RepoError> {
        let path = self.profile_path(id);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(RepoError::NotFound(id.to_string()));
            }
            Err(source) => return Err(RepoError::Io { path, source }),
        }
        let mut pins = self.gateway_pins()?;
        if pins.remove(&id).is_some() {
            write_json(&self.gateway_pins_path(), &pins)?;
        }
        let mut bindings = self.cp_profiles()?;
        let before = bindings.len();
        bindings.retain(|_, profile| *profile != id);
        if bindings.len() != before {
            write_json(&self.cp_profiles_path(), &bindings)?;
        }
        Ok(())
    }

    /// Exportação sem segredos: o perfil não os contém por construção.
    pub fn export_json(&self, id: Uuid) -> Result<String, RepoError> {
        let mut profile = self.get(id)?;
        // A câmera escolhida é desta máquina, e o caminho dela pode levar o número de série.
        profile.camera.device = None;
        let envelope = ExportEnvelope {
            format: EXPORT_FORMAT.to_owned(),
            version: 1,
            profile,
        };
        serde_json::to_string_pretty(&envelope).map_err(|e| RepoError::Malformed {
            path: self.profile_path(id),
            detail: e.to_string(),
        })
    }

    /// Importa com id novo, para nunca sobrescrever um perfil local por acidente.
    pub fn import_json(&self, json: &str) -> Result<ConnectionProfile, RepoError> {
        let profile = Self::parse_export(json)?;
        self.save(&profile)?;
        Ok(profile)
    }

    /// Lê o arquivo exportado sem gravar, já com id novo: quem importa confere a política antes.
    pub fn parse_export(json: &str) -> Result<ConnectionProfile, RepoError> {
        let malformed = |detail: String| RepoError::Malformed {
            path: PathBuf::from("<importação>"),
            detail,
        };
        let envelope: ExportEnvelope =
            serde_json::from_str(json).map_err(|e| malformed(e.to_string()))?;
        if envelope.format != EXPORT_FORMAT || envelope.version != 1 {
            return Err(malformed("formato de exportação desconhecido".to_owned()));
        }
        let mut profile = envelope.profile;
        profile.id = Uuid::new_v4();
        Ok(profile)
    }

    pub fn load_settings(&self) -> Result<ClientSettings, RepoError> {
        let path = self.settings_path();
        let settings: ClientSettings = match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| RepoError::Malformed {
                path: path.clone(),
                detail: e.to_string(),
            })?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => ClientSettings::default(),
            Err(source) => return Err(RepoError::Io { path, source }),
        };
        settings.validate()?;
        Ok(settings)
    }

    pub fn save_settings(&self, settings: &ClientSettings) -> Result<(), RepoError> {
        settings.validate()?;
        write_json(&self.settings_path(), settings)
    }

    pub fn gateway_pin(&self, profile_id: Uuid) -> Result<Option<String>, RepoError> {
        Ok(self.gateway_pins()?.remove(&profile_id))
    }

    pub fn set_gateway_pin(&self, profile_id: Uuid, sha256: &str) -> Result<(), RepoError> {
        let fingerprint = normalize_fingerprint(sha256);
        if fingerprint.len() != 64 {
            return Err(RepoError::InvalidFingerprint);
        }
        let mut pins = self.gateway_pins()?;
        pins.insert(profile_id, fingerprint);
        write_json(&self.gateway_pins_path(), &pins)
    }

    fn gateway_pins(&self) -> Result<BTreeMap<Uuid, String>, RepoError> {
        let path = self.gateway_pins_path();
        match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| RepoError::Malformed {
                path,
                detail: e.to_string(),
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(source) => Err(RepoError::Io { path, source }),
        }
    }

    /// Perfil (e conta lembrada) de um destino do Control Plane, pelo par que o CP atribui. Nome,
    /// endereço e porta são anunciados pelo próprio host e se repetem entre dispositivos.
    pub fn cp_profile(
        &self,
        host_device_id: Uuid,
        endpoint_id: Uuid,
    ) -> Result<Option<ConnectionProfile>, RepoError> {
        let id = self
            .cp_profiles()?
            .remove(&format!("{host_device_id}/{endpoint_id}"));
        // Perfil apagado ou ilegível: o destino ganha perfil novo e a conta volta a ser pedida.
        Ok(id.and_then(|id| self.get(id).ok()))
    }

    pub fn set_cp_profile(
        &self,
        host_device_id: Uuid,
        endpoint_id: Uuid,
        profile_id: Uuid,
    ) -> Result<(), RepoError> {
        let mut bindings = self.cp_profiles()?;
        bindings.insert(format!("{host_device_id}/{endpoint_id}"), profile_id);
        write_json(&self.cp_profiles_path(), &bindings)
    }

    fn cp_profiles(&self) -> Result<BTreeMap<String, Uuid>, RepoError> {
        let path = self.cp_profiles_path();
        match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| RepoError::Malformed {
                path,
                detail: e.to_string(),
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(source) => Err(RepoError::Io { path, source }),
        }
    }
}

fn read_profile(path: &Path) -> Result<ConnectionProfile, RepoError> {
    let text = fs::read_to_string(path).map_err(|source| RepoError::Io {
        path: path.to_owned(),
        source,
    })?;
    let profile: ConnectionProfile =
        serde_json::from_str(&text).map_err(|e| RepoError::Malformed {
            path: path.to_owned(),
            detail: e.to_string(),
        })?;
    profile.validate()?;
    Ok(profile)
}

/// Escreve num temporário no mesmo diretório e renomeia: um leitor concorrente ou uma queda de
/// energia veem o arquivo antigo ou o novo, nunca um pela metade.
fn write_json(path: &Path, value: &impl Serialize) -> Result<(), RepoError> {
    let io_error = |source| RepoError::Io {
        path: path.to_owned(),
        source,
    };
    let dir = path.parent().unwrap_or(Path::new("."));
    create_private_dir(dir)?;
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|e| RepoError::Malformed {
        path: path.to_owned(),
        detail: e.to_string(),
    })?;
    bytes.push(b'\n');
    // O tempfile já nasce com permissão 0600 no Unix: hosts e contas são dados pessoais.
    let mut temp = tempfile::Builder::new()
        .prefix(".everydesk-")
        .suffix(".tmp")
        .tempfile_in(dir)
        .map_err(io_error)?;
    temp.write_all(&bytes).map_err(io_error)?;
    temp.as_file().sync_all().map_err(io_error)?;
    temp.persist(path).map_err(|e| io_error(e.error))?;
    sync_dir(dir).map_err(io_error)
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

fn create_private_dir(dir: &Path) -> Result<(), RepoError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|source| RepoError::Io {
        path: dir.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use everydesk_core::Identity;
    use everydesk_core::cert::CertPolicy;
    use everydesk_core::profile::RoutePreference;

    use super::*;

    fn repo() -> (tempfile::TempDir, ProfileRepository) {
        let dir = tempfile::tempdir().unwrap();
        let repo = ProfileRepository::open(dir.path().join("cfg")).unwrap();
        (dir, repo)
    }

    #[test]
    fn save_list_get_find_remove() {
        let (_dir, repo) = repo();
        let mut a = ConnectionProfile::new("Escritório", "pc.empresa.example");
        a.host_account = Some(Identity::parse("CORP\\maria").unwrap());
        let b = ConnectionProfile::new("casa", "192.168.0.10");
        repo.save(&a).unwrap();
        repo.save(&b).unwrap();

        let names: Vec<_> = repo.list().unwrap().into_iter().map(|p| p.name).collect();
        assert_eq!(names, vec!["casa", "Escritório"]);
        assert_eq!(repo.get(a.id).unwrap(), a);
        assert_eq!(repo.find("escritório").unwrap().id, a.id);
        assert_eq!(repo.find(&b.id.to_string()).unwrap().id, b.id);

        repo.remove(a.id).unwrap();
        assert!(matches!(repo.get(a.id), Err(RepoError::NotFound(_))));
        assert!(matches!(repo.remove(a.id), Err(RepoError::NotFound(_))));
    }

    #[test]
    fn invalid_profile_is_never_written() {
        let (_dir, repo) = repo();
        let mut p = ConnectionProfile::new("x", "host.example");
        p.route = RoutePreference::GatewayAlways;
        p.gateway_reuse_host_credentials = true;
        assert!(matches!(repo.save(&p), Err(RepoError::Invalid(_))));
        assert!(repo.list().unwrap().is_empty());
    }

    #[test]
    fn writes_are_atomic_and_private() {
        let (_dir, repo) = repo();
        let p = ConnectionProfile::new("x", "host.example");
        repo.save(&p).unwrap();
        repo.save(&p).unwrap();
        let leftovers: Vec<_> = fs::read_dir(repo.profiles_dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(repo.profile_path(p.id))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "perfil legível por outros usuários");
        }
    }

    #[test]
    fn corrupted_file_does_not_hide_other_profiles() {
        let (_dir, repo) = repo();
        let p = ConnectionProfile::new("ok", "host.example");
        repo.save(&p).unwrap();
        fs::write(
            repo.profiles_dir().join(format!("{}.json", Uuid::new_v4())),
            "{",
        )
        .unwrap();
        assert_eq!(repo.list().unwrap().len(), 1);
    }

    #[test]
    fn export_round_trips_with_new_id_and_no_secret_fields() {
        let (_dir, repo) = repo();
        let mut p = ConnectionProfile::new("exportável", "host.example");
        p.cert_policy = CertPolicy::Pinned {
            sha256: "ab".repeat(32),
        };
        p.camera.enabled = true;
        p.camera.device = Some("/dev/v4l/by-id/usb-Webcam_SN12345-video-index0".to_owned());
        repo.save(&p).unwrap();
        let json = repo.export_json(p.id).unwrap();
        let lowered = json.to_lowercase();
        assert!(!lowered.contains("password") && !lowered.contains("senha"));
        assert!(!json.contains("SN12345"));
        let imported = repo.import_json(&json).unwrap();
        assert_ne!(imported.id, p.id);
        assert_eq!(imported.cert_policy, p.cert_policy);
        assert!(imported.camera.enabled && imported.camera.device.is_none());
    }

    #[test]
    fn settings_default_when_missing_and_persist() {
        let (_dir, repo) = repo();
        let mut settings = repo.load_settings().unwrap();
        assert_eq!(settings, ClientSettings::default());
        settings
            .internal_networks
            .push("10.0.0.0/8".parse().unwrap());
        repo.save_settings(&settings).unwrap();
        assert_eq!(repo.load_settings().unwrap(), settings);
    }

    #[test]
    fn gateway_pins_are_normalized_and_removed_with_profile() {
        let (_dir, repo) = repo();
        let p = ConnectionProfile::new("gw", "host.example");
        repo.save(&p).unwrap();
        let formatted = "AB:".repeat(31) + "AB";
        repo.set_gateway_pin(p.id, &formatted).unwrap();
        assert_eq!(repo.gateway_pin(p.id).unwrap(), Some("ab".repeat(32)));
        assert!(matches!(
            repo.set_gateway_pin(p.id, "zz"),
            Err(RepoError::InvalidFingerprint)
        ));
        repo.remove(p.id).unwrap();
        assert_eq!(repo.gateway_pin(p.id).unwrap(), None);
    }

    #[test]
    fn cp_profile_is_bound_to_the_cp_pair_and_removed_with_the_profile() {
        let (_dir, repo) = repo();
        let (host, endpoint) = (Uuid::new_v4(), Uuid::new_v4());
        let p = ConnectionProfile::new("fedora · privado", "fedora");
        repo.save(&p).unwrap();
        assert_eq!(repo.cp_profile(host, endpoint).unwrap(), None);
        repo.set_cp_profile(host, endpoint, p.id).unwrap();
        assert_eq!(repo.cp_profile(host, endpoint).unwrap(), Some(p.clone()));
        assert_eq!(repo.cp_profile(Uuid::new_v4(), endpoint).unwrap(), None);
        repo.remove(p.id).unwrap();
        assert_eq!(repo.cp_profile(host, endpoint).unwrap(), None);
        assert_eq!(
            fs::read_to_string(repo.cp_profiles_path()).unwrap().trim(),
            "{}"
        );
    }
}
