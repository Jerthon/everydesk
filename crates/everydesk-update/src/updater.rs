//! Orquestração: verificação do manifesto, staging, aplicação, pós-verificação e rollback.
//!
//! O estado fica em `state_dir/update-state.json`; os pacotes da versão atual e da anterior ficam em
//! `state_dir/packages/` para o rollback reinstalar sem depender da rede.

use std::fs;
use std::path::{Path, PathBuf};

use semver::Version;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::installer::Installer;
use crate::manifest::ArtifactKind;
#[cfg(feature = "net")]
use crate::manifest::{Decision, Expectation, Manifest};
use crate::{ReleaseKeys, UpdateError};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdaterConfig {
    pub product: String,
    pub channel: String,
    pub platform: String,
    pub kind: ArtifactKind,
    pub manifest_url: String,
    pub state_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedPackage {
    pub version: Version,
    pub file: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    pub from: Version,
    pub to: Version,
    pub staged_file: String,
    pub sha256: String,
    pub started_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UpdateState {
    /// Pacote da versão instalada pelo atualizador; ausente enquanto só houve instalação manual, e por
    /// isso a primeira atualização não tem para onde voltar.
    pub installed: Option<CachedPackage>,
    pub previous: Option<CachedPackage>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_published_at: Option<OffsetDateTime>,
    /// Versão revertida pelo administrador: não volta a ser oferecida até sair uma maior.
    pub blocked_version: Option<Version>,
    /// Aplicação em andamento; sobrevive a queda do processo para `recover` concluir ou desfazer.
    pub pending: Option<Pending>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedPackage {
    pub version: Version,
    pub path: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ApplyOutcome {
    Applied {
        version: Version,
        reboot_required: bool,
    },
    /// A pós-verificação falhou e o pacote anterior em cache foi reinstalado.
    RolledBack { to: Version, cause: String },
    /// A instalação falhou e o Windows Installer desfez a própria transação: nada mudou.
    Kept { version: Version, cause: String },
}

/// Versão que o produto instalado informa (`--version`), lida pelo chamador.
pub type InstalledVersion<'a> = &'a dyn Fn() -> Option<Version>;

#[derive(Debug)]
pub struct Updater<I> {
    config: UpdaterConfig,
    // Sem a feature `net` não há manifesto a verificar; o build sem rede existe só para checar o
    // instalador do Windows a partir do Linux.
    #[cfg_attr(not(feature = "net"), allow(dead_code))]
    keys: ReleaseKeys,
    installer: I,
}

impl<I: Installer> Updater<I> {
    pub fn new(config: UpdaterConfig, keys: ReleaseKeys, installer: I) -> Self {
        Self {
            config,
            keys,
            installer,
        }
    }

    pub fn config(&self) -> &UpdaterConfig {
        &self.config
    }

    fn state_path(&self) -> PathBuf {
        self.config.state_dir.join("update-state.json")
    }

    fn packages_dir(&self) -> PathBuf {
        self.config.state_dir.join("packages")
    }

    fn staging_dir(&self) -> PathBuf {
        self.config.state_dir.join("staging")
    }

    fn log_path(&self, version: &Version, label: &str) -> PathBuf {
        self.config
            .state_dir
            .join("logs")
            .join(format!("{label}-{version}.log"))
    }

    /// Nome derivado só de campos validados (slug + semver): nada vindo da URL entra no caminho.
    #[cfg_attr(not(feature = "net"), allow(dead_code))]
    fn package_file(&self, version: &Version) -> String {
        format!(
            "{}-{}-{}.{}",
            self.config.product,
            version,
            self.config.platform,
            self.config.kind.extension()
        )
    }

    pub fn load_state(&self) -> Result<UpdateState, UpdateError> {
        match fs::read(self.state_path()) {
            Ok(data) => serde_json::from_slice(&data).map_err(|e| {
                UpdateError::Invalid(format!("estado do atualizador corrompido: {e}"))
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(UpdateState::default()),
            Err(e) => Err(e.into()),
        }
    }

    fn save_state(&self, state: &UpdateState) -> Result<(), UpdateError> {
        create_private_dir(&self.config.state_dir)?;
        let data =
            serde_json::to_vec_pretty(state).map_err(|e| UpdateError::Invalid(e.to_string()))?;
        crate::write_atomic(&self.state_path(), &data, 0o600)?;
        Ok(())
    }

    /// Busca e verifica o manifesto; o `published_at` aceito vira piso contra replay.
    #[cfg(feature = "net")]
    pub async fn check(
        &self,
        client: &reqwest::Client,
        current: &Version,
    ) -> Result<(Manifest, Decision), UpdateError> {
        let manifest =
            crate::manifest::fetch_verified(client, &self.config.manifest_url, &self.keys).await?;
        let mut state = self.load_state()?;
        let decision = manifest.evaluate(&Expectation {
            product: &self.config.product,
            channel: &self.config.channel,
            current,
            now: OffsetDateTime::now_utc(),
            last_published_at: state.last_published_at,
        })?;
        let decision = match decision {
            Decision::Update { version, .. }
                if state
                    .blocked_version
                    .as_ref()
                    .is_some_and(|b| &version <= b) =>
            {
                Decision::UpToDate
            }
            other => other,
        };
        if state
            .last_published_at
            .is_none_or(|last| manifest.published_at > last)
        {
            state.last_published_at = Some(manifest.published_at);
            self.save_state(&state)?;
        }
        Ok((manifest, decision))
    }

    #[cfg(feature = "net")]
    pub async fn stage(
        &self,
        client: &reqwest::Client,
        manifest: &Manifest,
        decision: &Decision,
    ) -> Result<StagedPackage, UpdateError> {
        let version = match decision {
            Decision::Update { version, .. } | Decision::Rollback { version, .. } => version,
            Decision::UpToDate => {
                return Err(UpdateError::Invalid("nada a instalar".to_owned()));
            }
        };
        let artifact = manifest
            .artifact_for(&self.config.platform, self.config.kind)
            .ok_or_else(|| UpdateError::NoArtifact(self.config.platform.clone()))?;
        create_private_dir(&self.config.state_dir)?;
        let path = self.staging_dir().join(self.package_file(version));
        crate::fetch::download_verified(
            client,
            &artifact.url,
            &path,
            artifact.size,
            &artifact.sha256,
        )
        .await?;
        Ok(StagedPackage {
            version: version.clone(),
            path,
            sha256: artifact.sha256.clone(),
        })
    }

    pub fn apply(
        &self,
        staged: &StagedPackage,
        current: &Version,
        installed_version: InstalledVersion<'_>,
    ) -> Result<ApplyOutcome, UpdateError> {
        let mut state = self.load_state()?;
        let staged_file = file_name(&staged.path)?;
        state.pending = Some(Pending {
            from: current.clone(),
            to: staged.version.clone(),
            staged_file,
            sha256: staged.sha256.clone(),
            started_at: crate::now_rfc3339(),
        });
        self.save_state(&state)?;
        create_private_dir(&self.config.state_dir.join("logs"))?;
        let result = self
            .installer
            .install(&staged.path, &self.log_path(&staged.version, "install"))
            .and_then(|status| {
                post_check(&staged.version, installed_version)?;
                Ok(status)
            });
        match result {
            Ok(status) => {
                self.commit(&mut state, staged)?;
                Ok(ApplyOutcome::Applied {
                    version: staged.version.clone(),
                    reboot_required: status.reboot_required,
                })
            }
            Err(cause) => self.undo(&mut state, current, installed_version, cause),
        }
    }

    /// Reinstala o pacote anterior em cache (rollback pedido pelo administrador).
    pub fn rollback(
        &self,
        installed_version: InstalledVersion<'_>,
    ) -> Result<ApplyOutcome, UpdateError> {
        let mut state = self.load_state()?;
        let previous = state
            .previous
            .clone()
            .ok_or(UpdateError::NothingToRollback)?;
        self.reinstall(&previous, installed_version)?;
        state.blocked_version = state.installed.take().map(|p| p.version);
        state.installed = Some(previous.clone());
        state.previous = None;
        state.pending = None;
        self.save_state(&state)?;
        self.prune(&state);
        Ok(ApplyOutcome::RolledBack {
            to: previous.version,
            cause: "rollback pedido pelo administrador".to_owned(),
        })
    }

    /// Conclui ou desfaz uma aplicação interrompida (queda do processo ou reinício no meio do msiexec).
    pub fn recover(
        &self,
        installed_version: InstalledVersion<'_>,
    ) -> Result<Option<ApplyOutcome>, UpdateError> {
        let mut state = self.load_state()?;
        let Some(pending) = state.pending.clone() else {
            return Ok(None);
        };
        match installed_version() {
            Some(found) if found == pending.to => {
                let staged = StagedPackage {
                    version: pending.to.clone(),
                    path: self.staging_dir().join(&pending.staged_file),
                    sha256: pending.sha256.clone(),
                };
                if file_matches(&staged.path, &staged.sha256) {
                    self.commit(&mut state, &staged)?;
                } else {
                    // Instalou, mas o pacote sumiu do staging: sem cache não há rollback a partir daqui.
                    state.previous = state.installed.take();
                    state.pending = None;
                    self.save_state(&state)?;
                }
                Ok(Some(ApplyOutcome::Applied {
                    version: pending.to,
                    reboot_required: false,
                }))
            }
            Some(found) if found == pending.from => {
                state.pending = None;
                self.save_state(&state)?;
                let _ = fs::remove_file(self.staging_dir().join(&pending.staged_file));
                Ok(Some(ApplyOutcome::Kept {
                    version: found,
                    cause: "aplicação interrompida antes de instalar".to_owned(),
                }))
            }
            _ => self
                .undo(
                    &mut state,
                    &pending.from,
                    installed_version,
                    UpdateError::Install(
                        "aplicação interrompida em estado desconhecido".to_owned(),
                    ),
                )
                .map(Some),
        }
    }

    fn commit(&self, state: &mut UpdateState, staged: &StagedPackage) -> Result<(), UpdateError> {
        let file = file_name(&staged.path)?;
        create_private_dir(&self.packages_dir())?;
        fs::rename(&staged.path, self.packages_dir().join(&file))?;
        state.previous = state.installed.take();
        state.installed = Some(CachedPackage {
            version: staged.version.clone(),
            file,
            sha256: staged.sha256.clone(),
        });
        state.pending = None;
        if state
            .blocked_version
            .as_ref()
            .is_some_and(|b| b < &staged.version)
        {
            state.blocked_version = None;
        }
        self.save_state(state)?;
        self.prune(state);
        Ok(())
    }

    /// Falha na instalação ou na pós-verificação. Se a versão anterior continua em uso, o Windows
    /// Installer já desfez tudo; se não, reinstala o pacote anterior em cache.
    fn undo(
        &self,
        state: &mut UpdateState,
        current: &Version,
        installed_version: InstalledVersion<'_>,
        cause: UpdateError,
    ) -> Result<ApplyOutcome, UpdateError> {
        let staged = state.pending.as_ref().map(|p| p.staged_file.clone());
        let finish = |state: &mut UpdateState| -> Result<(), UpdateError> {
            state.pending = None;
            self.save_state(state)?;
            if let Some(file) = &staged {
                let _ = fs::remove_file(self.staging_dir().join(file));
            }
            Ok(())
        };
        if installed_version().as_ref() == Some(current) {
            finish(state)?;
            return Ok(ApplyOutcome::Kept {
                version: current.clone(),
                cause: cause.to_string(),
            });
        }
        match state.installed.clone() {
            Some(package) if &package.version == current => {
                self.reinstall(&package, installed_version)?;
                finish(state)?;
                Ok(ApplyOutcome::RolledBack {
                    to: package.version,
                    cause: cause.to_string(),
                })
            }
            // Sem pacote anterior em cache: mantém `pending` para diagnóstico e devolve a causa.
            _ => Err(cause),
        }
    }

    fn reinstall(
        &self,
        package: &CachedPackage,
        installed_version: InstalledVersion<'_>,
    ) -> Result<(), UpdateError> {
        let path = self.packages_dir().join(&package.file);
        // O cache fica sob o diretório do atualizador, mas um pacote alterado ali ainda seria executado
        // com privilégio de instalação: confere o hash gravado no estado antes.
        if !file_matches(&path, &package.sha256) {
            return Err(UpdateError::Integrity);
        }
        create_private_dir(&self.config.state_dir.join("logs"))?;
        self.installer
            .install(&path, &self.log_path(&package.version, "rollback"))?;
        post_check(&package.version, installed_version)
    }

    fn prune(&self, state: &UpdateState) {
        let keep: Vec<&str> = [&state.installed, &state.previous]
            .into_iter()
            .flatten()
            .map(|p| p.file.as_str())
            .collect();
        if let Ok(entries) = fs::read_dir(self.packages_dir()) {
            for entry in entries.filter_map(Result::ok) {
                let name = entry.file_name();
                if !keep.iter().any(|k| name.to_str() == Some(*k)) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

fn post_check(
    expected: &Version,
    installed_version: InstalledVersion<'_>,
) -> Result<(), UpdateError> {
    match installed_version() {
        Some(found) if &found == expected => Ok(()),
        found => Err(UpdateError::PostCheck {
            expected: expected.to_string(),
            found: found.map_or_else(|| "desconhecida".to_owned(), |v| v.to_string()),
        }),
    }
}

fn file_name(path: &Path) -> Result<String, UpdateError> {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or_else(|| UpdateError::Invalid(format!("caminho sem nome: {}", path.display())))
}

fn file_matches(path: &Path, sha256: &str) -> bool {
    fs::read(path).is_ok_and(|data| crate::sha256_hex(&data) == sha256)
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        // No Windows o diretório herda a ACL de %ProgramData%\EveryDesk, restrita pelo instalador.
        fs::create_dir_all(dir)
    }
}

/// Primeira versão semver na saída de `--version` (aceita prefixo `v`).
pub fn version_from_output(text: &str) -> Option<Version> {
    text.split_whitespace()
        .map(|t| t.trim_start_matches('v'))
        .find_map(|t| Version::parse(t).ok())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::*;
    use crate::installer::InstallStatus;

    /// Instalador falso: registra o que instalou e simula a versão resultante.
    /// Versão que fica instalada ao aplicar cada arquivo (simula pacote quebrado).
    type ForcedResults = Rc<RefCell<Vec<(String, Option<Version>)>>>;

    #[derive(Clone)]
    struct FakeInstaller {
        installed: Rc<RefCell<Option<Version>>>,
        calls: Rc<RefCell<Vec<String>>>,
        result_for: ForcedResults,
        fail: Rc<RefCell<bool>>,
    }

    impl FakeInstaller {
        fn new(start: &str) -> Self {
            Self {
                installed: Rc::new(RefCell::new(Some(Version::parse(start).unwrap()))),
                calls: Rc::default(),
                result_for: Rc::default(),
                fail: Rc::default(),
            }
        }

        fn version(&self) -> Option<Version> {
            self.installed.borrow().clone()
        }
    }

    impl Installer for FakeInstaller {
        fn install(&self, package: &Path, log: &Path) -> Result<InstallStatus, UpdateError> {
            let name = package.file_name().unwrap().to_string_lossy().into_owned();
            self.calls.borrow_mut().push(name.clone());
            assert!(log.parent().unwrap().exists());
            if *self.fail.borrow() {
                return Err(UpdateError::Install("msiexec saiu com 1603".into()));
            }
            let forced = self
                .result_for
                .borrow()
                .iter()
                .find(|(f, _)| *f == name)
                .map(|(_, v)| v.clone());
            let version = forced.unwrap_or_else(|| version_from_output(&name.replace('-', " ")));
            *self.installed.borrow_mut() = version;
            Ok(InstallStatus {
                reboot_required: false,
            })
        }
    }

    fn updater(dir: &Path, installer: FakeInstaller) -> Updater<FakeInstaller> {
        Updater::new(
            UpdaterConfig {
                product: "everydesk-agent-win".into(),
                channel: "stable".into(),
                platform: "windows-x86_64".into(),
                kind: ArtifactKind::Msi,
                manifest_url: "https://updates.example/stable/manifest.json".into(),
                state_dir: dir.to_path_buf(),
            },
            ReleaseKeys::new(),
            installer,
        )
    }

    fn stage_file(u: &Updater<FakeInstaller>, version: &str) -> StagedPackage {
        let version = Version::parse(version).unwrap();
        let path = u.staging_dir().join(u.package_file(&version));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let content = format!("msi {version}");
        fs::write(&path, &content).unwrap();
        StagedPackage {
            version,
            path,
            sha256: crate::sha256_hex(content.as_bytes()),
        }
    }

    #[test]
    fn apply_commit_and_manual_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let fake = FakeInstaller::new("1.0.0");
        let u = updater(dir.path(), fake.clone());
        let probe = || fake.version();

        let s1 = stage_file(&u, "1.1.0");
        let out = u.apply(&s1, &Version::new(1, 0, 0), &probe).unwrap();
        assert!(matches!(out, ApplyOutcome::Applied { .. }));
        // Primeira atualização após instalação manual: ainda não há anterior em cache.
        assert!(matches!(
            u.rollback(&probe),
            Err(UpdateError::NothingToRollback)
        ));

        let s2 = stage_file(&u, "1.2.0");
        u.apply(&s2, &Version::new(1, 1, 0), &probe).unwrap();
        let state = u.load_state().unwrap();
        assert_eq!(
            state.installed.as_ref().unwrap().version,
            Version::new(1, 2, 0)
        );
        assert_eq!(
            state.previous.as_ref().unwrap().version,
            Version::new(1, 1, 0)
        );
        assert!(state.pending.is_none());

        let out = u.rollback(&probe).unwrap();
        assert_eq!(
            out,
            ApplyOutcome::RolledBack {
                to: Version::new(1, 1, 0),
                cause: "rollback pedido pelo administrador".into()
            }
        );
        assert_eq!(fake.version(), Some(Version::new(1, 1, 0)));
        let state = u.load_state().unwrap();
        assert_eq!(state.blocked_version, Some(Version::new(1, 2, 0)));
        // O pacote da versão revertida sai do cache.
        let files: Vec<_> = fs::read_dir(u.packages_dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(files, vec![u.package_file(&Version::new(1, 1, 0))]);
    }

    #[test]
    fn failed_post_check_reinstalls_previous_package() {
        let dir = tempfile::tempdir().unwrap();
        let fake = FakeInstaller::new("1.0.0");
        let u = updater(dir.path(), fake.clone());
        let probe = || fake.version();
        u.apply(&stage_file(&u, "1.1.0"), &Version::new(1, 0, 0), &probe)
            .unwrap();

        // O pacote 1.2.0 "instala" mas o produto continua reportando outra versão.
        let s2 = stage_file(&u, "1.2.0");
        let broken = s2.path.file_name().unwrap().to_string_lossy().into_owned();
        fake.result_for
            .borrow_mut()
            .push((broken, Some(Version::new(9, 9, 9))));
        let out = u.apply(&s2, &Version::new(1, 1, 0), &probe).unwrap();
        assert!(
            matches!(out, ApplyOutcome::RolledBack { ref to, .. } if *to == Version::new(1, 1, 0))
        );
        assert_eq!(fake.version(), Some(Version::new(1, 1, 0)));
        assert!(u.load_state().unwrap().pending.is_none());
        assert!(!s2.path.exists());
    }

    #[test]
    fn installer_failure_keeps_current_version() {
        let dir = tempfile::tempdir().unwrap();
        let fake = FakeInstaller::new("1.0.0");
        let u = updater(dir.path(), fake.clone());
        let probe = || fake.version();
        *fake.fail.borrow_mut() = true;
        let out = u
            .apply(&stage_file(&u, "1.1.0"), &Version::new(1, 0, 0), &probe)
            .unwrap();
        assert!(
            matches!(out, ApplyOutcome::Kept { ref version, .. } if *version == Version::new(1, 0, 0))
        );
        assert!(u.load_state().unwrap().pending.is_none());
    }

    #[test]
    fn tampered_cache_is_not_reinstalled() {
        let dir = tempfile::tempdir().unwrap();
        let fake = FakeInstaller::new("1.0.0");
        let u = updater(dir.path(), fake.clone());
        let probe = || fake.version();
        u.apply(&stage_file(&u, "1.1.0"), &Version::new(1, 0, 0), &probe)
            .unwrap();
        u.apply(&stage_file(&u, "1.2.0"), &Version::new(1, 1, 0), &probe)
            .unwrap();
        let previous = u.load_state().unwrap().previous.unwrap();
        fs::write(u.packages_dir().join(&previous.file), "adulterado").unwrap();
        assert!(matches!(u.rollback(&probe), Err(UpdateError::Integrity)));
        assert_eq!(fake.version(), Some(Version::new(1, 2, 0)));
    }

    #[test]
    fn recover_completes_or_discards_interrupted_apply() {
        let dir = tempfile::tempdir().unwrap();
        let fake = FakeInstaller::new("1.0.0");
        let u = updater(dir.path(), fake.clone());
        let probe = || fake.version();

        // Queda depois do msiexec: o produto já está na versão nova.
        let s1 = stage_file(&u, "1.1.0");
        let mut state = u.load_state().unwrap();
        state.pending = Some(Pending {
            from: Version::new(1, 0, 0),
            to: Version::new(1, 1, 0),
            staged_file: s1.path.file_name().unwrap().to_string_lossy().into_owned(),
            sha256: s1.sha256.clone(),
            started_at: crate::now_rfc3339(),
        });
        u.save_state(&state).unwrap();
        *fake.installed.borrow_mut() = Some(Version::new(1, 1, 0));
        assert!(matches!(
            u.recover(&probe).unwrap(),
            Some(ApplyOutcome::Applied { .. })
        ));
        let state = u.load_state().unwrap();
        assert!(state.pending.is_none());
        assert_eq!(state.installed.unwrap().version, Version::new(1, 1, 0));

        // Queda antes do msiexec: nada mudou, descarta o staging.
        let s2 = stage_file(&u, "1.2.0");
        let mut state = u.load_state().unwrap();
        state.pending = Some(Pending {
            from: Version::new(1, 1, 0),
            to: Version::new(1, 2, 0),
            staged_file: s2.path.file_name().unwrap().to_string_lossy().into_owned(),
            sha256: s2.sha256.clone(),
            started_at: crate::now_rfc3339(),
        });
        u.save_state(&state).unwrap();
        assert!(matches!(
            u.recover(&probe).unwrap(),
            Some(ApplyOutcome::Kept { .. })
        ));
        assert!(!s2.path.exists());
        assert_eq!(u.recover(&probe).unwrap(), None);
    }

    #[test]
    fn version_parsing_from_command_output() {
        assert_eq!(
            version_from_output("everydesk-agent-win 1.4.2\n"),
            Some(Version::new(1, 4, 2))
        );
        assert_eq!(
            version_from_output("v2.0.0-rc.1"),
            Version::parse("2.0.0-rc.1").ok()
        );
        assert_eq!(version_from_output("sem versão"), None);
    }
}
