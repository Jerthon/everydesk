//! Canal da matriz de homologação (ADR-021): independente do binário, assinado e monotônico.
//!
//! A série vem do comentário confiável da assinatura minisign (`serial=N`), que a assinatura global
//! cobre; assim o formato da matriz não muda e a série não pode ser trocada sem a chave. Layout em disco:
//!
//! ```text
//! <dir>/versions/v<serial>-<sha>/matrix.toml(.minisig)
//! <dir>/current  -> versions/...   (troca atômica por rename de symlink)
//! <dir>/previous -> versions/...   (alvo do rollback)
//! <dir>/channel.json
//! ```

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::path::{Path, PathBuf};

use everydesk_core::matrix::{Matrix, MatrixError, TrustedKeys};
use serde::{Deserialize, Serialize};

use crate::UpdateError;
use crate::keys::{serial_from_comment, trusted_comment};

pub const MATRIX_LIMIT: u64 = 1024 * 1024;
pub const SIGNATURE_LIMIT: u64 = 8 * 1024;
const MATRIX_FILE: &str = "matrix.toml";
const SIGNATURE_FILE: &str = "matrix.toml.minisig";

#[derive(Debug, Clone)]
pub struct VerifiedMatrix {
    pub matrix: Matrix,
    /// 0 quando a assinatura não traz série: matriz antiga do pacote continua válida, mas perde para
    /// qualquer matriz do canal.
    pub serial: u64,
    pub sha256: String,
}

/// Verifica assinatura e conteúdo (o core recusa matriz assinada porém inconsistente) e lê a série.
pub fn verify_pair(
    data: &[u8],
    signature: &str,
    keys: &TrustedKeys,
) -> Result<VerifiedMatrix, MatrixError> {
    let matrix = Matrix::load_verified(data, signature, keys)?;
    let serial = trusted_comment(signature)
        .and_then(|c| serial_from_comment(&c))
        .unwrap_or(0);
    Ok(VerifiedMatrix {
        matrix,
        serial,
        sha256: crate::sha256_hex(data),
    })
}

/// Lê `path` e `path.minisig`. Erro de leitura vira matriz inválida: para o chamador, ausência e
/// adulteração têm o mesmo efeito (nada homologado por essa fonte).
pub fn load_pair(path: &Path, keys: &TrustedKeys) -> Result<VerifiedMatrix, MatrixError> {
    let data =
        fs::read(path).map_err(|e| MatrixError::Invalid(format!("{}: {e}", path.display())))?;
    let signature = fs::read_to_string(format!("{}.minisig", path.display())).unwrap_or_default();
    verify_pair(&data, &signature, keys)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChannelState {
    pub serial: Option<u64>,
    pub sha256: Option<String>,
    pub installed_at: Option<String>,
    pub previous_serial: Option<u64>,
    /// Série revertida pelo administrador: o canal só volta a instalar séries maiores que esta.
    pub blocked_serial: Option<u64>,
    pub last_check_at: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ChannelOutcome {
    UpToDate {
        serial: u64,
    },
    Installed {
        serial: u64,
        previous: Option<u64>,
        entries: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RollbackOutcome {
    pub from: u64,
    pub to: u64,
}

/// Lado do disco do canal; separado da rede para ser testável e reaproveitado no boot.
#[derive(Debug, Clone)]
pub struct ChannelStore {
    dir: PathBuf,
}

impl ChannelStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn current_matrix_path(&self) -> PathBuf {
        self.dir.join("current").join(MATRIX_FILE)
    }

    fn previous_matrix_path(&self) -> PathBuf {
        self.dir.join("previous").join(MATRIX_FILE)
    }

    fn versions_dir(&self) -> PathBuf {
        self.dir.join("versions")
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("channel.json")
    }

    /// `None` quando o canal nunca instalou nada.
    pub fn load_current(&self, keys: &TrustedKeys) -> Option<Result<VerifiedMatrix, MatrixError>> {
        let path = self.current_matrix_path();
        path.exists().then(|| load_pair(&path, keys))
    }

    pub fn state(&self) -> ChannelState {
        fs::read(self.state_path())
            .ok()
            .and_then(|d| serde_json::from_slice(&d).ok())
            .unwrap_or_default()
    }

    fn save_state(&self, state: &ChannelState) -> io::Result<()> {
        self.ensure_dirs()?;
        let data = serde_json::to_vec_pretty(state).map_err(io::Error::other)?;
        crate::write_atomic(&self.state_path(), &data, 0o640)
    }

    pub fn record_check(&self, error: Option<String>) -> io::Result<()> {
        let mut state = self.state();
        state.last_check_at = Some(crate::now_rfc3339());
        state.last_error = error;
        self.save_state(&state)
    }

    fn ensure_dirs(&self) -> io::Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(self.versions_dir())
    }

    /// Menor série que o canal aceitaria agora: maior que a ativa, a já instalada e a bloqueada.
    pub fn floor(&self, active_serial: u64) -> u64 {
        let state = self.state();
        active_serial
            .max(state.serial.unwrap_or(0))
            .max(state.blocked_serial.unwrap_or(0))
    }

    /// Grava a versão em diretório próprio e só então troca `current`: o agente nunca lê matriz de uma
    /// versão com a assinatura de outra.
    pub fn install(
        &self,
        data: &[u8],
        signature: &str,
        verified: &VerifiedMatrix,
    ) -> io::Result<Option<u64>> {
        self.ensure_dirs()?;
        let name = format!("v{}-{}", verified.serial, &verified.sha256[..12]);
        let final_dir = self.versions_dir().join(&name);
        if !final_dir.exists() {
            let tmp = self
                .versions_dir()
                .join(format!(".tmp-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&tmp);
            fs::DirBuilder::new().mode(0o750).create(&tmp)?;
            crate::write_atomic(&tmp.join(MATRIX_FILE), data, 0o640)?;
            crate::write_atomic(&tmp.join(SIGNATURE_FILE), signature.as_bytes(), 0o640)?;
            fs::rename(&tmp, &final_dir)?;
            crate::sync_parent(&final_dir)?;
        }
        let mut state = self.state();
        let target = Path::new("versions").join(&name);
        let previous_serial = match fs::read_link(self.dir.join("current")) {
            Ok(old) if old != target => {
                replace_symlink(&self.dir.join("previous"), &old)?;
                state.serial
            }
            _ => state.previous_serial,
        };
        replace_symlink(&self.dir.join("current"), &target)?;
        state.serial = Some(verified.serial);
        state.sha256 = Some(verified.sha256.clone());
        state.installed_at = Some(crate::now_rfc3339());
        state.previous_serial = previous_serial;
        state.last_error = None;
        if state.blocked_serial.is_some_and(|b| b < verified.serial) {
            state.blocked_serial = None;
        }
        self.save_state(&state)?;
        self.prune();
        Ok(previous_serial)
    }

    /// Volta para a versão anterior e bloqueia a série revertida, para o canal não reinstalá-la.
    pub fn rollback(&self, keys: &TrustedKeys) -> Result<RollbackOutcome, UpdateError> {
        let previous_link = self.dir.join("previous");
        let target = fs::read_link(&previous_link).map_err(|_| UpdateError::NothingToRollback)?;
        let previous = load_pair(&self.previous_matrix_path(), keys)?;
        let mut state = self.state();
        let from = state.serial.unwrap_or(0);
        replace_symlink(&self.dir.join("current"), &target)?;
        fs::remove_file(&previous_link)?;
        crate::sync_parent(&previous_link)?;
        state.blocked_serial = Some(state.blocked_serial.unwrap_or(0).max(from));
        state.serial = Some(previous.serial);
        state.sha256 = Some(previous.sha256);
        state.previous_serial = None;
        state.installed_at = Some(crate::now_rfc3339());
        self.save_state(&state)?;
        self.prune();
        Ok(RollbackOutcome {
            from,
            to: previous.serial,
        })
    }

    /// Mantém só as versões apontadas por `current` e `previous`.
    fn prune(&self) {
        let keep: Vec<PathBuf> = ["current", "previous"]
            .iter()
            .filter_map(|l| fs::read_link(self.dir.join(l)).ok())
            .filter_map(|t| t.file_name().map(PathBuf::from))
            .collect();
        let Ok(entries) = fs::read_dir(self.versions_dir()) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            if !keep.iter().any(|k| k.as_os_str() == entry.file_name()) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
}

fn replace_symlink(link: &Path, target: &Path) -> io::Result<()> {
    let name = link
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = link.with_file_name(format!(".{name}.tmp"));
    let _ = fs::remove_file(&tmp);
    symlink(target, &tmp)?;
    fs::rename(&tmp, link)?;
    crate::sync_parent(link)
}

/// Canal remoto: `<base>/matrix.toml` e `<base>/matrix.toml.minisig`.
#[cfg(feature = "net")]
#[derive(Debug, Clone)]
pub struct MatrixChannel {
    base: url::Url,
    store: ChannelStore,
}

#[cfg(feature = "net")]
impl MatrixChannel {
    pub fn new(base_url: &str, store: ChannelStore) -> Result<Self, UpdateError> {
        let mut base = crate::validate_url(base_url)?;
        if !base.path().ends_with('/') {
            let path = format!("{}/", base.path());
            base.set_path(&path);
        }
        Ok(Self { base, store })
    }

    pub fn store(&self) -> &ChannelStore {
        &self.store
    }

    fn url(&self, file: &str) -> Result<String, UpdateError> {
        self.base
            .join(file)
            .map(String::from)
            .map_err(|e| UpdateError::Url(e.to_string()))
    }

    /// Busca a assinatura primeiro (pequena) e só baixa a matriz se a série anunciada passar do piso.
    /// A série lida antes da verificação serve apenas para evitar download inútil; a decisão de
    /// instalar usa a série verificada.
    pub async fn check_and_install(
        &self,
        client: &reqwest::Client,
        keys: &TrustedKeys,
        active_serial: u64,
    ) -> Result<ChannelOutcome, UpdateError> {
        let result = self.check_inner(client, keys, active_serial).await;
        let _ = self
            .store
            .record_check(result.as_ref().err().map(ToString::to_string));
        result
    }

    async fn check_inner(
        &self,
        client: &reqwest::Client,
        keys: &TrustedKeys,
        active_serial: u64,
    ) -> Result<ChannelOutcome, UpdateError> {
        let floor = self.store.floor(active_serial);
        let signature =
            crate::fetch::fetch_limited(client, &self.url(SIGNATURE_FILE)?, SIGNATURE_LIMIT)
                .await?;
        let signature = String::from_utf8(signature).map_err(|_| UpdateError::InvalidSignature)?;
        let announced = trusted_comment(&signature)
            .and_then(|c| serial_from_comment(&c))
            .ok_or(UpdateError::NoSerial)?;
        if announced <= floor {
            return Ok(ChannelOutcome::UpToDate { serial: floor });
        }
        let data =
            crate::fetch::fetch_limited(client, &self.url(MATRIX_FILE)?, MATRIX_LIMIT).await?;
        let verified = verify_pair(&data, &signature, keys)?;
        if verified.serial <= floor {
            return Err(UpdateError::Stale);
        }
        let previous = self.store.install(&data, &signature, &verified)?;
        Ok(ChannelOutcome::Installed {
            serial: verified.serial,
            previous,
            entries: verified.matrix.entries.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MATRIX_V1: &str = "schema_version = 1\n";
    const MATRIX_V2: &str = r#"schema_version = 1

[[entry]]
id = "teste"
distro = { id = "fedora", version = "44" }
backend = { id = "krdp", version = ">=6.8" }

[entry.results]
PRIVATE_EXISTING = "UNSUPPORTED"
"#;

    struct Lab {
        pair: minisign::KeyPair,
        keys: TrustedKeys,
    }

    impl Lab {
        fn new() -> Self {
            let pair = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
            let mut keys = TrustedKeys::new();
            keys.add_public_key_file(&pair.pk.to_box().unwrap().into_string())
                .unwrap();
            Self { pair, keys }
        }

        fn sign(&self, data: &str, comment: &str) -> String {
            minisign::sign(
                Some(&self.pair.pk),
                &self.pair.sk,
                data.as_bytes(),
                Some(comment),
                None,
            )
            .unwrap()
            .into_string()
        }
    }

    #[test]
    fn serial_comes_from_verified_comment() {
        let lab = Lab::new();
        let sig = lab.sign(MATRIX_V1, "timestamp:1\tserial:5");
        let v = verify_pair(MATRIX_V1.as_bytes(), &sig, &lab.keys).unwrap();
        assert_eq!(v.serial, 5);
        let sig = lab.sign(MATRIX_V1, "timestamp:1");
        assert_eq!(
            verify_pair(MATRIX_V1.as_bytes(), &sig, &lab.keys)
                .unwrap()
                .serial,
            0
        );
        // Matriz assinada mas inconsistente continua recusada.
        let bad = "schema_version = 2\n";
        let sig = lab.sign(bad, "serial=9");
        assert!(verify_pair(bad.as_bytes(), &sig, &lab.keys).is_err());
    }

    #[test]
    fn install_swap_and_rollback() {
        let lab = Lab::new();
        let dir = tempfile::tempdir().unwrap();
        let store = ChannelStore::new(dir.path().join("matrix"));
        assert!(store.load_current(&lab.keys).is_none());

        let s1 = lab.sign(MATRIX_V1, "serial=1");
        let v1 = verify_pair(MATRIX_V1.as_bytes(), &s1, &lab.keys).unwrap();
        assert_eq!(store.install(MATRIX_V1.as_bytes(), &s1, &v1).unwrap(), None);
        let s2 = lab.sign(MATRIX_V2, "serial=2");
        let v2 = verify_pair(MATRIX_V2.as_bytes(), &s2, &lab.keys).unwrap();
        assert_eq!(
            store.install(MATRIX_V2.as_bytes(), &s2, &v2).unwrap(),
            Some(1)
        );
        let current = store.load_current(&lab.keys).unwrap().unwrap();
        assert_eq!(current.serial, 2);
        assert_eq!(current.matrix.entries.len(), 1);
        assert_eq!(store.floor(0), 2);

        let out = store.rollback(&lab.keys).unwrap();
        assert_eq!(out, RollbackOutcome { from: 2, to: 1 });
        assert_eq!(store.load_current(&lab.keys).unwrap().unwrap().serial, 1);
        // Série 2 bloqueada; versão revertida removida do disco.
        assert_eq!(store.floor(0), 2);
        assert_eq!(fs::read_dir(store.versions_dir()).unwrap().count(), 1);
        assert!(matches!(
            store.rollback(&lab.keys),
            Err(UpdateError::NothingToRollback)
        ));
    }

    #[test]
    fn tampered_current_is_reported_invalid() {
        let lab = Lab::new();
        let dir = tempfile::tempdir().unwrap();
        let store = ChannelStore::new(dir.path().join("matrix"));
        let s1 = lab.sign(MATRIX_V2, "serial=1");
        let v1 = verify_pair(MATRIX_V2.as_bytes(), &s1, &lab.keys).unwrap();
        store.install(MATRIX_V2.as_bytes(), &s1, &v1).unwrap();
        fs::write(
            store.current_matrix_path(),
            MATRIX_V2.replace("UNSUPPORTED", "PASS"),
        )
        .unwrap();
        assert!(store.load_current(&lab.keys).unwrap().is_err());
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn channel_installs_only_newer_verified_serials() {
        use std::collections::HashMap;

        let lab = Lab::new();
        let other = Lab::new();
        let dir = tempfile::tempdir().unwrap();
        let s3 = lab.sign(MATRIX_V2, "serial=3");
        let forged = other.sign(MATRIX_V2, "serial=4");
        let base = crate::fetch::tests::serve(HashMap::from([
            (
                "/ok/matrix.toml".to_owned(),
                (200, MATRIX_V2.as_bytes().to_vec()),
            ),
            ("/ok/matrix.toml.minisig".to_owned(), (200, s3.into_bytes())),
            (
                "/forjado/matrix.toml".to_owned(),
                (200, MATRIX_V2.as_bytes().to_vec()),
            ),
            (
                "/forjado/matrix.toml.minisig".to_owned(),
                (200, forged.into_bytes()),
            ),
            (
                "/sem-serie/matrix.toml.minisig".to_owned(),
                (200, lab.sign(MATRIX_V2, "timestamp:1").into_bytes()),
            ),
        ]))
        .await;
        let client = crate::fetch::http_client().unwrap();
        let store = ChannelStore::new(dir.path().join("matrix"));

        let ch = MatrixChannel::new(&format!("{base}/ok"), store.clone()).unwrap();
        assert_eq!(
            ch.check_and_install(&client, &lab.keys, 0).await.unwrap(),
            ChannelOutcome::Installed {
                serial: 3,
                previous: None,
                entries: 1
            }
        );
        // Mesma série de novo: nada a fazer.
        assert_eq!(
            ch.check_and_install(&client, &lab.keys, 0).await.unwrap(),
            ChannelOutcome::UpToDate { serial: 3 }
        );
        // Pacote já traz série maior: o canal não rebaixa.
        assert_eq!(
            ch.check_and_install(&client, &lab.keys, 7).await.unwrap(),
            ChannelOutcome::UpToDate { serial: 7 }
        );

        let forged = MatrixChannel::new(&format!("{base}/forjado/"), store.clone()).unwrap();
        assert!(matches!(
            forged.check_and_install(&client, &lab.keys, 0).await,
            Err(UpdateError::Matrix(MatrixError::InvalidSignature))
        ));
        assert_eq!(store.load_current(&lab.keys).unwrap().unwrap().serial, 3);
        assert!(store.state().last_error.is_some());

        let no_serial = MatrixChannel::new(&format!("{base}/sem-serie"), store.clone()).unwrap();
        assert!(matches!(
            no_serial.check_and_install(&client, &lab.keys, 0).await,
            Err(UpdateError::NoSerial)
        ));
    }
}
