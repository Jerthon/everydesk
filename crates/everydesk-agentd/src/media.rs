//! Som, microfone e câmera do servidor próprio por conta (T-242, T-243). A preferência da conta só
//! restringe: o que a política em vigor (arquivo do administrador ou Control Plane) proíbe continua
//! proibido.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaPrefs {
    /// Som deste computador tocando em quem acessa.
    pub audio_out: bool,
    /// Microfone de quem acessa chegando aos programas deste computador.
    pub microphone_in: bool,
    /// Câmera de quem acessa como câmera deste computador; o arquivo de antes dela não a tem.
    #[serde(default = "enabled")]
    pub camera_in: bool,
}

fn enabled() -> bool {
    true
}

impl Default for MediaPrefs {
    fn default() -> Self {
        Self {
            audio_out: true,
            microphone_in: true,
            camera_in: true,
        }
    }
}

/// O TOML só aceita chave de texto: o UID vai como string.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Stored {
    #[serde(default)]
    accounts: BTreeMap<String, MediaPrefs>,
}

#[derive(Debug)]
pub struct MediaStore {
    path: PathBuf,
    prefs: Mutex<BTreeMap<u32, MediaPrefs>>,
}

impl MediaStore {
    /// Arquivo ausente ou inválido vale como nenhuma restrição: a política segue como teto.
    pub fn load(path: PathBuf) -> Self {
        let prefs = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| match toml::from_str::<Stored>(&text) {
                Ok(stored) => Some(stored),
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "preferências de mídia ignoradas");
                    None
                }
            })
            .map(|stored| {
                stored
                    .accounts
                    .into_iter()
                    .filter_map(|(uid, prefs)| Some((uid.parse().ok()?, prefs)))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            path,
            prefs: Mutex::new(prefs),
        }
    }

    pub fn get(&self, uid: u32) -> MediaPrefs {
        self.prefs
            .lock()
            .ok()
            .and_then(|p| p.get(&uid).copied())
            .unwrap_or_default()
    }

    /// Grava antes de valer: falha no disco deixa a preferência anterior em vigor. `false` quando a
    /// escolha já valia, sem gravar nada.
    pub fn set(&self, uid: u32, prefs: MediaPrefs) -> anyhow::Result<bool> {
        let mut all = self
            .prefs
            .lock()
            .map_err(|_| anyhow::anyhow!("estado envenenado"))?;
        if all.get(&uid).copied().unwrap_or_default() == prefs {
            return Ok(false);
        }
        let mut next = all.clone();
        next.insert(uid, prefs);
        let stored = Stored {
            accounts: next.iter().map(|(uid, p)| (uid.to_string(), *p)).collect(),
        };
        crate::config::write_toml(&self.path, &stored)?;
        *all = next;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferences_survive_restart_per_account() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("media.toml");
        let store = MediaStore::load(path.clone());
        assert_eq!(store.get(1000), MediaPrefs::default());
        let muted = MediaPrefs {
            audio_out: false,
            microphone_in: true,
            camera_in: false,
        };
        store.set(1000, muted).unwrap();
        let again = MediaStore::load(path);
        assert_eq!(again.get(1000), muted);
        assert_eq!(again.get(1001), MediaPrefs::default());
    }

    #[test]
    fn a_file_from_before_the_camera_keeps_the_choices_and_allows_the_camera() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("media.toml");
        std::fs::write(
            &path,
            "[accounts.1000]\naudio_out = false\nmicrophone_in = true\n",
        )
        .unwrap();
        let prefs = MediaStore::load(path).get(1000);
        assert_eq!(
            prefs,
            MediaPrefs {
                audio_out: false,
                microphone_in: true,
                camera_in: true,
            }
        );
    }

    #[test]
    fn broken_file_means_no_restriction() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("media.toml");
        std::fs::write(&path, "accounts = 3").unwrap();
        assert_eq!(MediaStore::load(path).get(1000), MediaPrefs::default());
    }

    #[test]
    fn failed_write_keeps_previous_preference() {
        let dir = tempfile::tempdir().unwrap();
        // Diretório no lugar do arquivo: o rename final falha.
        let path = dir.path().join("media.toml");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("x"), "").unwrap();
        let store = MediaStore::load(path);
        let muted = MediaPrefs {
            audio_out: false,
            microphone_in: false,
            camera_in: false,
        };
        assert!(store.set(1000, muted).is_err());
        assert_eq!(store.get(1000), MediaPrefs::default());
    }

    /// Qualquer conta chama o `SetMediaSettings`: a escolha que já vale não regrava o arquivo.
    #[test]
    fn unchanged_choice_does_not_rewrite_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("media.toml");
        let store = MediaStore::load(path.clone());
        store.set(1000, MediaPrefs::default()).unwrap();
        assert!(!path.exists());
        let muted = MediaPrefs {
            audio_out: false,
            ..MediaPrefs::default()
        };
        store.set(1000, muted).unwrap();
        std::fs::remove_file(&path).unwrap();
        store.set(1000, muted).unwrap();
        assert!(!path.exists());
        assert_eq!(store.get(1000), muted);
    }
}
