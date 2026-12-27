//! Aviso de acesso remoto na tela de login. O GDM mostra o arquivo como banner
//! (`banner-message-source='file'`) e o Plasma Login numa faixa (`everydesk-login-notice`); sem sessão em
//! uso remoto o arquivo não existe.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use everydesk_broker::SessionStatus;
use everydesk_core::state::PrivacyState;

pub const DEFAULT_PATH: &str = "/run/everydesk/login-notice";

#[derive(Debug)]
pub struct LoginNotice {
    path: PathBuf,
    /// Sessões em uso remoto: UID do titular e quando o uso começou (ms Unix).
    active: Mutex<BTreeMap<String, (u32, u64)>>,
}

impl LoginNotice {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            active: Mutex::new(BTreeMap::new()),
        }
    }

    /// Chamado a cada mudança de estado; só mexe no arquivo quando o conjunto de sessões em uso remoto muda.
    pub fn update(&self, status: &SessionStatus) {
        let remote = matches!(
            status.privacy,
            PrivacyState::PrivateActive | PrivacyState::SharedExplicit
        );
        let mut active = lock(&self.active);
        let changed = if remote {
            // Passar de privado para compartilhado não reinicia o "desde".
            match active.entry(status.session_id.clone()) {
                Entry::Vacant(slot) => {
                    slot.insert((status.uid, status.since_ms));
                    true
                }
                Entry::Occupied(_) => false,
            }
        } else {
            active.remove(&status.session_id).is_some()
        };
        if changed {
            self.rewrite(&active);
        }
    }

    /// Sessão encerrada em uso remoto: o broker descarta a instância sem publicar estado não remoto, e a
    /// entrada esquecida manteria o aviso, ou o nome de outra conta nele, até o agente reiniciar.
    pub fn forget(&self, session_id: &str) {
        let mut active = lock(&self.active);
        if active.remove(session_id).is_some() {
            self.rewrite(&active);
        }
    }

    fn rewrite(&self, active: &BTreeMap<String, (u32, u64)>) {
        let result = match active.values().next() {
            Some(&(uid, since_ms)) => {
                self.write(&notice_text(&display_name(uid), &local_time(since_ms)))
            }
            None => self.remove(),
        };
        if let Err(e) = result {
            tracing::warn!(error = %e, path = %self.path.display(), "falha ao atualizar o aviso da tela de login");
        }
    }

    /// Escrita atômica: o greeter nunca lê o arquivo pela metade.
    fn write(&self, text: &str) -> io::Result<()> {
        let tmp = self.path.with_extension("tmp");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        file.write_all(text.as_bytes())?;
        // A unit roda com UMask=0077: sem o chmod explícito o arquivo nasce 0600 e o greeter não o lê.
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.sync_all()?;
        fs::rename(tmp, &self.path)
    }

    fn remove(&self) -> io::Result<()> {
        match fs::remove_file(&self.path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

/// Uma linha curta: o banner do GDM e a faixa do Plasma Login mostram o texto como está.
fn notice_text(name: &str, since: &str) -> String {
    format!(
        "Acesso remoto em andamento na sessão de {name} desde {since}. Entrar com essa conta aqui encerra o \
         acesso remoto."
    )
}

/// Nome de exibição (primeiro campo do GECOS), o mesmo que o greeter já mostra na lista de usuários.
fn display_name(uid: u32) -> String {
    match nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)) {
        Ok(Some(user)) => {
            let gecos = user.gecos.to_string_lossy();
            let full = gecos.split(',').next().unwrap_or_default().trim();
            if full.is_empty() {
                user.name
            } else {
                full.to_owned()
            }
        }
        _ => format!("UID {uid}"),
    }
}

/// HH:MM no fuso do sistema; o `time` não lê o fuso num processo com várias threads.
fn local_time(since_ms: u64) -> String {
    i64::try_from(since_ms)
        .ok()
        .and_then(|ms| jiff::Timestamp::from_millisecond(ms).ok())
        .map(|ts| {
            ts.to_zoned_datetime(jiff::tz::TimeZone::system())
                .strftime("%H:%M")
                .to_string()
        })
        .unwrap_or_else(|| "--:--".to_owned())
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use everydesk_core::state::HandoffState;

    use super::*;

    fn status(session: &str, privacy: PrivacyState, since_ms: u64) -> SessionStatus {
        SessionStatus {
            session_id: session.into(),
            uid: nix::unistd::getuid().as_raw(),
            handoff: HandoffState::PrivateRemoteActive,
            privacy,
            reason: None,
            since_ms,
            endpoint: None,
            remote: None,
        }
    }

    #[test]
    fn notice_exists_only_while_a_session_is_in_remote_use() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("login-notice");
        let notice = LoginNotice::new(&path);
        // Sobra de uma escrita interrompida com a umask 0077 da unit.
        fs::write(path.with_extension("tmp"), "").unwrap();
        fs::set_permissions(
            path.with_extension("tmp"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();

        notice.update(&status("2", PrivacyState::Preparing, 1_000));
        assert!(!path.exists());

        notice.update(&status("2", PrivacyState::PrivateActive, 1_764_500_000_000));
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("Acesso remoto em andamento na sessão de "));
        let since = text.split(" desde ").nth(1).unwrap();
        assert!(
            since.as_bytes()[2] == b':'
                && since[..5].chars().filter(char::is_ascii_digit).count() == 4
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );

        // O "desde" fica o do começo do uso remoto.
        notice.update(&status(
            "2",
            PrivacyState::SharedExplicit,
            1_764_500_900_000,
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), text);

        notice.update(&status(
            "2",
            PrivacyState::LockedDisconnected,
            1_764_501_000_000,
        ));
        assert!(!path.exists());
        assert!(!path.with_extension("tmp").exists());
    }

    /// Sessão que sai do logind em uso remoto não publica estado não remoto: só o descarte a tira do aviso,
    /// e o texto passa a ser o da sessão que continua em uso.
    #[test]
    fn discarded_session_leaves_the_notice() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("login-notice");
        let notice = LoginNotice::new(&path);
        let name = display_name(nix::unistd::getuid().as_raw());
        notice.update(&status("2", PrivacyState::PrivateActive, 1_764_500_000_000));
        notice.update(&status("5", PrivacyState::PrivateActive, 1_764_503_600_000));
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            notice_text(&name, &local_time(1_764_500_000_000))
        );

        notice.forget("2");
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            notice_text(&name, &local_time(1_764_503_600_000))
        );

        notice.forget("5");
        assert!(!path.exists());
        notice.forget("7");
        assert!(!path.exists());
    }
}
