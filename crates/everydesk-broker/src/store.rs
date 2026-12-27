//! Persistência do estado de handoff por sessão. O boot_id evita aplicar a uma sessão nova o estado
//! de outra que tinha o mesmo id antes de um reinício (o logind reutiliza ids).

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use everydesk_core::fsm::Snapshot;
use everydesk_core::session::TargetSession;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
struct Envelope {
    boot_id: String,
    snapshot: Snapshot,
}

#[derive(Debug)]
pub(crate) enum Loaded {
    Absent,
    Snapshot(Snapshot),
    /// Arquivo do mesmo boot ilegível: o estado anterior é desconhecido e a FSM falha fechada.
    Corrupt,
}

#[derive(Debug, Clone)]
pub struct SnapshotStore {
    dir: PathBuf,
    boot_id: String,
}

impl SnapshotStore {
    pub fn new(dir: PathBuf, boot_id: String) -> Self {
        Self { dir, boot_id }
    }

    fn path(&self, session_id: &str) -> Option<PathBuf> {
        // Ids do logind são curtos e alfanuméricos; qualquer outra coisa não vira caminho no disco.
        let safe = !session_id.is_empty()
            && session_id.len() <= 64
            && session_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        safe.then(|| self.dir.join(format!("{session_id}.json")))
    }

    pub fn save(&self, session_id: &str, snapshot: &Snapshot) -> io::Result<()> {
        let path = self
            .path(session_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "id de sessão inválido"))?;
        fs::create_dir_all(&self.dir)?;
        let envelope = Envelope {
            boot_id: self.boot_id.clone(),
            snapshot: snapshot.clone(),
        };
        let data = serde_json::to_vec(&envelope).map_err(io::Error::other)?;
        let tmp = path.with_extension("tmp");
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(&data)?;
        file.sync_all()?;
        fs::rename(tmp, path)
    }

    pub(crate) fn load(&self, session_id: &str, target: &TargetSession) -> Loaded {
        let Some(path) = self.path(session_id) else {
            return Loaded::Absent;
        };
        let Ok(data) = fs::read(&path) else {
            return Loaded::Absent;
        };
        match serde_json::from_slice::<Envelope>(&data) {
            Ok(env) if env.boot_id != self.boot_id => {
                let _ = fs::remove_file(path);
                Loaded::Absent
            }
            Ok(env) if env.snapshot.target == *target => Loaded::Snapshot(env.snapshot),
            // Mesmo boot e mesmo id com outro titular não deveria existir: trata como estado desconhecido.
            Ok(_) => Loaded::Corrupt,
            Err(_) => {
                // Sem conseguir ler o boot_id não há como saber se é deste boot; desconhecido falha fechado.
                Loaded::Corrupt
            }
        }
    }

    pub fn remove(&self, session_id: &str) {
        if let Some(path) = self.path(session_id) {
            let _ = fs::remove_file(path);
        }
    }
}
