//! Histórico pessoal: registros de auditoria do próprio cliente, que já
//! são pseudônimos (id do perfil, etapa, código), guardados só neste dispositivo com limite de
//! quantidade e de idade para não virar um rastro permanente (minimização, LGPD).

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Mutex;

use everydesk_client_core::{AuditKind, AuditRecord};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub(crate) const MAX_ENTRIES: usize = 1_000;
pub(crate) const RETENTION_DAYS: i64 = 90;

#[derive(Debug)]
pub(crate) struct HistoryStore {
    path: PathBuf,
    lock: Mutex<()>,
}

/// Eventos que fazem sentido para a pessoa revisar; o resto é detalhe de diagnóstico.
fn worth_keeping(kind: AuditKind) -> bool {
    matches!(
        kind,
        AuditKind::ConnectRequested
            | AuditKind::SessionEstablished
            | AuditKind::SessionEnded
            | AuditKind::StageFailed
            | AuditKind::CertificatePinned
            | AuditKind::CertificateRejected
            | AuditKind::ReconnectGaveUp
            | AuditKind::VaultUnavailable
            | AuditKind::SessionExpired
            | AuditKind::SessionIdle
            // Só direção, tamanho e SHA-256: a pessoa confere o que passou pela pasta de troca.
            | AuditKind::FileSent
            | AuditKind::FileReceived
            | AuditKind::FileRefused
    )
}

impl HistoryStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            path: dir.into().join("history.jsonl"),
            lock: Mutex::new(()),
        }
    }

    pub fn append(&self, record: &AuditRecord) {
        if !worth_keeping(record.event) {
            return;
        }
        let Ok(line) = serde_json::to_string(record) else {
            return;
        };
        let _guard = self.lock.lock();
        let written = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .and_then(|mut file| writeln!(file, "{line}"));
        if let Err(e) = written {
            tracing::warn!(erro = %e, "histórico não gravado");
            return;
        }
        // Compacta com folga para não reescrever o arquivo a cada conexão.
        if self.read_all().len() > MAX_ENTRIES * 2 {
            self.compact();
        }
    }

    /// Mais recentes primeiro, já sem os vencidos.
    pub fn list(&self, limit: usize) -> Vec<AuditRecord> {
        let _guard = self.lock.lock();
        let cutoff = OffsetDateTime::now_utc() - time::Duration::days(RETENTION_DAYS);
        let mut records: Vec<AuditRecord> = self
            .read_all()
            .into_iter()
            .filter(|r| is_recent(r, cutoff))
            .collect();
        records.reverse();
        records.truncate(limit);
        records
    }

    pub fn clear(&self) -> std::io::Result<()> {
        let _guard = self.lock.lock();
        match fs::remove_file(&self.path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    fn read_all(&self) -> Vec<AuditRecord> {
        let Ok(file) = fs::File::open(&self.path) else {
            return Vec::new();
        };
        BufReader::new(file)
            .lines()
            .map_while(Result::ok)
            .filter_map(|line| serde_json::from_str(&line).ok())
            .collect()
    }

    fn compact(&self) {
        let cutoff = OffsetDateTime::now_utc() - time::Duration::days(RETENTION_DAYS);
        let mut records: Vec<AuditRecord> = self
            .read_all()
            .into_iter()
            .filter(|r| is_recent(r, cutoff))
            .collect();
        let excess = records.len().saturating_sub(MAX_ENTRIES);
        records.drain(..excess);
        let body: String = records
            .iter()
            .filter_map(|r| serde_json::to_string(r).ok())
            .map(|l| l + "\n")
            .collect();
        let tmp = self.path.with_extension("jsonl.tmp");
        if fs::write(&tmp, body)
            .and_then(|()| fs::rename(&tmp, &self.path))
            .is_err()
        {
            tracing::warn!("compactação do histórico falhou; o arquivo antigo foi mantido");
        }
    }
}

fn is_recent(record: &AuditRecord, cutoff: OffsetDateTime) -> bool {
    OffsetDateTime::parse(&record.ts, &Rfc3339).is_ok_and(|ts| ts >= cutoff)
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn record(kind: AuditKind) -> AuditRecord {
        AuditRecord::new(kind, "s1", Uuid::nil(), "fake", 1)
    }

    #[test]
    fn keeps_relevant_events_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let store = HistoryStore::new(dir.path());
        store.append(&record(AuditKind::ConnectRequested));
        store.append(&record(AuditKind::ChannelChanged));
        store.append(&record(AuditKind::SessionEnded));
        let mut received = record(AuditKind::FileReceived);
        received.transfer = Some(everydesk_client_core::transfer::TransferRecord {
            direction: everydesk_core::transfer::TransferDirection::HostToClient,
            size: 10,
            sha256: "ab".repeat(32),
            violation: None,
        });
        store.append(&received);
        let list = store.list(10);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].event, AuditKind::FileReceived);
        assert_eq!(list[0].transfer.as_ref().map(|t| t.size), Some(10));
        assert_eq!(list[1].event, AuditKind::SessionEnded);
        store.clear().unwrap();
        assert!(store.list(10).is_empty());
        store.clear().unwrap();
    }

    #[test]
    fn expired_and_excess_entries_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let store = HistoryStore::new(dir.path());
        let mut old = record(AuditKind::SessionEnded);
        old.ts = "2020-01-01T00:00:00Z".into();
        store.append(&old);
        assert!(store.list(10).is_empty());
        for _ in 0..(MAX_ENTRIES * 2 + 1) {
            store.append(&record(AuditKind::SessionEstablished));
        }
        assert!(store.read_all().len() <= MAX_ENTRIES + 1);
        assert_eq!(store.list(5).len(), 5);
    }
}
