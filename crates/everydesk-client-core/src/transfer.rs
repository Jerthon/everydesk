//! Pasta de troca da redireção de unidade (T-501): uma por sessão, nunca a pasta pessoal.
//!
//! O canal de unidade do RDP não deixa o cliente interceptar cada leitura ou escrita do host, então a
//! política se aplica na fronteira da pasta: o usuário envia pela ação explícita [`TransferArea::send`]
//! (cliente→host, conferido antes de copiar) e tudo o que aparecer sem passar por ela foi escrito pelo
//! host (host→cliente), conferido a cada varredura e removido se violar a política. A auditoria guarda
//! só direção, tamanho e SHA-256: nome de arquivo costuma ser dado pessoal ou sigiloso.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use everydesk_core::transfer::{FileTransferPolicy, TransferDirection, TransferViolation};
use everydesk_rdp::DriveShare;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Teto de entradas por varredura: um host malicioso criando milhões de arquivos não trava o cliente.
const MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRecord {
    pub direction: TransferDirection,
    pub size: u64,
    /// Vazio quando o arquivo foi recusado antes de ser lido.
    pub sha256: String,
    pub violation: Option<TransferViolation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    len: u64,
    modified: Option<SystemTime>,
}

#[derive(Debug)]
pub struct TransferArea {
    dir: PathBuf,
    policy: FileTransferPolicy,
    known: HashMap<PathBuf, Seen>,
}

fn extension(path: &Path) -> Option<String> {
    path.extension().and_then(|e| e.to_str()).map(str::to_owned)
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn seen(meta: &fs::Metadata) -> Seen {
    Seen {
        len: meta.len(),
        modified: meta.modified().ok(),
    }
}

impl TransferArea {
    /// `None` com a política desligada: sem pasta, o motor não redireciona unidade nenhuma.
    pub fn prepare(
        root: &Path,
        session_ref: &str,
        policy: FileTransferPolicy,
    ) -> io::Result<Option<Self>> {
        if !policy.enabled() {
            return Ok(None);
        }
        let dir = root.join(session_ref);
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Some(Self {
            dir,
            policy,
            known: HashMap::new(),
        }))
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    pub fn policy(&self) -> &FileTransferPolicy {
        &self.policy
    }

    pub fn drive_share(&self) -> DriveShare {
        DriveShare {
            label: "EveryDesk".into(),
            path: self.dir.clone(),
        }
    }

    /// Envio do usuário (cliente→host): conferido antes de copiar, então o host nunca vê o recusado.
    pub fn send(&mut self, source: &Path) -> io::Result<TransferRecord> {
        let meta = fs::symlink_metadata(source)?;
        let violation = if !meta.is_file() {
            Some(TransferViolation::NotRegularFile)
        } else {
            self.policy
                .check(
                    TransferDirection::ClientToHost,
                    extension(source).as_deref(),
                    meta.len(),
                )
                .err()
        };
        if let Some(v) = violation {
            return Ok(TransferRecord {
                direction: TransferDirection::ClientToHost,
                size: meta.len(),
                sha256: String::new(),
                violation: Some(v),
            });
        }
        let name = source
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "origem sem nome"))?;
        let target = self.dir.join(name);
        // `fs::copy` de um arquivo sobre ele mesmo o deixa vazio (ex.: reenviar o que o host gravou).
        if fs::canonicalize(&target).is_ok_and(|t| fs::canonicalize(source).is_ok_and(|s| s == t)) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "o arquivo já está na pasta de troca",
            ));
        }
        fs::copy(source, &target)?;
        let copied = fs::symlink_metadata(&target)?;
        self.known.insert(target.clone(), seen(&copied));
        Ok(TransferRecord {
            direction: TransferDirection::ClientToHost,
            size: copied.len(),
            sha256: sha256_file(&target)?,
            violation: None,
        })
    }

    /// Varredura: arquivo novo ou alterado sem passar por `send` veio do host (host→cliente).
    pub fn reconcile(&mut self) -> Vec<TransferRecord> {
        let mut records = Vec::new();
        let mut stack = vec![self.dir.clone()];
        let mut visited = 0usize;
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                visited += 1;
                if visited > MAX_ENTRIES {
                    // Falha fechada: só parar deixaria sem conferência o que o host gravou.
                    self.purge_unchecked();
                    records.push(TransferRecord {
                        direction: TransferDirection::HostToClient,
                        size: 0,
                        sha256: String::new(),
                        violation: Some(TransferViolation::TooManyEntries),
                    });
                    return records;
                }
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.is_dir() {
                    stack.push(path);
                    continue;
                }
                let now = seen(&meta);
                if self.known.get(&path) == Some(&now) {
                    continue;
                }
                let violation = if meta.is_file() {
                    self.policy
                        .check(
                            TransferDirection::HostToClient,
                            extension(&path).as_deref(),
                            meta.len(),
                        )
                        .err()
                } else {
                    // Link simbólico ou dispositivo na pasta de troca nunca é legítimo.
                    Some(TransferViolation::NotRegularFile)
                };
                if let Some(v) = violation {
                    let _ = fs::remove_file(&path);
                    self.known.remove(&path);
                    records.push(TransferRecord {
                        direction: TransferDirection::HostToClient,
                        size: meta.len(),
                        sha256: String::new(),
                        violation: Some(v),
                    });
                    continue;
                }
                let sha256 = sha256_file(&path).unwrap_or_default();
                self.known.insert(path, now);
                records.push(TransferRecord {
                    direction: TransferDirection::HostToClient,
                    size: meta.len(),
                    sha256,
                    violation: None,
                });
            }
        }
        records
    }

    /// Subpastas saem inteiras (só o host as cria; `remove_dir_all` não segue links) e arquivo da
    /// raiz só fica se já foi conferido e não mudou, como o que a pessoa enviou.
    fn purge_unchecked(&mut self) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                let _ = fs::remove_dir_all(&path);
            } else if self.known.get(&path) != Some(&seen(&meta)) {
                let _ = fs::remove_file(&path);
            }
        }
        let dir = &self.dir;
        self.known
            .retain(|path, _| path.parent() == Some(dir.as_path()) && path.exists());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> FileTransferPolicy {
        FileTransferPolicy {
            client_to_host: true,
            host_to_client: true,
            max_file_mb: 1,
            ..FileTransferPolicy::default()
        }
    }

    #[test]
    fn disabled_policy_creates_no_folder() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            TransferArea::prepare(dir.path(), "s", FileTransferPolicy::default())
                .unwrap()
                .is_none()
        );
        assert!(!dir.path().join("s").exists());
    }

    #[test]
    fn file_already_in_the_folder_is_not_copied_over_itself() {
        let dir = tempfile::tempdir().unwrap();
        let mut area = TransferArea::prepare(dir.path(), "s", policy())
            .unwrap()
            .unwrap();
        let inside = area.path().join("do-host.txt");
        fs::write(&inside, b"conteudo").unwrap();
        let err = area.send(&inside).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&inside).unwrap(), b"conteudo");
    }

    #[test]
    fn send_checks_before_copying() {
        let dir = tempfile::tempdir().unwrap();
        let mut area = TransferArea::prepare(dir.path(), "s", policy())
            .unwrap()
            .unwrap();
        let ok = dir.path().join("relatorio.pdf");
        fs::write(&ok, b"pdf").unwrap();
        let bad = dir.path().join("instalar.exe");
        fs::write(&bad, b"MZ").unwrap();
        let sent = area.send(&ok).unwrap();
        assert!(sent.violation.is_none());
        assert_eq!(sent.sha256.len(), 64);
        let refused = area.send(&bad).unwrap();
        assert_eq!(refused.violation, Some(TransferViolation::ExtensionBlocked));
        assert!(!area.path().join("instalar.exe").exists());
        // O que o usuário enviou não volta como "recebido do host".
        assert!(area.reconcile().is_empty());
    }

    #[test]
    fn host_writes_are_checked_and_violations_removed() {
        let dir = tempfile::tempdir().unwrap();
        let mut area = TransferArea::prepare(dir.path(), "s", policy())
            .unwrap()
            .unwrap();
        fs::write(area.path().join("planilha.csv"), b"a,b").unwrap();
        fs::create_dir(area.path().join("sub")).unwrap();
        fs::write(area.path().join("sub").join("script.ps1"), b"x").unwrap();
        fs::write(area.path().join("grande.bin"), vec![0u8; 2 * 1024 * 1024]).unwrap();
        let records = area.reconcile();
        assert_eq!(records.len(), 3, "{records:?}");
        assert_eq!(records.iter().filter(|r| r.violation.is_none()).count(), 1);
        assert!(area.path().join("planilha.csv").exists());
        assert!(!area.path().join("sub").join("script.ps1").exists());
        assert!(!area.path().join("grande.bin").exists());
        // Sem mudança, a varredura seguinte não registra nada.
        assert!(area.reconcile().is_empty());
        assert!(
            records
                .iter()
                .all(|r| !format!("{r:?}").contains("planilha"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_from_the_host_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let mut area = TransferArea::prepare(dir.path(), "s", policy())
            .unwrap()
            .unwrap();
        std::os::unix::fs::symlink("/etc/passwd", area.path().join("atalho.txt")).unwrap();
        let records = area.reconcile();
        assert_eq!(
            records[0].violation,
            Some(TransferViolation::NotRegularFile)
        );
        assert!(fs::symlink_metadata(area.path().join("atalho.txt")).is_err());
    }

    #[test]
    fn one_way_policy_removes_the_other_direction() {
        let dir = tempfile::tempdir().unwrap();
        let mut p = policy();
        p.host_to_client = false;
        let mut area = TransferArea::prepare(dir.path(), "s", p).unwrap().unwrap();
        fs::write(area.path().join("vazado.pdf"), b"x").unwrap();
        let records = area.reconcile();
        assert_eq!(
            records[0].violation,
            Some(TransferViolation::DirectionBlocked)
        );
        assert!(!area.path().join("vazado.pdf").exists());
    }

    #[test]
    fn passing_the_entry_cap_removes_what_could_not_be_checked() {
        let dir = tempfile::tempdir().unwrap();
        let mut p = policy();
        p.host_to_client = false;
        let mut area = TransferArea::prepare(dir.path(), "s", p).unwrap().unwrap();
        let sent = dir.path().join("enviado.pdf");
        fs::write(&sent, b"pdf").unwrap();
        area.send(&sent).unwrap();
        // Com a raiz cheia, a varredura passa do teto antes de abrir qualquer subpasta.
        for i in 0..MAX_ENTRIES {
            fs::create_dir(area.path().join(format!("d{i}"))).unwrap();
        }
        fs::create_dir(area.path().join("z")).unwrap();
        fs::write(area.path().join("z").join("instalar.exe"), b"MZ").unwrap();

        let records = area.reconcile();
        assert_eq!(
            records.last().and_then(|r| r.violation),
            Some(TransferViolation::TooManyEntries),
            "{records:?}"
        );
        assert!(!area.path().join("z").exists());
        assert!(!area.path().join("d0").exists());
        assert!(area.path().join("enviado.pdf").exists());
        assert!(area.reconcile().is_empty());
    }
}
