use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use everydesk_core::ReasonCode;
use russh_sftp::client::SftpSession;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

use crate::audit::{Auditor, SshAuditKind};
use crate::error::SshError;
use crate::policy::{SshPolicy, TransferDirection};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: Option<u64>,
    pub modified_unix: Option<i64>,
}

/// Resultado de uma transferência. O SHA-256 permite correlacionar conteúdo na auditoria sem
/// registrar nomes de arquivo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TransferReport {
    pub direction: TransferDirection,
    pub bytes: u64,
    pub sha256: String,
}

/// SFTP com a política aplicada no cliente: direção, extensão e tamanho, também durante a cópia.
pub struct SftpClient {
    sftp: SftpSession,
    policy: SshPolicy,
    auditor: Auditor,
}

impl fmt::Debug for SftpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpClient")
            .field("policy", &self.policy.sftp)
            .finish_non_exhaustive()
    }
}

enum CopyError {
    Read(io::Error),
    Write(io::Error),
    TooLarge,
}

impl SftpClient {
    pub(crate) fn new(sftp: SftpSession, policy: SshPolicy, auditor: Auditor) -> Self {
        Self {
            sftp,
            policy,
            auditor,
        }
    }

    pub async fn home(&self) -> Result<String, SshError> {
        Ok(self.sftp.canonicalize(".").await?)
    }

    pub async fn list(&self, path: &str) -> Result<Vec<RemoteEntry>, SshError> {
        let entries = self.sftp.read_dir(path).await?;
        let mut listed: Vec<RemoteEntry> = entries
            .map(|entry| {
                let metadata = entry.metadata();
                RemoteEntry {
                    name: entry.file_name(),
                    is_dir: metadata.is_dir(),
                    size: metadata.size,
                    modified_unix: metadata.mtime.map(i64::from),
                }
            })
            // A UI junta o nome à pasta local (`~/Downloads/<nome>`): um nome como `../.profile`
            // deixaria o servidor escolher onde gravar no cliente.
            .filter(|entry| is_single_component(&entry.name))
            .collect();
        listed.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        Ok(listed)
    }

    /// Grava num temporário ao lado do destino e renomeia: nunca fica arquivo pela metade.
    pub async fn download(&self, remote: &str, local: &Path) -> Result<TransferReport, SshError> {
        let direction = TransferDirection::Download;
        let size = self.sftp.metadata(remote).await?.size;
        let local_name = local.to_string_lossy();
        self.check(direction, &[remote, local_name.as_ref()], size)?;
        let max = self.policy.sftp.max_file_bytes;
        let result = async {
            let mut source = self.sftp.open(remote).await?;
            let temp = partial_path(local);
            let mut target = create_private(&temp).await.map_err(local_io)?;
            let copied = copy_limited(&mut source, &mut target, max).await;
            let finished = match copied {
                Ok(done) => match target.sync_all().await {
                    Ok(()) => Ok(done),
                    Err(e) => Err(local_io(e)),
                },
                Err(CopyError::Read(e)) => Err(SshError::Sftp(e.to_string())),
                Err(CopyError::Write(e)) => Err(local_io(e)),
                Err(CopyError::TooLarge) => Err(SshError::Policy(ReasonCode::SftpTooLarge)),
            };
            drop(target);
            match finished {
                Ok(done) => {
                    tokio::fs::rename(&temp, local).await.map_err(local_io)?;
                    Ok(done)
                }
                Err(error) => {
                    let _ = tokio::fs::remove_file(&temp).await;
                    Err(error)
                }
            }
        }
        .await;
        self.finish(direction, result)
    }

    pub async fn upload(&self, local: &Path, remote: &str) -> Result<TransferReport, SshError> {
        let direction = TransferDirection::Upload;
        let size = tokio::fs::metadata(local).await.map_err(local_io)?.len();
        let local_name = local.to_string_lossy();
        // Renomear no envio não contorna o bloqueio: valem o nome local e o remoto.
        self.check(direction, &[remote, local_name.as_ref()], Some(size))?;
        let max = self.policy.sftp.max_file_bytes;
        let result = async {
            let mut source = tokio::fs::File::open(local).await.map_err(local_io)?;
            let mut target = self.sftp.create(remote).await?;
            let copied = copy_limited(&mut source, &mut target, max).await;
            let finished = match copied {
                Ok(done) => match target.shutdown().await {
                    Ok(()) => Ok(done),
                    Err(e) => Err(SshError::Sftp(e.to_string())),
                },
                Err(CopyError::Read(e)) => Err(local_io(e)),
                Err(CopyError::Write(e)) => Err(SshError::Sftp(e.to_string())),
                // O arquivo cresceu depois da checagem inicial: o limite vale durante a cópia.
                Err(CopyError::TooLarge) => Err(SshError::Policy(ReasonCode::SftpTooLarge)),
            };
            if finished.is_err() {
                drop(target);
                let _ = self.sftp.remove_file(remote).await;
            }
            finished
        }
        .await;
        self.finish(direction, result)
    }

    pub async fn close(self) {
        let _ = self.sftp.close().await;
    }

    fn check(
        &self,
        direction: TransferDirection,
        names: &[&str],
        size: Option<u64>,
    ) -> Result<(), SshError> {
        for name in names {
            if let Err(code) = self.policy.check_transfer(direction, name, size) {
                self.auditor.audit(SshAuditKind::TransferDenied, |r| {
                    r.direction = Some(direction);
                    r.code = Some(code);
                });
                return Err(SshError::Policy(code));
            }
        }
        Ok(())
    }

    fn finish(
        &self,
        direction: TransferDirection,
        result: Result<(u64, String), SshError>,
    ) -> Result<TransferReport, SshError> {
        match result {
            Ok((bytes, sha256)) => {
                self.auditor.audit(SshAuditKind::TransferCompleted, |r| {
                    r.direction = Some(direction);
                    r.bytes = Some(bytes);
                    r.content_sha256 = Some(sha256.clone());
                });
                Ok(TransferReport {
                    direction,
                    bytes,
                    sha256,
                })
            }
            Err(error) => {
                let kind = if matches!(error, SshError::Policy(_)) {
                    SshAuditKind::TransferDenied
                } else {
                    SshAuditKind::TransferFailed
                };
                self.auditor.audit(kind, |r| {
                    r.direction = Some(direction);
                    r.code = Some(error.code());
                });
                Err(error)
            }
        }
    }
}

/// `\` conta como separador porque o cliente também roda no Windows.
fn is_single_component(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && !name.contains(['/', '\\', '\0'])
}

fn local_io(error: io::Error) -> SshError {
    SshError::LocalIo(error.to_string())
}

fn partial_path(local: &Path) -> PathBuf {
    let dir = local.parent().unwrap_or_else(|| Path::new("."));
    dir.join(format!(".everydesk-parcial-{}", Uuid::new_v4().simple()))
}

async fn create_private(path: &Path) -> io::Result<tokio::fs::File> {
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path).await
}

async fn copy_limited<R, W>(
    source: &mut R,
    target: &mut W,
    max: u64,
) -> Result<(u64, String), CopyError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; 64 * 1024];
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    loop {
        let read = source.read(&mut buffer).await.map_err(CopyError::Read)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > max {
            return Err(CopyError::TooLarge);
        }
        hasher.update(&buffer[..read]);
        target
            .write_all(&buffer[..read])
            .await
            .map_err(CopyError::Write)?;
    }
    target.flush().await.map_err(CopyError::Write)?;
    Ok((total, hex::encode(hasher.finalize())))
}
