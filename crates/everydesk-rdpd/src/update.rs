//! Binário trocado por uma atualização do pacote (T-235). Sem isto, o processo seguia no binário antigo
//! até a sessão acabar ou o endpoint mudar, e as correções da versão nova não entravam.

use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::time::Duration;

/// Saída da troca. A unit reinicia o serviço sem tratar essa saída como falha (`RestartForceExitStatus` e
/// `SuccessExitStatus`); com a unit antiga ainda carregada no gerenciador da sessão, o
/// `Restart=on-failure` o reinicia do mesmo jeito.
pub const EXIT_CODE: i32 = 75;
/// Entre ver a troca e sair passa ao menos um intervalo, para o gerenciador de pacotes terminar.
const POLL: Duration = Duration::from_secs(30);

/// Binário em execução: o caminho e a identidade (dispositivo e inode) que ele tinha ao iniciar.
pub struct Binary {
    path: PathBuf,
    id: (u64, u64),
}

impl Binary {
    pub fn running() -> Option<Self> {
        Self::at(std::env::current_exe().ok()?)
    }

    fn at(path: PathBuf) -> Option<Self> {
        let meta = std::fs::metadata(&path).ok()?;
        Some(Self {
            id: (meta.dev(), meta.ino()),
            path,
        })
    }

    /// O pacote grava o binário novo noutro arquivo e o renomeia por cima, e o caminho passa a outro
    /// inode. Sem o arquivo (remoção do pacote), não há versão nova para subir.
    fn replaced(&self) -> bool {
        std::fs::metadata(&self.path).is_ok_and(|meta| (meta.dev(), meta.ino()) != self.id)
    }
}

/// Termina quando o binário foi trocado há pelo menos um intervalo e `idle` diz que não há conexão no ar.
pub async fn replaced_while_idle(binary: Binary, idle: impl Fn() -> bool) {
    let mut ticks = tokio::time::interval(POLL);
    let mut seen = false;
    loop {
        ticks.tick().await;
        if !binary.replaced() {
            seen = false;
            continue;
        }
        if seen && idle() {
            return;
        }
        seen = true;
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::path::Path;

    use tokio::time::timeout;

    use super::*;

    /// Como o dpkg e o rpm: arquivo novo ao lado, renomeado por cima do antigo.
    fn replace(path: &Path) {
        let new = path.with_extension("dpkg-new");
        std::fs::write(&new, b"novo").unwrap();
        std::fs::rename(&new, path).unwrap();
    }

    #[test]
    fn a_new_file_renamed_over_the_path_is_a_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("everydesk-rdpd");
        std::fs::write(&path, b"antigo").unwrap();
        let binary = Binary::at(path.clone()).unwrap();
        assert!(!binary.replaced());

        replace(&path);
        assert!(binary.replaced());

        std::fs::remove_file(&path).unwrap();
        assert!(
            !binary.replaced(),
            "sem o arquivo não há versão nova para subir"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn waits_a_full_interval_and_for_the_last_connection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("everydesk-rdpd");
        std::fs::write(&path, b"antigo").unwrap();
        let idle = Cell::new(false);
        let waiting = replaced_while_idle(Binary::at(path.clone()).unwrap(), || idle.get());
        tokio::pin!(waiting);

        assert!(timeout(POLL * 3, &mut waiting).await.is_err(), "sem troca");
        replace(&path);
        assert!(
            timeout(POLL * 3, &mut waiting).await.is_err(),
            "trocado, com conexão no ar"
        );
        idle.set(true);
        assert!(timeout(POLL * 2, &mut waiting).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn the_replacement_is_seen_twice_before_leaving() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("everydesk-rdpd");
        std::fs::write(&path, b"antigo").unwrap();
        let binary = Binary::at(path.clone()).unwrap();
        replace(&path);
        let waiting = replaced_while_idle(binary, || true);
        tokio::pin!(waiting);

        assert!(
            timeout(POLL - Duration::from_millis(1), &mut waiting)
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(2), &mut waiting)
                .await
                .is_ok()
        );
    }
}
