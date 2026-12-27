//! Keytab do `TERMSRV/<host>` do servidor próprio (SPEC §6.18, passo 5, T-191). Com ela o agente decifra o
//! ticket Kerberos que o cliente apresenta e devolve ao servidor só a parte cifrada, como faz com a chave
//! da sessão NTLM. A chave do serviço não sai do agente: o arquivo é só do usuário do agente e selado pelo
//! `systemd-creds`, como o hash NT.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use everydesk_kerberos::Keytab;
use zeroize::Zeroizing;

use crate::ntlm::{SEALED, Sealer, remove_if_present, write_private};

/// O nome entra na selagem: o arquivo não abre como outra credencial do agente.
const CREDENTIAL: &str = "everydesk-termsrv-keytab";
const FILE: &str = "termsrv.keytab";

#[derive(Debug)]
pub struct KeytabStore {
    dir: PathBuf,
    sealer: Option<Sealer>,
    /// A keytab já lida: abrir pelo TPM custa perto de um segundo a cada conexão. A trava também
    /// serializa a troca com a leitura.
    cache: Mutex<Option<Keytab>>,
}

impl KeytabStore {
    pub fn new(dir: PathBuf, sealer: Option<Sealer>) -> Self {
        Self {
            dir,
            sealer,
            cache: Mutex::default(),
        }
    }

    pub fn is_sealed(&self) -> bool {
        self.sealer.is_some()
    }

    fn plain_path(&self) -> PathBuf {
        self.dir.join(FILE)
    }

    fn sealed_path(&self) -> PathBuf {
        self.dir.join(format!("{FILE}.{SEALED}"))
    }

    fn guard(&self) -> MutexGuard<'_, Option<Keytab>> {
        self.cache.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Só grava keytab que tem chave AES de um `TERMSRV/<host>`, e só essas entradas: o resto dela (a
    /// conta da máquina, outros serviços) nem chega ao disco. Diz se a guardada mudou.
    pub fn save(&self, bytes: &[u8]) -> io::Result<(Keytab, bool)> {
        let keytab =
            Keytab::parse(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let kept = keytab.to_bytes();
        let mut cache = self.guard();
        // A ilegível (selada em outra instalação, corrompida) dá lugar à nova.
        if self
            .stored(&mut cache)
            .ok()
            .flatten()
            .is_some_and(|current| *current.to_bytes() == *kept)
        {
            return Ok((keytab, false));
        }
        let (contents, path, other) = match &self.sealer {
            Some(sealer) => (
                Zeroizing::new(sealer.seal(CREDENTIAL, &kept)?),
                self.sealed_path(),
                self.plain_path(),
            ),
            None => (kept, self.plain_path(), self.sealed_path()),
        };
        write_private(&self.dir, &path, &contents)?;
        remove_if_present(&other)?;
        *cache = Some(keytab.clone());
        Ok((keytab, true))
    }

    /// Do cache ou do disco. A keytab gravada antes da selagem é selada na primeira leitura.
    pub fn load(&self) -> io::Result<Option<Keytab>> {
        self.stored(&mut self.guard())
    }

    fn stored(&self, cache: &mut Option<Keytab>) -> io::Result<Option<Keytab>> {
        if let Some(keytab) = cache.as_ref() {
            return Ok(Some(keytab.clone()));
        }
        let bytes = match fs::read(self.sealed_path()) {
            Ok(sealed) => {
                let sealer = self
                    .sealer
                    .as_ref()
                    .ok_or_else(|| io::Error::other("keytab selada, mas sem o systemd-creds"))?;
                let bytes = sealer.open(CREDENTIAL, &sealed)?;
                if sealer.lacks_tpm(&sealed) {
                    let resealed = sealer
                        .seal(CREDENTIAL, &bytes)
                        .map(Zeroizing::new)
                        .and_then(|resealed| {
                            write_private(&self.dir, &self.sealed_path(), &resealed)
                        });
                    match resealed {
                        Ok(()) => tracing::info!("keytab selada de novo, agora com o TPM"),
                        Err(e) => tracing::warn!(error = %e, "keytab segue selada sem o TPM"),
                    }
                }
                bytes
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => match read(&self.plain_path())? {
                Some(bytes) => {
                    if let Some(sealer) = &self.sealer {
                        let sealed = Zeroizing::new(sealer.seal(CREDENTIAL, &bytes)?);
                        write_private(&self.dir, &self.sealed_path(), &sealed)?;
                        remove_if_present(&self.plain_path())?;
                    }
                    bytes
                }
                None => return Ok(None),
            },
            Err(e) => return Err(e),
        };
        let keytab =
            Keytab::parse(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        *cache = Some(keytab.clone());
        Ok(Some(keytab))
    }

    pub fn remove(&self) -> io::Result<bool> {
        let mut cache = self.guard();
        *cache = None;
        let sealed = remove_if_present(&self.sealed_path())?;
        let plain = remove_if_present(&self.plain_path())?;
        Ok(sealed || plain)
    }
}

fn read(path: &Path) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use everydesk_kerberos::testing::{HOST, KeytabEntry, REALM, keytab};

    use super::*;
    use crate::ntlm::tests::{fake_sealer, fake_tpm_sealer, files, mode, sealings};

    #[test]
    fn keeps_only_the_service_entries_of_a_keytab() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kerberos");
        let store = KeytabStore::new(path.clone(), None);
        assert!(store.load().unwrap().is_none());

        let machine = KeytabEntry {
            components: &["host", HOST],
            ..KeytabEntry::service()
        };
        assert_eq!(
            store.save(&keytab(&[machine])).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(!path.exists(), "keytab sem o TERMSRV não chega ao disco");

        let (saved, changed) = store
            .save(&keytab(&[machine, KeytabEntry::service()]))
            .unwrap();
        assert!(changed);
        assert_eq!(
            saved.principals(),
            [format!("TERMSRV/{HOST}@{REALM} (kvno 2, etype 18)")]
        );
        assert_eq!(mode(&path), 0o700);
        assert_eq!(mode(&path.join("termsrv.keytab")), 0o600);
        assert_eq!(files(&path), ["termsrv.keytab"]);
        assert_eq!(
            fs::read(path.join("termsrv.keytab")).unwrap(),
            keytab(&[KeytabEntry::service()]),
            "a chave da conta da máquina fica de fora"
        );

        assert!(store.remove().unwrap());
        assert!(!store.remove().unwrap());
        assert!(store.load().unwrap().is_none(), "saiu também do cache");
    }

    #[test]
    fn same_keytab_again_is_not_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kerberos");
        let store = KeytabStore::new(path.clone(), None);
        let bytes = keytab(&[KeytabEntry::service()]);
        assert!(store.save(&bytes).unwrap().1);
        assert!(!store.save(&bytes).unwrap().1);
        // Depois de reiniciar, a comparação é com a do disco.
        assert!(!KeytabStore::new(path.clone(), None).save(&bytes).unwrap().1);

        // A senha da conta trocada (kvno novo) muda a keytab.
        let rotated = keytab(&[KeytabEntry {
            kvno: 3,
            key: &[0x44; 32],
            ..KeytabEntry::service()
        }]);
        assert!(store.save(&rotated).unwrap().1);
        assert_eq!(
            store.load().unwrap().unwrap().principals(),
            [format!("TERMSRV/{HOST}@{REALM} (kvno 3, etype 18)")]
        );

        // A corrompida dá lugar à nova.
        fs::write(path.join("termsrv.keytab"), b"lixo").unwrap();
        let fresh = KeytabStore::new(path.clone(), None);
        assert!(fresh.load().is_err());
        assert!(fresh.save(&bytes).unwrap().1);
    }

    #[test]
    fn sealed_keytab_survives_a_restart_and_never_lands_in_clear() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kerberos");
        let sealer = fake_sealer(dir.path());
        let store = KeytabStore::new(path.clone(), Some(sealer.clone()));
        let bytes = keytab(&[KeytabEntry::service()]);
        store.save(&bytes).unwrap();
        assert_eq!(files(&path), ["termsrv.keytab.cred"]);
        assert!(
            fs::read(path.join("termsrv.keytab.cred"))
                .unwrap()
                .starts_with(b"selado:everydesk-termsrv-keytab:")
        );

        let restarted = KeytabStore::new(path.clone(), Some(sealer.clone()));
        assert_eq!(
            restarted.load().unwrap().unwrap().principals(),
            Keytab::parse(&bytes).unwrap().principals()
        );
        // Sem o `systemd-creds`, a selada não abre.
        assert!(KeytabStore::new(path.clone(), None).load().is_err());

        // A gravada em claro antes da selagem é selada na primeira leitura.
        restarted.remove().unwrap();
        KeytabStore::new(path.clone(), None).save(&bytes).unwrap();
        assert_eq!(files(&path), ["termsrv.keytab"]);
        let sealed = KeytabStore::new(path.clone(), Some(sealer));
        assert!(sealed.load().unwrap().is_some());
        assert_eq!(files(&path), ["termsrv.keytab.cred"]);
    }

    #[test]
    fn keytab_sealed_before_the_tpm_is_sealed_again_on_first_read() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        fs::create_dir(&bin).unwrap();
        let path = dir.path().join("kerberos");
        let sealer = || fake_tpm_sealer(&bin);
        let bytes = keytab(&[KeytabEntry::service()]);
        KeytabStore::new(path.clone(), Some(sealer()))
            .save(&bytes)
            .unwrap();

        fs::write(bin.join("tpm"), "").unwrap();
        let store = KeytabStore::new(path.clone(), Some(sealer()));
        assert!(store.load().unwrap().is_some());
        assert_eq!(sealings(&bin, CREDENTIAL), 2);
        let sealed = fs::read(path.join("termsrv.keytab.cred")).unwrap();
        assert!(!sealer().lacks_tpm(&sealed));
        assert!(
            !KeytabStore::new(path.clone(), Some(sealer()))
                .save(&bytes)
                .unwrap()
                .1
        );
        assert_eq!(sealings(&bin, CREDENTIAL), 2);
    }
}
