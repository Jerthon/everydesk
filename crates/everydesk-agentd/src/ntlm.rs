//! Hash NT da senha da conta, com o qual o agente confere o NLA do servidor próprio (SPEC §6.18,
//! T-193). O hash não sai do agente: a resposta NTLMv2 do cliente é conferida aqui, e o servidor recebe
//! só a chave da sessão. Um arquivo por UID, só do usuário do agente, selado pelo `systemd-creds`
//! quando ele atende quem não tem privilégio (systemd 256 ou mais novo): a chave do host e, havendo
//! TPM2, o TPM. A cópia do arquivo não serve em outra instalação nem em outra máquina; sem selagem, o
//! hash vale como senha no NTLM e se quebra offline com facilidade.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

pub const HASH_LEN: usize = 16;
pub type NtHash = Zeroizing<[u8; HASH_LEN]>;

pub const PASSWD: &str = "/etc/passwd";
pub(crate) const SEALED: &str = "cred";

/// Só conta local tem hash guardado. O hash da senha de uma conta de domínio (SSSD) valeria contra o
/// domínio inteiro (pass-the-hash) e iria junto em qualquer cópia de `/var/lib`; conta de domínio
/// entra com Kerberos (SPEC §6.18, passo 5). O erro de leitura volta a quem chama, que recusa: "não é
/// local" abriria o caminho do Kerberos a uma conta local.
pub fn is_local_account(passwd: &Path, uid: u32) -> std::io::Result<bool> {
    fs::read_to_string(passwd).map(|passwd| listed_in_passwd(&passwd, uid))
}

fn listed_in_passwd(passwd: &str, uid: u32) -> bool {
    passwd
        .lines()
        .any(|line| line.split(':').nth(2).and_then(|f| f.parse::<u32>().ok()) == Some(uid))
}

/// `systemd-creds --user`: credencial presa ao UID do agente, ao `machine-id`, à chave do host e, havendo
/// TPM2, ao TPM. Sem privilégio, ele cifra pelo serviço Varlink do systemd.
#[derive(Debug, Clone)]
pub struct Sealer {
    program: PathBuf,
    /// O serviço já sela com o TPM2. No modo `auto`, isso depende do firmware medir o boot (UEFI).
    tpm: bool,
}

/// Modos de selagem do `creds-util.h` do systemd, nos 16 primeiros bytes da credencial: só a chave do
/// host, e a chave do host mais o TPM2, cada um sem e com o escopo de usuário. Modo fora das listas
/// (chave nula, um modo novo) não leva a selar de novo.
const HOST_KEY_ONLY: [u128; 2] = [
    0x5a1c6a86_df9d4096_b1d5a65e_0862f19a,
    0x55b9ed1d_38594d43_a8319d2e_bb332ac6,
];
const HOST_KEY_AND_TPM2: [u128; 2] = [
    0x93a89409_48744490_90caf2fc_93cab553,
    0xef4ac136_79a9480e_a7db6889_7f9f165d,
];

const SYSTEMD_CREDS: &str = "/usr/bin/systemd-creds";
const CREDENTIALS_VARLINK: &str = "/run/systemd/io.systemd.Credentials";
/// O TPM leva perto de um segundo para abrir; o prazo só existe para TPM travado não prender o agente.
const SEAL_TIMEOUT: Duration = Duration::from_secs(10);
/// A saída fica toda no pipe até o fim do processo, que tem 64 KiB; a keytab, a maior entrada, tem no
/// máximo 16 KiB.
const OUTPUT_CAPACITY: usize = 80 * 1024;

impl Sealer {
    /// O serviço Varlink só existe do systemd 256 em diante (Ubuntu 24.04 tem o 255): sem ele, o hash
    /// fica como antes, em arquivo só do agente.
    pub fn detect() -> Option<Self> {
        if !(Path::new(CREDENTIALS_VARLINK).exists() && Path::new(SYSTEMD_CREDS).exists()) {
            return None;
        }
        Self {
            program: PathBuf::from(SYSTEMD_CREDS),
            tpm: false,
        }
        .probed()
    }

    /// Sela um valor de prova com as restrições do próprio agente (SELinux, AppArmor, seccomp). Selagem
    /// que falhasse só na hora de guardar deixaria a conta sem NLA, e não só sem selagem.
    fn probed(self) -> Option<Self> {
        match self.run(
            &["--name=everydesk-ntlm-prova", "encrypt", "-", "-"],
            &[0; HASH_LEN],
        ) {
            Ok(sealed) => Some(Self {
                tpm: sealing_mode(&sealed).is_some_and(|mode| HOST_KEY_AND_TPM2.contains(&mode)),
                ..self
            }),
            Err(e) => {
                tracing::warn!(error = %e, "o systemd-creds não sela aqui; hash NT em arquivo sem selagem");
                None
            }
        }
    }

    #[cfg(test)]
    fn with_program(program: PathBuf) -> Self {
        Self {
            program,
            tpm: false,
        }
    }

    /// Selado antes de o TPM entrar em uso (ligado depois no firmware): sem selar de novo, o arquivo
    /// só ganharia o TPM com outra senha ou outra keytab. O caminho inverso não se faz, porque um boot
    /// sem medição tiraria o TPM do que já o tem.
    pub(crate) fn lacks_tpm(&self, sealed: &[u8]) -> bool {
        self.tpm && sealing_mode(sealed).is_some_and(|mode| HOST_KEY_ONLY.contains(&mode))
    }

    /// O nome entra na credencial: o arquivo de um nome não abre no lugar do de outro.
    pub(crate) fn seal(&self, name: &str, data: &[u8]) -> io::Result<Vec<u8>> {
        self.run(&[&format!("--name={name}"), "encrypt", "-", "-"], data)
    }

    pub(crate) fn open(&self, name: &str, sealed: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        let name = format!("--name={name}");
        Ok(Zeroizing::new(self.run(
            &[&name, "--newline=no", "decrypt", "-", "-"],
            sealed,
        )?))
    }

    fn run(&self, args: &[&str], input: &[u8]) -> io::Result<Vec<u8>> {
        let mut child = Command::new(&self.program)
            .arg("--user")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        // Entrada e saída cabem no buffer do pipe: escrever tudo e só depois esperar não trava.
        child
            .stdin
            .take()
            .expect("stdin em pipe")
            .write_all(input)?;
        let deadline = Instant::now() + SEAL_TIMEOUT;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "systemd-creds sem resposta",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        // Capacidade de sobra: crescer o vetor deixaria cópias do segredo na memória liberada.
        let mut output = Vec::with_capacity(OUTPUT_CAPACITY);
        child
            .stdout
            .take()
            .expect("stdout em pipe")
            .read_to_end(&mut output)?;
        if !status.success() {
            let mut error = String::new();
            let _ = child
                .stderr
                .take()
                .expect("stderr em pipe")
                .read_to_string(&mut error);
            return Err(io::Error::other(format!("systemd-creds: {}", error.trim())));
        }
        Ok(output)
    }
}

/// O `systemd-creds` entrega a credencial em Base64; 24 caracteres cobrem os 16 bytes do modo.
fn sealing_mode(sealed: &[u8]) -> Option<u128> {
    let head = STANDARD.decode(sealed.get(..24)?).ok()?;
    Some(u128::from_be_bytes(head.get(..16)?.try_into().ok()?))
}

/// Um nome por UID: o arquivo de um UID não abre no lugar do de outro.
fn name(uid: u32) -> String {
    format!("everydesk-ntlm-{uid}")
}

/// Arquivo do hash já selado, pronto para entrar no lugar do guardado.
pub struct Staged {
    contents: Zeroizing<Vec<u8>>,
    path: PathBuf,
    other: PathBuf,
}

#[derive(Debug)]
pub struct NtlmStore {
    dir: PathBuf,
    sealer: Option<Sealer>,
    /// Hashes já lidos: abrir pelo TPM custa perto de um segundo, e conexão que nem autenticou não pode
    /// custar uma operação no TPM. A trava também serializa as gravações: a fase `account` e a
    /// `setcred` do mesmo login entregam o hash quase juntas, e uma renomearia o arquivo temporário que
    /// a outra ainda escreve.
    cache: Mutex<HashMap<u32, NtHash>>,
}

impl NtlmStore {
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

    pub fn is_sealed_with_tpm(&self) -> bool {
        self.sealer.as_ref().is_some_and(|sealer| sealer.tpm)
    }

    fn plain_path(&self, uid: u32) -> PathBuf {
        self.dir.join(uid.to_string())
    }

    fn sealed_path(&self, uid: u32) -> PathBuf {
        self.dir.join(format!("{uid}.{SEALED}"))
    }

    fn guard(&self) -> MutexGuard<'_, HashMap<u32, NtHash>> {
        self.cache.lock().unwrap_or_else(|p| p.into_inner())
    }

    #[cfg(test)]
    pub fn save(&self, uid: u32, hash: &[u8; HASH_LEN]) -> io::Result<bool> {
        match self.prepare(uid, hash)? {
            Some(staged) => self.commit(uid, hash, &staged),
            None => Ok(false),
        }
    }

    /// Sela o hash novo sem trava nenhuma: com o TPM leva perto de um segundo, e a conferência do NLA
    /// de outra conta não pode esperar por isso. `None` quando é o guardado: o mesmo login entrega o
    /// mesmo hash mais de uma vez.
    pub fn prepare(&self, uid: u32, hash: &[u8; HASH_LEN]) -> io::Result<Option<Staged>> {
        {
            let mut cache = self.guard();
            // O guardado que não abre mais (TPM trocado, cópia de outra máquina) é substituído pelo novo.
            match self.stored(&mut cache, uid) {
                Ok(Some(current)) if *current == *hash => return Ok(None),
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(uid, error = %e, "hash NT guardado ilegível; gravando o novo")
                }
            }
        }
        self.stage(uid, hash).map(Some)
    }

    /// Devolve se o hash mudou: outra entrega do mesmo hash pode ter chegado antes.
    pub fn commit(&self, uid: u32, hash: &[u8; HASH_LEN], staged: &Staged) -> io::Result<bool> {
        let mut cache = self.guard();
        if cache.get(&uid).is_some_and(|current| **current == *hash) {
            return Ok(false);
        }
        self.put(staged)?;
        cache.insert(uid, Zeroizing::new(*hash));
        Ok(true)
    }

    pub fn load(&self, uid: u32) -> io::Result<Option<NtHash>> {
        let mut cache = self.guard();
        self.stored(&mut cache, uid)
    }

    pub fn contains(&self, uid: u32) -> bool {
        let _serial = self.guard();
        self.sealed_path(uid).is_file() || self.plain_path(uid).is_file()
    }

    pub fn remove(&self, uid: u32) -> io::Result<bool> {
        let mut cache = self.guard();
        cache.remove(&uid);
        let sealed = remove_if_present(&self.sealed_path(uid))?;
        let plain = remove_if_present(&self.plain_path(uid))?;
        Ok(sealed || plain)
    }

    pub fn remove_all(&self) -> io::Result<usize> {
        let mut cache = self.guard();
        cache.clear();
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        let mut removed = 0;
        for entry in entries {
            fs::remove_file(entry?.path())?;
            removed += 1;
        }
        Ok(removed)
    }

    /// Do cache ou do disco. O hash de antes da selagem é selado na primeira leitura.
    fn stored(&self, cache: &mut HashMap<u32, NtHash>, uid: u32) -> io::Result<Option<NtHash>> {
        if let Some(hash) = cache.get(&uid) {
            return Ok(Some(hash.clone()));
        }
        let hash = match fs::read(self.sealed_path(uid)) {
            Ok(sealed) => {
                let sealer = self
                    .sealer
                    .as_ref()
                    .ok_or_else(|| io::Error::other("hash NT selado, mas sem o systemd-creds"))?;
                let hash = to_hash(&sealer.open(&name(uid), &sealed)?)
                    .ok_or_else(|| invalid("hash NT selado com tamanho inválido"))?;
                if sealer.lacks_tpm(&sealed) {
                    // O que já está no disco segue valendo: a falha aqui não tira o NLA da conta.
                    match self.write(uid, &hash) {
                        Ok(()) => tracing::info!(uid, "hash NT selado de novo, agora com o TPM"),
                        Err(e) => tracing::warn!(uid, error = %e, "hash NT segue selado sem o TPM"),
                    }
                }
                hash
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let Some(hash) = read_plain(&self.plain_path(uid))? else {
                    return Ok(None);
                };
                if self.sealer.is_some() {
                    self.write(uid, &hash)?;
                }
                hash
            }
            Err(e) => return Err(e),
        };
        cache.insert(uid, hash.clone());
        Ok(Some(hash))
    }

    fn write(&self, uid: u32, hash: &[u8; HASH_LEN]) -> io::Result<()> {
        self.put(&self.stage(uid, hash)?)
    }

    /// Selado quando dá.
    fn stage(&self, uid: u32, hash: &[u8; HASH_LEN]) -> io::Result<Staged> {
        Ok(match &self.sealer {
            Some(sealer) => Staged {
                contents: Zeroizing::new(sealer.seal(&name(uid), hash)?),
                path: self.sealed_path(uid),
                other: self.plain_path(uid),
            },
            None => Staged {
                contents: Zeroizing::new(hash.to_vec()),
                path: self.plain_path(uid),
                other: self.sealed_path(uid),
            },
        })
    }

    /// Escrita atômica; a outra forma do arquivo sai.
    fn put(&self, staged: &Staged) -> io::Result<()> {
        write_private(&self.dir, &staged.path, &staged.contents)?;
        remove_if_present(&staged.other)?;
        Ok(())
    }
}

/// Arquivo 0600 num diretório 0700, só do usuário do agente, com escrita atômica: queda no meio não deixa
/// arquivo pela metade.
pub(crate) fn write_private(dir: &Path, path: &Path, contents: &[u8]) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    let name = path
        .file_name()
        .ok_or_else(|| invalid("caminho sem nome de arquivo"))?;
    let tmp = dir.join(format!(".{}.tmp", name.to_string_lossy()));
    let _ = fs::remove_file(&tmp);
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(contents)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)
}

pub(crate) fn remove_if_present(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn read_plain(path: &Path) -> io::Result<Option<NtHash>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    to_hash(&bytes).map(Some).ok_or_else(|| {
        invalid(&format!(
            "hash NT em {} com tamanho inválido",
            path.display()
        ))
    })
}

/// Falhas da conferência por conta que passam sem espera numa janela.
const FREE_FAILURES: u32 = 10;
const FAILURE_WINDOW: Duration = Duration::from_secs(60);
const PACING_STEP: Duration = Duration::from_millis(500);
const PACING_MAX: Duration = Duration::from_secs(5);

/// Espaça a conferência NTLM da conta que acumula respostas erradas (T-199). Sem isso, um processo da
/// própria conta usaria o agente como oráculo rápido da senha, e o hash selado aqui não protegeria nada.
/// Quem vem pela rede já passou pelo limite do servidor, que chama bem menos que isso. Espera, em vez de
/// recusa, para quem ataca não trancar o titular.
#[derive(Debug, Default)]
pub struct Pacing {
    failures: Mutex<HashMap<u32, FailureWindow>>,
    /// Com a conta acima das falhas grátis, uma conferência por vez: chamadas em paralelo não somam. A
    /// vez é da conta: o espaçamento de uma não atrasa a conferência de outra além do prazo do servidor.
    turns: Mutex<HashMap<u32, Arc<tokio::sync::Mutex<()>>>>,
}

#[derive(Debug, Clone, Copy)]
struct FailureWindow {
    start: Instant,
    count: u32,
}

impl Pacing {
    /// A vez e a espera devidas pela conta antes de conferir. Guardar o resultado até a conferência
    /// terminar.
    pub async fn wait(&self, uid: u32) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        if self.delay(uid, Instant::now()).is_zero() {
            return None;
        }
        let turn = {
            let mut turns = self
                .turns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Conta sem conferência em curso nem na fila sai da tabela.
            turns.retain(|&other, turn| other == uid || Arc::strong_count(turn) > 1);
            Arc::clone(turns.entry(uid).or_default())
        };
        let turn = turn.lock_owned().await;
        tokio::time::sleep(self.delay(uid, Instant::now())).await;
        Some(turn)
    }

    pub fn failed(&self, uid: u32, now: Instant) {
        let mut failures = self
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let window = failures.entry(uid).or_insert(FailureWindow {
            start: now,
            count: 0,
        });
        if now.saturating_duration_since(window.start) >= FAILURE_WINDOW {
            *window = FailureWindow {
                start: now,
                count: 0,
            };
        }
        window.count = window.count.saturating_add(1);
        if window.count == FREE_FAILURES + 1 {
            tracing::warn!(
                uid,
                "respostas NTLM erradas demais da conta; conferências espaçadas"
            );
        }
    }

    fn delay(&self, uid: u32, now: Instant) -> Duration {
        let failures = self
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match failures.get(&uid) {
            Some(window)
                if now.saturating_duration_since(window.start) < FAILURE_WINDOW
                    && window.count > FREE_FAILURES =>
            {
                PACING_STEP
                    .saturating_mul(window.count - FREE_FAILURES)
                    .min(PACING_MAX)
            }
            _ => Duration::ZERO,
        }
    }
}

fn to_hash(bytes: &[u8]) -> Option<NtHash> {
    let bytes: &[u8; HASH_LEN] = bytes.try_into().ok()?;
    Some(Zeroizing::new(*bytes))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Até as falhas grátis, nenhuma espera; depois, meio segundo a mais por falha até 5 s, só para a
    /// conta que errou e só dentro da janela.
    #[test]
    fn wrong_responses_pace_only_the_account_that_made_them() {
        let pacing = Pacing::default();
        let start = Instant::now();
        for _ in 0..FREE_FAILURES {
            pacing.failed(1000, start);
        }
        assert_eq!(pacing.delay(1000, start), Duration::ZERO);
        pacing.failed(1000, start);
        assert_eq!(pacing.delay(1000, start), PACING_STEP);
        for _ in 0..50 {
            pacing.failed(1000, start);
        }
        assert_eq!(pacing.delay(1000, start), PACING_MAX);
        assert_eq!(pacing.delay(1001, start), Duration::ZERO);
        assert_eq!(pacing.delay(1000, start + FAILURE_WINDOW), Duration::ZERO);
        pacing.failed(1000, start + FAILURE_WINDOW);
        assert_eq!(pacing.delay(1000, start + FAILURE_WINDOW), Duration::ZERO);
    }

    /// Acima das falhas grátis, conferências em paralelo esperam uma de cada vez.
    #[tokio::test(start_paused = true)]
    async fn paced_verifications_take_turns() {
        let pacing = std::sync::Arc::new(Pacing::default());
        for _ in 0..=FREE_FAILURES {
            pacing.failed(1000, Instant::now());
        }
        let start = tokio::time::Instant::now();
        let first = pacing.wait(1000).await;
        assert!(first.is_some());
        let second = {
            let pacing = std::sync::Arc::clone(&pacing);
            tokio::spawn(async move {
                let _turn = pacing.wait(1000).await;
                tokio::time::Instant::now()
            })
        };
        tokio::time::sleep(PACING_STEP * 3).await;
        drop(first);
        let finished = second.await.unwrap();
        assert!(
            finished - start >= PACING_STEP * 4,
            "a segunda não esperou a vez"
        );
        assert!(pacing.wait(1001).await.is_none());
    }

    /// Com outra conta espaçada na fila, a conferência desta espera só o próprio espaçamento: cabe nos
    /// 10 s que o servidor próprio dá ao agente.
    #[tokio::test(start_paused = true)]
    async fn another_account_in_the_queue_does_not_delay_this_one() {
        for ahead in 0..=2 {
            let pacing = std::sync::Arc::new(Pacing::default());
            for _ in 0..FREE_FAILURES + 20 {
                pacing.failed(1000, Instant::now());
                pacing.failed(1001, Instant::now());
            }
            let others: Vec<_> = (0..ahead)
                .map(|_| {
                    let pacing = std::sync::Arc::clone(&pacing);
                    tokio::spawn(async move {
                        let _turn = pacing.wait(1001).await;
                        pacing.failed(1001, Instant::now());
                    })
                })
                .collect();
            tokio::task::yield_now().await;
            let start = tokio::time::Instant::now();
            drop(pacing.wait(1000).await);
            let waited = tokio::time::Instant::now() - start;
            assert!(
                waited <= PACING_MAX,
                "{ahead} conferência(s) da outra conta à frente: {waited:?}"
            );
            for other in others {
                other.await.unwrap();
            }
        }
    }

    pub(crate) fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    pub(crate) fn files(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Escrito por outro processo: escrito aqui, o arquivo fica aberto para escrita no filho que outro
    /// teste cria ao mesmo tempo (entre o fork e o exec), e executá-lo dá "Text file busy".
    fn executable(path: &Path, script: &str) {
        // nosemgrep: everydesk-shell-command (teste; o comando é fixo e o caminho vai como argumento)
        let mut child = Command::new("sh")
            .args(["-c", r#"cat > "$1" && chmod 700 "$1""#, "sh"])
            .arg(path)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }

    /// O `systemd-creds` de mentira: "selado:<nome>:" e o conteúdo; abre só com o mesmo nome. Com o
    /// arquivo `portao` ao lado do programa, a selagem anota `selando` e espera até 5 s pelo `pode`,
    /// anotando `viu-pode` se ele vier: o teste confere o que o agente faz enquanto ela dura.
    pub(crate) fn fake_sealer(dir: &Path) -> Sealer {
        let program = dir.join("systemd-creds");
        executable(
            &program,
            r#"#!/bin/sh
dir=$(dirname "$0")
for arg in "$@"; do
  case "$arg" in
    --name=*) name="${arg#--name=}" ;;
    encrypt|decrypt) mode="$arg" ;;
  esac
done
prefix="selado:$name:"
input=$(mktemp)
cat > "$input"
if [ "$mode" = encrypt ]; then
  if [ -e "$dir/portao" ]; then
    touch "$dir/selando"
    i=0
    while [ ! -e "$dir/pode" ] && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
    if [ -e "$dir/pode" ]; then touch "$dir/viu-pode"; fi
  fi
  printf '%s' "$prefix"
  cat "$input"
elif [ "$(head -c ${#prefix} "$input")" = "$prefix" ]; then
  tail -c +$((${#prefix} + 1)) "$input"
else
  echo "Name in credential doesn't match expectations." >&2
  rm -f "$input"
  exit 1
fi
rm -f "$input"
"#,
        );
        Sealer::with_program(program)
    }

    /// Como o de cima, mas em Base64 e com o modo na frente: o do TPM quando há o arquivo `tpm` ao lado
    /// do programa, um fora das listas quando há o `outro`, e o só do host quando não há nenhum. Cada chamada fica anotada em `calls`. Já vem com a
    /// prova feita, como do `detect`.
    pub(crate) fn fake_tpm_sealer(dir: &Path) -> Sealer {
        let octal = |mode: u128| -> String {
            mode.to_be_bytes()
                .iter()
                .map(|b| format!("\\{b:03o}"))
                .collect()
        };
        let program = dir.join("systemd-creds");
        executable(
            &program,
            &format!(
                r#"#!/bin/sh
dir=$(dirname "$0")
for arg in "$@"; do
  case "$arg" in
    --name=*) name="${{arg#--name=}}" ;;
    encrypt|decrypt) mode="$arg" ;;
  esac
done
echo "$mode $name" >> "$dir/calls"
prefix="$name:"
input=$(mktemp)
cat > "$input"
if [ "$mode" = encrypt ]; then
  {{ if [ -e "$dir/outro" ]; then printf '{other}'; elif [ -e "$dir/tpm" ]; then printf '{tpm}'; else printf '{host}'; fi; printf '%s' "$prefix"; cat "$input"; }} | base64 -w0
else
  base64 -d < "$input" | tail -c +17 > "$input.claro"
  if [ "$(head -c ${{#prefix}} "$input.claro")" != "$prefix" ]; then
    echo "Name in credential doesn't match expectations." >&2
    rm -f "$input" "$input.claro"
    exit 1
  fi
  tail -c +$((${{#prefix}} + 1)) "$input.claro"
  rm -f "$input.claro"
fi
rm -f "$input"
"#,
                tpm = octal(HOST_KEY_AND_TPM2[1]),
                other = octal(0x11111111_22222222_33333333_44444444),
                host = octal(HOST_KEY_ONLY[1]),
            ),
        );
        Sealer::with_program(program).probed().unwrap()
    }

    pub(crate) fn sealings(dir: &Path, name: &str) -> usize {
        fs::read_to_string(dir.join("calls"))
            .unwrap()
            .matches(&format!("encrypt {name}\n"))
            .count()
    }

    #[test]
    fn hash_sealed_before_the_tpm_is_sealed_again_on_first_read() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        fs::create_dir(&bin).unwrap();
        let ntlm = dir.path().join("ntlm");
        let file = ntlm.join("1000.cred");
        let sealer = || fake_tpm_sealer(&bin);
        let load = || {
            *NtlmStore::new(ntlm.clone(), Some(sealer()))
                .load(1000)
                .unwrap()
                .unwrap()
        };

        NtlmStore::new(ntlm.clone(), Some(sealer()))
            .save(1000, &[3; HASH_LEN])
            .unwrap();
        assert_eq!(
            sealing_mode(&fs::read(&file).unwrap()),
            Some(HOST_KEY_ONLY[1])
        );
        assert_eq!(load(), [3; HASH_LEN]);
        assert_eq!(
            sealings(&bin, "everydesk-ntlm-1000"),
            1,
            "sem TPM, nada a selar de novo"
        );

        // TPM ligado no firmware: a primeira leitura sela de novo; a do agente seguinte, não.
        fs::write(bin.join("tpm"), "").unwrap();
        assert_eq!(load(), [3; HASH_LEN]);
        assert_eq!(
            sealing_mode(&fs::read(&file).unwrap()),
            Some(HOST_KEY_AND_TPM2[1])
        );
        assert_eq!(load(), [3; HASH_LEN]);
        assert_eq!(sealings(&bin, "everydesk-ntlm-1000"), 2);

        // Boot sem medição: o TPM não sai do que já o tem.
        fs::remove_file(bin.join("tpm")).unwrap();
        assert_eq!(load(), [3; HASH_LEN]);
        assert_eq!(
            sealing_mode(&fs::read(&file).unwrap()),
            Some(HOST_KEY_AND_TPM2[1])
        );
        assert_eq!(sealings(&bin, "everydesk-ntlm-1000"), 2);
        assert_eq!(files(&ntlm), ["1000.cred"]);

        // Modo fora das listas na prova (chave nula, um modo novo) não conta como TPM.
        fs::write(bin.join("outro"), "").unwrap();
        assert!(!sealer().tpm);
        assert!(!sealer().lacks_tpm(&fs::read(&file).unwrap()));
    }

    #[test]
    fn saves_private_files_and_reports_changes() {
        let dir = tempfile::tempdir().unwrap();
        let store = NtlmStore::new(dir.path().join("ntlm"), None);
        assert!(!store.contains(1000));
        assert!(store.load(1000).unwrap().is_none());

        assert!(store.save(1000, &[7; HASH_LEN]).unwrap());
        assert_eq!(mode(&dir.path().join("ntlm")), 0o700);
        assert_eq!(mode(&dir.path().join("ntlm/1000")), 0o600);
        assert_eq!(*store.load(1000).unwrap().unwrap(), [7; HASH_LEN]);
        assert!(!store.save(1000, &[7; HASH_LEN]).unwrap(), "mesmo hash");
        assert!(store.save(1000, &[8; HASH_LEN]).unwrap(), "senha trocada");
        assert_eq!(*store.load(1000).unwrap().unwrap(), [8; HASH_LEN]);
        assert_eq!(
            files(&dir.path().join("ntlm")),
            ["1000"],
            "sobrou arquivo temporário"
        );
    }

    #[test]
    fn sealed_hash_survives_a_restart_and_never_lands_in_clear() {
        let dir = tempfile::tempdir().unwrap();
        let ntlm = dir.path().join("ntlm");
        let sealer = fake_sealer(dir.path());
        let store = NtlmStore::new(ntlm.clone(), Some(sealer.clone()));
        // Bytes que o shell poderia estragar: NUL, quebra de linha e o fim da tabela.
        let hash = [0, b'\n', 0xff, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
        assert!(store.save(1000, &hash).unwrap());
        assert_eq!(files(&ntlm), ["1000.cred"]);
        assert_eq!(mode(&ntlm.join("1000.cred")), 0o600);
        assert!(
            fs::read(ntlm.join("1000.cred"))
                .unwrap()
                .starts_with(b"selado:everydesk-ntlm-1000:")
        );
        assert!(store.contains(1000));

        // Agente reiniciado: lê do disco, pelo `systemd-creds`.
        let restarted = NtlmStore::new(ntlm.clone(), Some(sealer));
        assert_eq!(*restarted.load(1000).unwrap().unwrap(), hash);
        assert!(!restarted.save(1000, &hash).unwrap(), "mesmo hash");

        // O arquivo de um UID não abre no lugar do de outro.
        fs::copy(ntlm.join("1000.cred"), ntlm.join("1001.cred")).unwrap();
        assert!(restarted.load(1001).is_err());
        // Nem sem o `systemd-creds`.
        assert!(NtlmStore::new(ntlm, None).load(1000).is_err());
    }

    #[test]
    fn sealing_that_fails_the_probe_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        assert!(fake_sealer(dir.path()).probed().is_some());
        let denied = dir.path().join("negado");
        executable(
            &denied,
            "#!/bin/sh\necho \"Permission denied\" >&2\nexit 1\n",
        );
        assert!(Sealer::with_program(denied).probed().is_none());
    }

    #[test]
    fn hash_from_before_sealing_is_sealed_on_first_read() {
        let dir = tempfile::tempdir().unwrap();
        let ntlm = dir.path().join("ntlm");
        NtlmStore::new(ntlm.clone(), None)
            .save(1000, &[5; HASH_LEN])
            .unwrap();
        assert_eq!(files(&ntlm), ["1000"]);

        let store = NtlmStore::new(ntlm.clone(), Some(fake_sealer(dir.path())));
        assert_eq!(*store.load(1000).unwrap().unwrap(), [5; HASH_LEN]);
        assert_eq!(files(&ntlm), ["1000.cred"]);
    }

    #[test]
    fn unreadable_sealed_hash_gives_way_to_the_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let ntlm = dir.path().join("ntlm");
        let store = NtlmStore::new(ntlm.clone(), Some(fake_sealer(dir.path())));
        fs::create_dir_all(&ntlm).unwrap();
        // Selado em outra máquina, ou com o TPM de antes.
        fs::write(ntlm.join("1000.cred"), b"de outra maquina").unwrap();
        assert!(store.load(1000).is_err());
        assert!(store.save(1000, &[9; HASH_LEN]).unwrap());
        assert_eq!(*store.load(1000).unwrap().unwrap(), [9; HASH_LEN]);
    }

    #[test]
    fn removes_one_or_all() {
        let dir = tempfile::tempdir().unwrap();
        let ntlm = dir.path().join("ntlm");
        let store = NtlmStore::new(ntlm.clone(), None);
        assert_eq!(store.remove_all().unwrap(), 0);
        store.save(1000, &[1; HASH_LEN]).unwrap();
        store.save(1001, &[2; HASH_LEN]).unwrap();
        assert!(store.remove(1000).unwrap());
        assert!(!store.remove(1000).unwrap());
        assert!(store.load(1000).unwrap().is_none(), "saiu também do cache");
        assert!(store.contains(1001));
        assert_eq!(store.remove_all().unwrap(), 1);
        assert!(!store.contains(1001));
        assert!(store.load(1001).unwrap().is_none());

        let sealed = NtlmStore::new(ntlm.clone(), Some(fake_sealer(dir.path())));
        sealed.save(1000, &[3; HASH_LEN]).unwrap();
        assert!(sealed.remove(1000).unwrap());
        assert!(files(&ntlm).is_empty());
    }

    #[test]
    fn only_accounts_in_passwd_are_local() {
        let passwd =
            "root:x:0:0:root:/root:/bin/bash\n+::::::\nmaria:x:1000:1000::/home/maria:/bin/bash\n";
        assert!(listed_in_passwd(passwd, 1000));
        assert!(listed_in_passwd(passwd, 0));
        // Conta do SSSD: o NSS resolve, mas ela não está no arquivo.
        assert!(!listed_in_passwd(passwd, 1_234_567));
    }

    #[test]
    fn corrupt_file_is_an_error_not_a_hash() {
        let dir = tempfile::tempdir().unwrap();
        let store = NtlmStore::new(dir.path().to_path_buf(), None);
        fs::write(dir.path().join("1000"), b"curto").unwrap();
        assert!(store.load(1000).is_err());
    }
}
