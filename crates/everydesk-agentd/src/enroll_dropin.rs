//! Cadastro no Control Plane pelo arquivo `enroll.toml`, deixado pelo administrador na pasta de estado
//! (T-213). O token do cadastro não expira, então a implantação em massa só copia o arquivo para a
//! máquina: o agente se registra quando o CP estiver alcançável, sem ninguém rodar `everydeskctl enroll`,
//! e apaga o arquivo. A pasta de estado é a única que o agente consegue limpar (`/etc/everydesk` é só
//! leitura para ele).

use std::fs;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use everydesk_audit::{AuditEvent, Severity};
use serde::Deserialize;

use crate::cp::{self, CpPaths, EnrollError};
use crate::state::AgentState;

pub const FILE_NAME: &str = "enroll.toml";
const MAX_BYTES: u64 = 4096;
const POLL_IDLE: Duration = Duration::from_secs(15);
/// Com o CP fora do ar a conta é só a de um pedido por minuto por máquina.
const POLL_RETRY: Duration = Duration::from_secs(60);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DropIn {
    url: String,
    token: String,
}

#[derive(Debug, PartialEq, Eq)]
enum Problem {
    Absent,
    /// Quem grava ou quem pode ler o token não é confiável: o arquivo fica como está até o
    /// administrador corrigir.
    Unsafe(String),
    /// Conteúdo que nenhuma nova tentativa conserta.
    Invalid(String),
}

/// Lê o arquivo sem seguir link e confere o dono e o modo no mesmo descritor que lê, porque o token
/// vale um cadastro. `trusted_uid` é o do próprio agente; root também grava.
fn read(path: &Path, trusted_uid: u32) -> Result<DropIn, Problem> {
    let mut file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(Problem::Absent),
        Err(_) => {
            return Err(Problem::Unsafe(format!(
                "{FILE_NAME} não pôde ser aberto (é um link, ou o agente não tem acesso)"
            )));
        }
    };
    let meta = file
        .metadata()
        .map_err(|_| Problem::Unsafe(format!("{FILE_NAME} não pôde ser lido")))?;
    if !meta.file_type().is_file() {
        return Err(Problem::Unsafe(format!(
            "{FILE_NAME} precisa ser um arquivo comum"
        )));
    }
    if meta.uid() != 0 && meta.uid() != trusted_uid {
        return Err(Problem::Unsafe(format!(
            "{FILE_NAME} foi gravado por outro usuário que não root nem o agente"
        )));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(Problem::Unsafe(format!(
            "{FILE_NAME} guarda o token e não pode ser legível a outros usuários: use o modo 0600"
        )));
    }
    if meta.len() > MAX_BYTES {
        return Err(Problem::Invalid(format!("{FILE_NAME} grande demais")));
    }
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|_| Problem::Invalid(format!("{FILE_NAME} não é texto UTF-8")))?;
    // O erro do TOML cita o trecho com defeito, e ali pode estar o token: não vai para o log.
    let parsed: DropIn = toml::from_str(&text).map_err(|_| {
        Problem::Invalid(format!(
            "{FILE_NAME} precisa ter exatamente `url` e `token` em texto"
        ))
    })?;
    let (url, token) = (parsed.url.trim(), parsed.token.trim());
    if url.is_empty() || token.is_empty() {
        return Err(Problem::Invalid(format!(
            "{FILE_NAME} com `url` ou `token` vazio"
        )));
    }
    Ok(DropIn {
        url: url.to_owned(),
        token: token.to_owned(),
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Absent,
    Enrolled,
    /// O arquivo foi descartado: o conteúdo ou o token não servem.
    Discarded,
    /// O arquivo fica, e a mensagem diz o que esperar ou corrigir.
    Retry(String),
}

fn discard(state: &AgentState, path: &Path, reason: &str) {
    if let Err(e) = fs::remove_file(path) {
        tracing::warn!(error = %e, "não foi possível apagar {FILE_NAME}");
    }
    tracing::warn!(reason, "cadastro pelo arquivo descartado");
    state.record(
        AuditEvent::new("agentd", "cp_enroll_discarded", Severity::Warning)
            .field("reason", reason)
            .field("via", FILE_NAME),
    );
}

pub async fn attempt(state: &AgentState, trusted_uid: u32) -> Outcome {
    let path = state.config.state_dir.join(FILE_NAME);
    let dropin = match read(&path, trusted_uid) {
        Ok(dropin) => dropin,
        Err(Problem::Absent) => return Outcome::Absent,
        Err(Problem::Unsafe(reason)) => return Outcome::Retry(reason),
        Err(Problem::Invalid(reason)) => {
            discard(state, &path, &reason);
            return Outcome::Discarded;
        }
    };
    match state.enroll_as(&dropin.url, &dropin.token, None).await {
        Ok(_) => {
            // O token já foi gasto: o arquivo que sobrar só confunde.
            if let Err(e) = fs::remove_file(&path) {
                tracing::warn!(error = %e, "host cadastrado, mas {FILE_NAME} não foi apagado");
            }
            Outcome::Enrolled
        }
        Err(EnrollError::Retry(reason)) => Outcome::Retry(reason),
        Err(EnrollError::Refused(reason)) => {
            discard(state, &path, &reason);
            Outcome::Discarded
        }
    }
}

/// Fica de olho no arquivo enquanto o host não está cadastrado. O cadastro manual (`Enroll` no D-Bus)
/// também encerra a espera.
pub fn spawn(state: Arc<AgentState>, conn: zbus::Connection) {
    tokio::spawn(async move {
        let paths = CpPaths::new(&state.config.state_dir);
        let path = state.config.state_dir.join(FILE_NAME);
        let trusted_uid = nix::unistd::geteuid().as_raw();
        let mut last_logged: Option<String> = None;
        loop {
            if cp::load(&paths).is_some() {
                let _ = fs::remove_file(&path);
                return;
            }
            let wait = match attempt(&state, trusted_uid).await {
                Outcome::Absent | Outcome::Discarded => POLL_IDLE,
                Outcome::Enrolled => {
                    if cp::start(state.clone(), conn.clone()) {
                        tracing::info!("cliente do Control Plane ativo (cadastro pelo arquivo)");
                    }
                    return;
                }
                Outcome::Retry(reason) => {
                    if last_logged.as_deref() != Some(reason.as_str()) {
                        tracing::warn!(reason, "cadastro pelo arquivo adiado");
                        last_logged = Some(reason);
                    }
                    POLL_RETRY
                }
            };
            tokio::time::sleep(wait).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    fn me() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    fn write(dir: &Path, text: &str, mode: u32) -> std::path::PathBuf {
        let path = dir.join(FILE_NAME);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn reads_url_and_token_trimmed() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            dir.path(),
            "url = \" https://cp.empresa.example \"\ntoken = \"edt_abc\"\n",
            0o600,
        );
        let got = read(&path, me()).unwrap();
        assert_eq!(
            (got.url.as_str(), got.token.as_str()),
            ("https://cp.empresa.example", "edt_abc")
        );
    }

    #[test]
    fn missing_file_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            read(&dir.path().join(FILE_NAME), me()).unwrap_err(),
            Problem::Absent
        );
    }

    #[test]
    fn readable_by_others_is_never_used() {
        let dir = tempfile::tempdir().unwrap();
        for mode in [0o640, 0o604, 0o644] {
            let path = write(
                dir.path(),
                "url = \"https://cp\"\ntoken = \"edt_x\"\n",
                mode,
            );
            assert!(
                matches!(read(&path, me()), Err(Problem::Unsafe(_))),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn foreign_owner_is_never_used() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            dir.path(),
            "url = \"https://cp\"\ntoken = \"edt_x\"\n",
            0o600,
        );
        // Nem root (a menos que o teste rode como root) nem o uid declarado como do agente.
        let other = if me() == 4242 { 4243 } else { 4242 };
        if me() != 0 {
            assert!(matches!(read(&path, other), Err(Problem::Unsafe(_))));
        }
    }

    #[test]
    fn symlink_is_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.toml");
        fs::write(&real, "url = \"https://cp\"\ntoken = \"edt_x\"\n").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&real, dir.path().join(FILE_NAME)).unwrap();
        assert!(matches!(
            read(&dir.path().join(FILE_NAME), me()),
            Err(Problem::Unsafe(_))
        ));
    }

    #[test]
    fn unusable_content_is_invalid_and_never_echoes_the_token() {
        let dir = tempfile::tempdir().unwrap();
        for text in [
            "url = \"https://cp\"\n",
            "url = \"https://cp\"\ntoken = \"edt_SEGREDO\"\nextra = 1\n",
            "url = \"\"\ntoken = \"edt_SEGREDO\"\n",
            "token = edt_SEGREDO sem aspas\n",
        ] {
            let path = write(dir.path(), text, 0o600);
            match read(&path, me()) {
                Err(Problem::Invalid(reason)) => assert!(!reason.contains("SEGREDO"), "{reason}"),
                other => panic!("{text:?}: {other:?}"),
            }
        }
        let path = write(dir.path(), &"x".repeat(5000), 0o600);
        assert!(matches!(read(&path, me()), Err(Problem::Invalid(_))));
    }
}
