//! Lado do agente de sessão: perfil headless do GRD (`grdctl --headless`) e a unit de usuário do daemon.
//! Roda como o titular dentro da sessão GNOME headless aberta pelo agente de sistema.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use everydesk_core::backend::BackendError;
use everydesk_probe::exec::CommandRunner;

use crate::{GrdProfile, GrdUserCommand, HEADLESS_USER_UNIT, PlannedCommand, execute_plan, grdctl};

#[derive(Debug)]
pub struct GrdHeadlessControl {
    runner: Arc<dyn CommandRunner>,
    data_dir: PathBuf,
}

impl GrdHeadlessControl {
    pub fn new(runner: Arc<dyn CommandRunner>, data_dir: PathBuf) -> Self {
        Self { runner, data_dir }
    }

    pub fn for_current_user(runner: Arc<dyn CommandRunner>) -> io::Result<Self> {
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME não definido"))?;
        let data = env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"));
        Ok(Self::new(runner, data.join("everydesk/grd-headless")))
    }

    pub fn cert_path(&self) -> PathBuf {
        self.data_dir.join("grd.crt")
    }

    pub fn key_path(&self) -> PathBuf {
        self.data_dir.join("grd.key")
    }

    /// Chave privada só para o titular (0600) num diretório 0700.
    fn write_material(&self, cert_pem: &str, key_pem: &str) -> io::Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.data_dir)?;
        write_private(&self.cert_path(), cert_pem)?;
        write_private(&self.key_path(), key_pem)
    }

    pub fn provision_plan(&self, port: u16, username: &str, password: &str) -> Vec<PlannedCommand> {
        let mut plan = crate::profile_plan(
            GrdProfile::Headless,
            port,
            &self.cert_path().to_string_lossy(),
            &self.key_path().to_string_lossy(),
            username,
            password,
        );
        plan.push(grdctl(GrdProfile::Headless, &["rdp", "enable"]));
        plan
    }

    fn user_unit(action: &str) -> PlannedCommand {
        PlannedCommand {
            program: "systemctl",
            args: vec!["--user".into(), action.into(), HEADLESS_USER_UNIT.into()],
            stdin: None,
        }
    }

    pub async fn execute(&self, command: &GrdUserCommand) -> Result<(), BackendError> {
        match command {
            GrdUserCommand::GrdHeadlessProvision {
                port,
                cert_pem,
                key_pem,
                username,
                password,
            } => {
                self.write_material(cert_pem, key_pem)?;
                execute_plan(
                    self.runner.as_ref(),
                    &self.provision_plan(*port, username, password),
                )
                .await
            }
            // `start` sem `enable`: o daemon headless também casaria com uma sessão física (gnome-session.target),
            // então quem decide quando ele sobe é o agente de sistema.
            GrdUserCommand::GrdHeadlessStart => {
                execute_plan(self.runner.as_ref(), &[Self::user_unit("start")]).await
            }
            GrdUserCommand::GrdHeadlessStop => {
                execute_plan(self.runner.as_ref(), &[Self::user_unit("stop")]).await
            }
            GrdUserCommand::GrdHeadlessRestore => {
                let plan = [
                    Self::user_unit("stop"),
                    grdctl(GrdProfile::Headless, &["rdp", "disable"]),
                    grdctl(GrdProfile::Headless, &["rdp", "clear-credentials"]),
                ];
                let result = execute_plan(self.runner.as_ref(), &plan).await;
                match fs::remove_dir_all(&self.data_dir) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
                result
            }
        }
    }
}

fn write_private(path: &Path, content: &str) -> io::Result<()> {
    let tmp = path.with_extension("everydesk-tmp");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    fs::rename(tmp, path)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use everydesk_probe::exec::FakeRunner;

    use super::*;

    fn provision() -> GrdUserCommand {
        GrdUserCommand::GrdHeadlessProvision {
            port: 3391,
            cert_pem: "CERT".into(),
            key_pem: "KEY".into(),
            username: "everydesk".into(),
            password: "transporte-forte-123".into(),
        }
    }

    #[tokio::test]
    async fn provision_writes_private_material_and_configures_headless_profile() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Arc::new(FakeRunner::new());
        let ctl = GrdHeadlessControl::new(fake.clone(), dir.path().join("grd"));
        let expected: Vec<String> = ctl
            .provision_plan(3391, "everydesk", "x")
            .iter()
            .map(|c| format!("{} {}", c.program, c.args.join(" ")))
            .collect();
        for line in &expected {
            fake.respond(line, 0, "");
        }
        ctl.execute(&provision()).await.unwrap();
        assert_eq!(fake.calls(), expected);
        assert!(expected.iter().all(|l| l.starts_with("grdctl --headless ")));
        assert!(expected.iter().all(|l| !l.contains("transporte-forte-123")));
        assert_eq!(
            fake.stdin_commands(),
            ["grdctl --headless rdp set-credentials everydesk"]
        );
        let mode = fs::metadata(ctl.key_path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read_to_string(ctl.key_path()).unwrap(), "KEY");
    }

    #[tokio::test]
    async fn start_and_restore_use_user_manager_and_clean_up() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Arc::new(FakeRunner::new());
        for line in [
            "systemctl --user start gnome-remote-desktop-headless.service",
            "systemctl --user stop gnome-remote-desktop-headless.service",
            "grdctl --headless rdp disable",
            "grdctl --headless rdp clear-credentials",
        ] {
            fake.respond(line, 0, "");
        }
        let ctl = GrdHeadlessControl::new(fake.clone(), dir.path().join("grd"));
        ctl.write_material("C", "K").unwrap();
        ctl.execute(&GrdUserCommand::GrdHeadlessStart)
            .await
            .unwrap();
        ctl.execute(&GrdUserCommand::GrdHeadlessRestore)
            .await
            .unwrap();
        assert!(!dir.path().join("grd").exists());
        assert_eq!(fake.calls().len(), 4);
    }
}
