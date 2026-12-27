//! Lado do agente de sessão: certificado, arquivo de ambiente da unit `app-org.everydesk.Rdpd.service`,
//! pré-autorização do portal e controle da unit. Nada aqui é segredo: o hash NT vai do agentd ao
//! servidor a cada conexão.

use std::env;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use everydesk_core::backend::BackendError;
use everydesk_probe::certs;
use everydesk_probe::exec::CommandRunner;
use everydesk_probe::permission_store;

use crate::{RdpdCommand, RdpdListener, RdpdMode, USER_UNIT};

/// Pré-autorização que o portal do KDE consulta: sem ela cada conexão abriria um diálogo, que no modo
/// privado ninguém vê atrás da tela de login. O app id sai do nome da unit (SPEC §6.18).
const PORTAL_TABLE: &str = "kde-authorized";
const PORTAL_ID: &str = "remote-desktop";
const PORTAL_APP: &str = "org.everydesk.Rdpd";
const CERT_BASENAME: &str = "rdpd";
/// Token de restauração do portal fora do KDE, que o servidor grava ao lado do certificado
/// (`portal::TOKEN_FILE` do `everydesk-rdpd`, T-192). É o id da liberação na tabela do xdg-desktop-portal.
const TOKEN_FILE: &str = "portal.token";
const RESTORE_TABLE: &str = "remote-desktop";

#[derive(Debug)]
pub struct RdpdUserControl {
    runner: Arc<dyn CommandRunner>,
    /// Lido pela unit (`EnvironmentFile=%E/everydesk/rdpd.env`) a cada partida.
    env_path: PathBuf,
    /// Certificado e chave (0600).
    data_dir: PathBuf,
}

/// Aspas duplas com o escape do `EnvironmentFile` do systemd: o $HOME pode ter espaço ou aspas.
fn quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        if matches!(c, '"' | '\\' | '`' | '$') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// Endereço `None` escuta em todas as interfaces: `[::]` com IPv4 mapeado, ou 0.0.0.0 onde não houver
/// IPv6. Uma porta só, com um modo, fica como antes da T-198, e a atualização não reinicia o servidor no
/// ar; com várias, ou com os dois modos, cada uma leva os seus (`IP:porta=modo` ou `IP:porta=padrão+outro`,
/// T-255, separadas por vírgula). Na ordem das portas, o arquivo não muda com a ordem em que os endpoints
/// chegam.
pub fn environment(
    first: RdpdListener,
    others: &[RdpdListener],
    cert: &Path,
    key: &Path,
) -> String {
    let mut listeners = vec![first];
    listeners.extend_from_slice(others);
    listeners.sort_by_key(|l| (l.port, l.address));
    let addr = |l: &RdpdListener| {
        SocketAddr::new(
            l.address.unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            l.port,
        )
    };
    let modes = |l: &RdpdListener| match (l.both, l.mode) {
        (false, mode) => mode.as_str().to_owned(),
        (true, RdpdMode::Private) => "private+shared".to_owned(),
        (true, RdpdMode::Shared) => "shared+private".to_owned(),
    };
    let listen = match listeners.as_slice() {
        [only] if !only.both => addr(only).to_string(),
        all => all
            .iter()
            .map(|l| format!("{}={}", addr(l), modes(l)))
            .collect::<Vec<_>>()
            .join(","),
    };
    format!(
        "# Gerado pelo EveryDesk para o servidor próprio ({USER_UNIT}). Sai com o último endpoint.\n\
         EVERYDESK_RDPD_LISTEN={}\nEVERYDESK_RDPD_MODE={}\nEVERYDESK_RDPD_CERT={}\n\
         EVERYDESK_RDPD_KEY={}\n",
        quoted(&listen),
        quoted(listeners[0].mode.as_str()),
        quoted(&cert.to_string_lossy()),
        quoted(&key.to_string_lossy()),
    )
}

impl RdpdUserControl {
    pub fn new(runner: Arc<dyn CommandRunner>, env_path: PathBuf, data_dir: PathBuf) -> Self {
        Self {
            runner,
            env_path,
            data_dir,
        }
    }

    /// O agente de sessão é unit do mesmo gerenciador de usuário que lê o `%E`: o mesmo
    /// `XDG_CONFIG_HOME`.
    pub fn for_current_user(runner: Arc<dyn CommandRunner>) -> io::Result<Self> {
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME não definido"))?;
        let config = env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        let data = env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"));
        Ok(Self::new(
            runner,
            config.join("everydesk/rdpd.env"),
            data.join("everydesk/rdpd"),
        ))
    }

    pub fn env_path(&self) -> &Path {
        &self.env_path
    }

    /// Devolve a impressão do certificado e se o servidor no ar precisa reiniciar: ele lê o ambiente
    /// e o par só ao subir.
    pub fn apply_endpoints(
        &self,
        first: RdpdListener,
        others: &[RdpdListener],
    ) -> io::Result<(String, bool)> {
        let cert = self.data_dir.join(format!("{CERT_BASENAME}.crt"));
        let before = fs::read_to_string(&cert)
            .ok()
            .and_then(|pem| certs::fingerprint_pem(&pem));
        let (cert, key, fingerprint) =
            certs::ensure_pair(&self.data_dir, CERT_BASENAME, vec![hostname()])?;
        let wanted = environment(first, others, &cert, &key);
        let env_changed = fs::read_to_string(&self.env_path).ok().as_deref() != Some(&wanted);
        if env_changed {
            if let Some(parent) = self.env_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let tmp = self.env_path.with_extension("everydesk-tmp");
            fs::write(&tmp, wanted)?;
            fs::rename(tmp, &self.env_path)?;
        }
        let renewed = before.as_deref() != Some(fingerprint.as_str());
        Ok((fingerprint, env_changed || renewed))
    }

    async fn authorize_portal(&self) -> Result<(), BackendError> {
        let current =
            permission_store::get(self.runner.as_ref(), PORTAL_TABLE, PORTAL_ID, PORTAL_APP)
                .await
                .map_err(portal_unavailable)?;
        if current.iter().any(|p| p == "yes") {
            return Ok(());
        }
        permission_store::set(
            self.runner.as_ref(),
            PORTAL_TABLE,
            PORTAL_ID,
            PORTAL_APP,
            &["yes"],
        )
        .await
        .map_err(portal_unavailable)
    }

    /// Só o EveryDesk grava a entrada deste app: não há valor anterior a devolver.
    async fn revoke_portal(&self) -> Result<(), BackendError> {
        let current =
            permission_store::get(self.runner.as_ref(), PORTAL_TABLE, PORTAL_ID, PORTAL_APP)
                .await
                .map_err(portal_unavailable)?;
        if current.is_empty() {
            return Ok(());
        }
        permission_store::delete(self.runner.as_ref(), PORTAL_TABLE, PORTAL_ID, PORTAL_APP)
            .await
            .map_err(portal_unavailable)
    }

    /// A liberação dada na console fora do KDE: sem o token ninguém a usaria, mas ela ficaria guardada.
    async fn revoke_restore(&self) -> Result<(), BackendError> {
        let Ok(token) = fs::read_to_string(self.data_dir.join(TOKEN_FILE)) else {
            return Ok(());
        };
        let token = token.trim();
        if token.is_empty() {
            return Ok(());
        }
        let ours = permission_store::get(self.runner.as_ref(), RESTORE_TABLE, token, PORTAL_APP)
            .await
            .map_err(portal_unavailable)?;
        if ours.is_empty() {
            return Ok(());
        }
        permission_store::remove_entry(self.runner.as_ref(), RESTORE_TABLE, token)
            .await
            .map_err(portal_unavailable)
    }

    async fn systemctl(&self, action: &str) -> Result<(), BackendError> {
        let out = self
            .runner
            .run("systemctl", &["--user", action, USER_UNIT], None)
            .await?;
        if out.success() {
            Ok(())
        } else {
            Err(BackendError::Command {
                program: format!("systemctl --user {action}"),
                status: out.status,
                stderr: out.stderr.trim().chars().take(300).collect(),
            })
        }
    }

    pub async fn is_active(&self) -> bool {
        self.runner
            .run("systemctl", &["--user", "is-active", USER_UNIT], None)
            .await
            .is_ok_and(|o| o.stdout.trim() == "active")
    }

    fn remove_files(&self) -> io::Result<()> {
        for path in [
            self.env_path.clone(),
            self.data_dir.join(format!("{CERT_BASENAME}.crt")),
            self.data_dir.join(format!("{CERT_BASENAME}.key")),
            self.data_dir.join(TOKEN_FILE),
            self.data_dir.join(TOKEN_FILE).with_extension("tmp"),
        ] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        // Só saem se ficaram vazias.
        let _ = fs::remove_dir(&self.data_dir);
        if let Some(dir) = self.env_path.parent() {
            let _ = fs::remove_dir(dir);
        }
        Ok(())
    }

    /// Executa um comando vindo do agente de sistema; devolve a impressão do certificado quando provisiona.
    pub async fn execute(&self, command: &RdpdCommand) -> Result<Option<String>, BackendError> {
        match command {
            RdpdCommand::RdpdProvision {
                port,
                address,
                mode,
                both,
                others,
            } => {
                let first = RdpdListener {
                    port: *port,
                    address: *address,
                    mode: *mode,
                    both: *both,
                };
                let (fingerprint, changed) = self.apply_endpoints(first, others)?;
                // Também na reaplicação: devolve a pré-autorização se alguém a revogou.
                self.authorize_portal().await?;
                // Reaplicação idêntica (reinício do agente, novo login, os endpoints da conta chegando
                // um a um) não derruba quem está conectado.
                if changed && self.is_active().await {
                    self.systemctl("restart").await?;
                }
                Ok(Some(fingerprint))
            }
            RdpdCommand::RdpdStart => self.systemctl("start").await.map(|()| None),
            RdpdCommand::RdpdStop => self.systemctl("stop").await.map(|()| None),
            RdpdCommand::RdpdRemove => {
                if self.env_path.exists() || self.is_active().await {
                    self.systemctl("stop").await?;
                }
                self.revoke_portal().await?;
                self.revoke_restore().await?;
                self.remove_files()?;
                Ok(None)
            }
        }
    }
}

fn portal_unavailable(detail: impl std::fmt::Display) -> BackendError {
    BackendError::Other(format!(
        "pré-autorização do portal de acesso remoto indisponível (PermissionStore da sessão): {}",
        detail.to_string().chars().take(200).collect::<String>()
    ))
}

fn hostname() -> String {
    nix::unistd::gethostname()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "localhost".to_owned())
}

#[cfg(test)]
mod tests {
    use everydesk_probe::exec::FakeRunner;

    use super::*;

    const ACTIVE: &str = "systemctl --user is-active app-org.everydesk.Rdpd.service";
    const RESTART: &str = "systemctl --user restart app-org.everydesk.Rdpd.service";
    const STOP: &str = "systemctl --user stop app-org.everydesk.Rdpd.service";

    fn store_call(method: &str) -> String {
        format!(
            "busctl --user --json=short call org.freedesktop.impl.portal.PermissionStore \
             /org/freedesktop/impl/portal/PermissionStore org.freedesktop.impl.portal.PermissionStore {method}"
        )
    }

    fn get_permission() -> String {
        store_call("GetPermission sss kde-authorized remote-desktop org.everydesk.Rdpd")
    }

    fn set_permission() -> String {
        store_call(
            "SetPermission sbssas kde-authorized true remote-desktop org.everydesk.Rdpd 1 yes",
        )
    }

    fn delete_permission() -> String {
        store_call("DeletePermission sss kde-authorized remote-desktop org.everydesk.Rdpd")
    }

    fn permission_reply(values: &[&str]) -> String {
        serde_json::json!({ "type": "as", "data": [values] }).to_string()
    }

    fn control(dir: &Path, fake: Arc<FakeRunner>) -> RdpdUserControl {
        RdpdUserControl::new(
            fake,
            dir.join("config/everydesk/rdpd.env"),
            dir.join("data/everydesk/rdpd"),
        )
    }

    fn listener(port: u16, address: Option<&str>, mode: RdpdMode) -> RdpdListener {
        RdpdListener {
            port,
            address: address.map(|a| a.parse().unwrap()),
            mode,
            both: false,
        }
    }

    fn provision(port: u16, address: Option<&str>) -> RdpdCommand {
        RdpdCommand::provision(listener(port, address, RdpdMode::Shared), vec![])
    }

    #[test]
    fn environment_escapes_the_paths() {
        let env = environment(
            listener(3389, None, RdpdMode::Private),
            &[],
            Path::new("/home/a \"b\"/c$d.crt"),
            Path::new("/k"),
        );
        assert!(env.contains("EVERYDESK_RDPD_LISTEN=\"[::]:3389\"\n"));
        assert!(env.contains("EVERYDESK_RDPD_MODE=\"private\"\n"));
        assert!(env.contains(r#"EVERYDESK_RDPD_CERT="/home/a \"b\"/c\$d.crt""#));
        let bound = environment(
            listener(3390, Some("10.0.0.5"), RdpdMode::Shared),
            &[],
            Path::new("/c"),
            Path::new("/k"),
        );
        assert!(bound.contains("EVERYDESK_RDPD_LISTEN=\"10.0.0.5:3390\"\n"));
    }

    #[test]
    fn several_ports_each_with_its_mode_in_port_order() {
        let private = listener(3389, None, RdpdMode::Private);
        let shared = listener(3388, Some("10.0.0.5"), RdpdMode::Shared);
        let env = environment(private, &[shared], Path::new("/c"), Path::new("/k"));
        assert!(
            env.contains("EVERYDESK_RDPD_LISTEN=\"10.0.0.5:3388=shared,[::]:3389=private\"\n"),
            "{env}"
        );
        assert_eq!(
            env,
            environment(shared, &[private], Path::new("/c"), Path::new("/k"))
        );
    }

    /// Um endpoint com os dois modos (T-255): o padrão primeiro, mesmo com uma porta só.
    #[test]
    fn a_port_with_both_modes_lists_the_default_first() {
        let mut both = listener(3389, None, RdpdMode::Private);
        both.both = true;
        let env = environment(both, &[], Path::new("/c"), Path::new("/k"));
        assert!(
            env.contains("EVERYDESK_RDPD_LISTEN=\"[::]:3389=private+shared\"\n"),
            "{env}"
        );
        assert!(env.contains("EVERYDESK_RDPD_MODE=\"private\"\n"), "{env}");
        let shared = listener(3388, None, RdpdMode::Shared);
        let env = environment(both, &[shared], Path::new("/c"), Path::new("/k"));
        assert!(
            env.contains("EVERYDESK_RDPD_LISTEN=\"[::]:3388=shared,[::]:3389=private+shared\"\n"),
            "{env}"
        );
    }

    #[tokio::test]
    async fn provision_writes_once_authorizes_the_portal_and_restarts_only_on_change() {
        let fake = Arc::new(FakeRunner::new());
        fake.respond(&get_permission(), 1, "");
        fake.respond(&set_permission(), 0, "");
        fake.respond(ACTIVE, 0, "active\n");
        fake.respond(RESTART, 0, "");
        let dir = tempfile::tempdir().unwrap();
        let ctl = control(dir.path(), fake.clone());

        let first = ctl.execute(&provision(3389, None)).await.unwrap().unwrap();
        assert_eq!(first.len(), 64);
        let env = fs::read_to_string(ctl.env_path()).unwrap();
        assert!(env.contains("EVERYDESK_RDPD_LISTEN=\"[::]:3389\""));
        let key = dir.path().join("data/everydesk/rdpd/rdpd.key");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fake.calls(),
            [
                get_permission(),
                set_permission(),
                ACTIVE.to_owned(),
                RESTART.to_owned()
            ]
        );

        // Mesmo endpoint de novo, com a pré-autorização no lugar: nada muda e ninguém cai.
        fake.respond(&get_permission(), 0, &permission_reply(&["yes"]));
        let again = ctl.execute(&provision(3389, None)).await.unwrap().unwrap();
        assert_eq!(again, first);
        assert_eq!(fake.calls().len(), 5);
        assert_eq!(fake.calls()[4], get_permission());

        // Porta nova reinicia o servidor no ar.
        ctl.execute(&provision(3390, Some("10.0.0.5")))
            .await
            .unwrap();
        assert!(
            fs::read_to_string(ctl.env_path())
                .unwrap()
                .contains("\"10.0.0.5:3390\"")
        );
        assert_eq!(fake.calls().last().map(String::as_str), Some(RESTART));

        // Trocar o modo também: o servidor só lê o ambiente ao subir.
        let restarts = fake.calls().iter().filter(|c| *c == RESTART).count();
        ctl.execute(&RdpdCommand::provision(
            listener(3390, Some("10.0.0.5"), RdpdMode::Private),
            vec![],
        ))
        .await
        .unwrap();
        assert!(
            fs::read_to_string(ctl.env_path())
                .unwrap()
                .contains("EVERYDESK_RDPD_MODE=\"private\"")
        );
        assert_eq!(
            fake.calls().iter().filter(|c| *c == RESTART).count(),
            restarts + 1
        );
    }

    #[tokio::test]
    async fn the_ports_of_the_account_restart_the_server_only_when_they_change() {
        let fake = Arc::new(FakeRunner::new());
        fake.respond(&get_permission(), 0, &permission_reply(&["yes"]));
        fake.respond(ACTIVE, 0, "active\n");
        fake.respond(RESTART, 0, "");
        let dir = tempfile::tempdir().unwrap();
        let ctl = control(dir.path(), fake.clone());
        let restarts = || fake.calls().iter().filter(|c| *c == RESTART).count();
        let shared = listener(3388, None, RdpdMode::Shared);
        let private = listener(3389, None, RdpdMode::Private);

        ctl.execute(&RdpdCommand::provision(private, vec![shared]))
            .await
            .unwrap();
        assert!(
            fs::read_to_string(ctl.env_path())
                .unwrap()
                .contains("EVERYDESK_RDPD_LISTEN=\"[::]:3388=shared,[::]:3389=private\"")
        );
        assert_eq!(restarts(), 1);
        // Os mesmos endpoints na outra ordem, como no login: nada muda e ninguém cai.
        ctl.execute(&RdpdCommand::provision(shared, vec![private]))
            .await
            .unwrap();
        assert_eq!(restarts(), 1);
        // Um endpoint a menos: a unit volta só na porta do outro.
        ctl.execute(&RdpdCommand::provision(private, vec![]))
            .await
            .unwrap();
        assert!(
            fs::read_to_string(ctl.env_path())
                .unwrap()
                .contains("EVERYDESK_RDPD_LISTEN=\"[::]:3389\"\nEVERYDESK_RDPD_MODE=\"private\"")
        );
        assert_eq!(restarts(), 2);
    }

    #[tokio::test]
    async fn certificate_renewed_restarts_the_server() {
        let fake = Arc::new(FakeRunner::new());
        fake.respond(&get_permission(), 0, &permission_reply(&["yes"]));
        fake.respond(ACTIVE, 0, "active\n");
        fake.respond(RESTART, 0, "");
        let dir = tempfile::tempdir().unwrap();
        let ctl = control(dir.path(), fake.clone());
        let first = ctl.execute(&provision(3389, None)).await.unwrap().unwrap();
        fs::remove_file(dir.path().join("data/everydesk/rdpd/rdpd.key")).unwrap();
        let renewed = ctl.execute(&provision(3389, None)).await.unwrap().unwrap();
        assert_ne!(renewed, first);
        assert_eq!(
            fake.calls().iter().filter(|c| *c == RESTART).count(),
            2,
            "par novo exige reinício, mesmo com o arquivo de ambiente igual"
        );
    }

    #[tokio::test]
    async fn stopped_server_is_not_started_by_provisioning() {
        let fake = Arc::new(FakeRunner::new());
        fake.respond(&get_permission(), 0, &permission_reply(&["yes"]));
        fake.respond(ACTIVE, 3, "inactive\n");
        let dir = tempfile::tempdir().unwrap();
        let ctl = control(dir.path(), fake.clone());
        ctl.execute(&provision(3389, None)).await.unwrap();
        assert!(!fake.calls().iter().any(|c| c == RESTART));
    }

    #[tokio::test]
    async fn remove_leaves_nothing_behind_and_repeats_as_a_no_op() {
        let fake = Arc::new(FakeRunner::new());
        fake.respond(&get_permission(), 1, "");
        fake.respond(&set_permission(), 0, "");
        fake.respond(ACTIVE, 3, "inactive\n");
        fake.respond(STOP, 0, "");
        fake.respond(&delete_permission(), 0, "");
        let dir = tempfile::tempdir().unwrap();
        let ctl = control(dir.path(), fake.clone());
        ctl.execute(&provision(3389, None)).await.unwrap();

        // A liberação do GNOME, guardada pelo servidor ao lado do certificado.
        fs::write(
            dir.path().join("data/everydesk/rdpd/portal.token"),
            "j9JX_ZFDXA\n",
        )
        .unwrap();
        let restore_get =
            store_call("GetPermission sss remote-desktop j9JX_ZFDXA org.everydesk.Rdpd");
        let restore_delete = store_call("Delete ss remote-desktop j9JX_ZFDXA");
        fake.respond(&restore_get, 0, &permission_reply(&["yes"]));
        fake.respond(&restore_delete, 0, "");
        fake.respond(&get_permission(), 0, &permission_reply(&["yes"]));
        let before = fake.calls().len();
        assert_eq!(ctl.execute(&RdpdCommand::RdpdRemove).await.unwrap(), None);
        assert_eq!(
            fake.calls()[before..],
            [
                STOP.to_owned(),
                get_permission(),
                delete_permission(),
                restore_get,
                restore_delete
            ]
        );
        assert!(!ctl.env_path().exists());
        assert!(!dir.path().join("data/everydesk/rdpd").exists());
        assert!(!dir.path().join("config/everydesk").exists());

        // Sem nada provisionado: só leituras, nenhuma mudança.
        fake.respond(&get_permission(), 1, "");
        let before = fake.calls().len();
        ctl.execute(&RdpdCommand::RdpdRemove).await.unwrap();
        assert_eq!(
            fake.calls()[before..],
            [ACTIVE.to_owned(), get_permission()]
        );
    }

    #[tokio::test]
    async fn start_and_stop_drive_the_unit() {
        let fake = Arc::new(FakeRunner::new());
        fake.respond(
            "systemctl --user start app-org.everydesk.Rdpd.service",
            0,
            "",
        );
        fake.respond(STOP, 5, "");
        let dir = tempfile::tempdir().unwrap();
        let ctl = control(dir.path(), fake.clone());
        assert_eq!(ctl.execute(&RdpdCommand::RdpdStart).await.unwrap(), None);
        assert!(matches!(
            ctl.execute(&RdpdCommand::RdpdStop).await,
            Err(BackendError::Command { status: 5, .. })
        ));
    }
}
