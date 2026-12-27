//! Lado do agente de sessão: configuração `krdpserverrc` e controle da unit de usuário do KRdp.

use std::env;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use everydesk_core::backend::{BackendError, Zeroizing};
use everydesk_probe::certs;
use everydesk_probe::exec::CommandRunner;
use everydesk_probe::permission_store;

use crate::{KrdpCommand, SERVER_BINARY, USER_UNIT};

const BACKUP_SUFFIX: &str = "everydesk-backup";
/// Drop-in próprio na unit de usuário do KRdp: só existe quando o endpoint escuta num IP específico.
const DROPIN_NAME: &str = "everydesk.conf";
/// O krdpserver lê a senha de cada `Users` com `QKeychain::ReadPasswordJob("KRDP")`, chave = usuário. O
/// qt6keychain do Fedora 44 KDE usa o backend libsecret (Secret Service do ksecretd), conferido em VM: busca
/// pelos atributos `user`, `server`, `type` = `plaintext` (e depois `base64`).
pub const KEYRING_SERVICE: &str = "KRDP";
/// Marca de que a senha de transporte no chaveiro é do EveryDesk e deve sair na desinstalação.
const KEYRING_MARKER: &str = "keyring-entry";
/// Pré-autorização que o KCM do KRdp grava ao ligar o servidor. Sem ela o portal pede confirmação a cada
/// conexão e, no modo exclusivo, o diálogo fica atrás do greeter: ninguém confirma e a imagem nunca sai
/// (visto em VM sem o KCM).
const PORTAL_TABLE: &str = "kde-authorized";
const PORTAL_ID: &str = "remote-desktop";
const PORTAL_APP: &str = "org.kde.krdpserver";
/// Guarda o valor anterior da pré-autorização: a desinstalação devolve o que havia antes do EveryDesk.
const PORTAL_MARKER: &str = "portal-authorization";

/// Altera uma chave dentro de uma seção INI preservando o resto do arquivo (comentários e chaves alheias).
pub fn set_ini_value(content: &str, section: &str, key: &str, value: &str) -> String {
    let header = format!("[{section}]");
    let mut out = Vec::new();
    let mut in_section = false;
    let mut section_seen = false;
    let mut written = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_section && !written {
                out.push(format!("{key}={value}"));
                written = true;
            }
            in_section = trimmed == header;
            section_seen |= in_section;
        } else if in_section
            && trimmed
                .split_once('=')
                .is_some_and(|(k, _)| k.trim() == key)
        {
            if !written {
                out.push(format!("{key}={value}"));
                written = true;
            }
            continue;
        }
        out.push(line.to_owned());
    }
    if !written {
        if !section_seen {
            if out.last().is_some_and(|l| !l.is_empty()) {
                out.push(String::new());
            }
            out.push(header);
        }
        out.push(format!("{key}={value}"));
    }
    let mut text = out.join("\n");
    text.push('\n');
    text
}

pub fn get_ini_value(content: &str, section: &str, key: &str) -> Option<String> {
    let header = format!("[{section}]");
    let mut in_section = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_section = trimmed == header;
        } else if in_section
            && let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == key
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

#[derive(Debug)]
pub struct KrdpUserControl {
    runner: Arc<dyn CommandRunner>,
    config_path: PathBuf,
    data_dir: PathBuf,
    dropin_path: PathBuf,
    /// O agente de sessão roda como o titular: o nome dele é a conta própria do KRdp (`Users=`).
    user: String,
}

/// Conteúdo do drop-in que passa `--address` ao servidor; o KCM não tem essa opção e escuta em 0.0.0.0.
pub fn address_dropin(address: IpAddr) -> String {
    format!(
        "# Gerado pelo EveryDesk: endpoint restrito a um IP (ADR-022). Removido na desinstalação.\n\
         [Service]\nExecStart=\nExecStart=/usr/bin/{SERVER_BINARY} --address {address}\n"
    )
}

impl KrdpUserControl {
    pub fn new(runner: Arc<dyn CommandRunner>, config_path: PathBuf, data_dir: PathBuf) -> Self {
        let dropin_path = config_path
            .parent()
            .map(|p| p.join("systemd/user"))
            .unwrap_or_default()
            .join(format!("{USER_UNIT}.d"))
            .join(DROPIN_NAME);
        let user = nix::unistd::User::from_uid(nix::unistd::getuid())
            .ok()
            .flatten()
            .map(|u| u.name)
            .unwrap_or_default();
        Self {
            runner,
            config_path,
            data_dir,
            dropin_path,
            user,
        }
    }

    pub fn with_user(mut self, user: impl Into<String>) -> Self {
        self.user = user.into();
        self
    }

    fn keyring_attributes(&self) -> [&str; 6] {
        [
            "user",
            &self.user,
            "server",
            KEYRING_SERVICE,
            "type",
            "plaintext",
        ]
    }

    /// Senha de transporte no chaveiro do titular, pela entrada padrão do `secret-tool` (nunca em argumento).
    /// Carteira inexistente ou bloqueada faz o próprio KDE pedir ação ao usuário; aqui vira erro com motivo.
    pub async fn store_transport_password(
        &self,
        password: &Zeroizing<String>,
    ) -> Result<(), BackendError> {
        if self.user.is_empty() {
            return Err(BackendError::Other(
                "usuário da sessão desconhecido".to_owned(),
            ));
        }
        let label = format!("--label={KEYRING_SERVICE}");
        let mut args = vec!["store", label.as_str()];
        args.extend(self.keyring_attributes());
        let out = self
            .runner
            .run("secret-tool", &args, Some(password.as_bytes()))
            .await
            .map_err(keyring_unavailable)?;
        if !out.success() {
            return Err(keyring_unavailable(out.stderr.trim()));
        }
        fs::create_dir_all(&self.data_dir)?;
        fs::write(self.data_dir.join(KEYRING_MARKER), b"")?;
        Ok(())
    }

    async fn clear_transport_password(&self) -> Result<(), BackendError> {
        let marker = self.data_dir.join(KEYRING_MARKER);
        if !marker.exists() {
            return Ok(());
        }
        let mut args = vec!["clear"];
        args.extend(self.keyring_attributes());
        let out = self
            .runner
            .run("secret-tool", &args, None)
            .await
            .map_err(keyring_unavailable)?;
        if !out.success() {
            return Err(keyring_unavailable(out.stderr.trim()));
        }
        fs::remove_file(marker)?;
        Ok(())
    }

    async fn portal_permissions(&self) -> Result<Vec<String>, BackendError> {
        permission_store::get(self.runner.as_ref(), PORTAL_TABLE, PORTAL_ID, PORTAL_APP)
            .await
            .map_err(portal_unavailable)
    }

    async fn authorize_portal(&self) -> Result<(), BackendError> {
        let current = self.portal_permissions().await?;
        if current.iter().any(|p| p == "yes") {
            return Ok(());
        }
        let marker = self.data_dir.join(PORTAL_MARKER);
        if !marker.exists() {
            fs::create_dir_all(&self.data_dir)?;
            fs::write(&marker, serde_json::to_vec(&current).unwrap_or_default())?;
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

    async fn restore_portal(&self) -> Result<(), BackendError> {
        let marker = self.data_dir.join(PORTAL_MARKER);
        if !marker.exists() {
            return Ok(());
        }
        let previous: Vec<String> = serde_json::from_slice(&fs::read(&marker)?).unwrap_or_default();
        let runner = self.runner.as_ref();
        if previous.is_empty() {
            permission_store::delete(runner, PORTAL_TABLE, PORTAL_ID, PORTAL_APP).await
        } else {
            let previous: Vec<&str> = previous.iter().map(String::as_str).collect();
            permission_store::set(runner, PORTAL_TABLE, PORTAL_ID, PORTAL_APP, &previous).await
        }
        .map_err(portal_unavailable)?;
        fs::remove_file(marker)?;
        Ok(())
    }

    /// Caminhos XDG do usuário corrente (o agente de sessão roda como o próprio usuário).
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
            config.join("krdpserverrc"),
            data.join("everydesk/krdp"),
        ))
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn dropin_path(&self) -> &Path {
        &self.dropin_path
    }

    fn backup_path(&self) -> PathBuf {
        self.config_path.with_extension(BACKUP_SUFFIX)
    }

    /// Backup feito uma única vez, antes da primeira alteração: a desinstalação restaura o original do usuário.
    fn backup_once(&self) -> io::Result<()> {
        let backup = self.backup_path();
        if backup.exists() {
            return Ok(());
        }
        match fs::read(&self.config_path) {
            Ok(original) => fs::write(backup, original),
            Err(e) if e.kind() == io::ErrorKind::NotFound => fs::write(backup, b""),
            Err(e) => Err(e),
        }
    }

    /// Devolve se o conteúdo mudou: só mudança real justifica reiniciar um servidor que pode estar em uso.
    fn write_config(&self, edit: impl FnOnce(String) -> String) -> io::Result<bool> {
        self.backup_once()?;
        let current = fs::read_to_string(&self.config_path).unwrap_or_default();
        let updated = edit(current.clone());
        if updated == current {
            return Ok(false);
        }
        if let Some(parent) = self.config_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.config_path.with_extension("everydesk-tmp");
        fs::write(&tmp, updated)?;
        fs::rename(tmp, &self.config_path)?;
        Ok(true)
    }

    /// Porta, certificado do EveryDesk, conta própria do titular e modo exclusivo. A lista `Users` passa a ter só
    /// o titular: outra conta ali seria outra identidade abrindo a sessão dele. Devolve a impressão do
    /// certificado, se o `krdpserverrc` mudou e se o drop-in de endereço mudou.
    pub fn apply_endpoint(
        &self,
        port: u16,
        exclusive: bool,
        address: Option<IpAddr>,
        system_login: bool,
    ) -> io::Result<(String, bool, bool)> {
        let (cert, key, fingerprint) =
            certs::ensure_pair(&self.data_dir, "krdp", vec![hostname()])?;
        let config_changed = self.write_config(|current| {
            let mut updated = set_ini_value(&current, "General", "ListenPort", &port.to_string());
            updated = set_ini_value(&updated, "General", "Certificate", &cert.to_string_lossy());
            updated = set_ini_value(
                &updated,
                "General",
                "CertificateKey",
                &key.to_string_lossy(),
            );
            // Sem autogeração: se o certificado do agente sumir, o servidor falha em vez de trocar de chave
            // em silêncio (o cliente bloquearia por troca de certificado de qualquer forma).
            updated = set_ini_value(&updated, "General", "AutogenerateCertificates", "false");
            // Com PAM (SystemUserEnabled) o KRdp 6.8 só negocia TLS; só com a conta própria há NLA. A conta
            // própria fica nos dois casos: é a senha de transporte, para suporte.
            updated = set_ini_value(
                &updated,
                "General",
                "SystemUserEnabled",
                bool_str(system_login),
            );
            updated = set_ini_value(&updated, "General", "Users", &self.user);
            set_ini_value(&updated, "General", "ExclusiveMode", bool_str(exclusive))
        })?;
        let dropin_changed = self.apply_address(address)?;
        Ok((fingerprint, config_changed, dropin_changed))
    }

    fn apply_address(&self, address: Option<IpAddr>) -> io::Result<bool> {
        let current = fs::read_to_string(&self.dropin_path).ok();
        match address {
            Some(ip) => {
                let wanted = address_dropin(ip);
                if current.as_deref() == Some(wanted.as_str()) {
                    return Ok(false);
                }
                if let Some(parent) = self.dropin_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&self.dropin_path, wanted)?;
                Ok(true)
            }
            None => self.remove_dropin(),
        }
    }

    fn remove_dropin(&self) -> io::Result<bool> {
        match fs::remove_file(&self.dropin_path) {
            Ok(()) => {
                if let Some(dir) = self.dropin_path.parent() {
                    // Só sai se ficou vazio: outros drop-ins do usuário continuam lá.
                    let _ = fs::remove_dir(dir);
                }
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub fn exclusive_mode(&self) -> bool {
        fs::read_to_string(&self.config_path)
            .ok()
            .and_then(|c| get_ini_value(&c, "General", "ExclusiveMode"))
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    }

    /// Devolve se o valor mudou; sem mudança não há motivo para derrubar a conexão.
    pub fn set_exclusive(&self, exclusive: bool) -> io::Result<bool> {
        if self.exclusive_mode() == exclusive {
            return Ok(false);
        }
        self.write_config(|current| {
            set_ini_value(&current, "General", "ExclusiveMode", bool_str(exclusive))
        })
    }

    /// Devolve o `krdpserverrc` original e remove o drop-in; o segundo campo diz se é preciso `daemon-reload`.
    pub fn restore_config(&self) -> io::Result<(bool, bool)> {
        let dropin_removed = self.remove_dropin()?;
        let backup = self.backup_path();
        if !backup.exists() {
            return Ok((false, dropin_removed));
        }
        let original = fs::read(&backup)?;
        if original.is_empty() {
            let _ = fs::remove_file(&self.config_path);
        } else {
            fs::write(&self.config_path, original)?;
        }
        fs::remove_file(backup)?;
        Ok((true, dropin_removed))
    }

    async fn daemon_reload(&self) -> Result<(), BackendError> {
        let out = self
            .runner
            .run("systemctl", &["--user", "daemon-reload"], None)
            .await?;
        if out.success() {
            Ok(())
        } else {
            Err(BackendError::Command {
                program: "systemctl --user daemon-reload".to_owned(),
                status: out.status,
                stderr: out.stderr.trim().chars().take(300).collect(),
            })
        }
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

    /// Executa um comando vindo do agente de sistema; devolve a impressão do certificado quando provisiona.
    pub async fn execute(&self, command: &KrdpCommand) -> Result<Option<String>, BackendError> {
        match command {
            KrdpCommand::Provision {
                port,
                exclusive,
                address,
                password,
                system_login,
            } => {
                let (fp, config_changed, dropin_changed) =
                    self.apply_endpoint(*port, *exclusive, *address, *system_login)?;
                if let Some(password) = password {
                    self.store_transport_password(password).await?;
                }
                // Também na reaplicação: devolve a pré-autorização se alguém a revogou pelo KCM.
                self.authorize_portal().await?;
                if dropin_changed {
                    self.daemon_reload().await?;
                }
                // O krdpserver lê configuração e senha ao subir. Reaplicação idêntica (ex.: reinício do agente)
                // não reinicia, senão derrubaria a sessão remota em curso.
                if (config_changed || dropin_changed || password.is_some())
                    && self.is_active().await
                {
                    self.systemctl("restart").await?;
                }
                Ok(Some(fp))
            }
            KrdpCommand::Start => self.systemctl("start").await.map(|_| None),
            KrdpCommand::Stop => self.systemctl("stop").await.map(|_| None),
            KrdpCommand::Restart => self.systemctl("restart").await.map(|_| None),
            KrdpCommand::RestoreConfig => {
                let (_, dropin_removed) = self.restore_config()?;
                if dropin_removed {
                    self.daemon_reload().await?;
                }
                self.clear_transport_password().await?;
                self.restore_portal().await?;
                Ok(None)
            }
            KrdpCommand::SetExclusive { exclusive } => {
                if self.exclusive_mode() == *exclusive {
                    return Ok(None);
                }
                // O KConfig do servidor pode regravar o arquivo ao sair: a edição acontece com ele parado.
                let was_active = self.is_active().await;
                if was_active {
                    self.systemctl("stop").await?;
                }
                self.set_exclusive(*exclusive)?;
                if was_active {
                    self.systemctl("start").await?;
                }
                Ok(None)
            }
        }
    }
}

fn keyring_unavailable(detail: impl std::fmt::Display) -> BackendError {
    BackendError::Other(format!(
        "chaveiro do titular indisponível (carteira do KDE inexistente ou bloqueada na sessão): {}",
        detail.to_string().chars().take(200).collect::<String>()
    ))
}

fn portal_unavailable(detail: impl std::fmt::Display) -> BackendError {
    BackendError::Other(format!(
        "pré-autorização do portal de acesso remoto indisponível (PermissionStore da sessão): {}",
        detail.to_string().chars().take(200).collect::<String>()
    ))
}

const fn bool_str(value: bool) -> &'static str {
    if value { "true" } else { "false" }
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

    const ORIGINAL: &str = "# comentário do usuário\n[General]\nListenPort=3389\nCertificate=/home/u/.local/share/krdpserver/krdp.crt\nSystemUserEnabled=false\n\n[Users]\nmaria=1\n";

    fn store_call(method: &str) -> String {
        format!(
            "busctl --user --json=short call org.freedesktop.impl.portal.PermissionStore \
             /org/freedesktop/impl/portal/PermissionStore org.freedesktop.impl.portal.PermissionStore {method}"
        )
    }

    fn get_permission() -> String {
        store_call("GetPermission sss kde-authorized remote-desktop org.kde.krdpserver")
    }

    fn set_permission(values: &str) -> String {
        store_call(&format!(
            "SetPermission sbssas kde-authorized true remote-desktop org.kde.krdpserver {values}"
        ))
    }

    fn delete_permission() -> String {
        store_call("DeletePermission sss kde-authorized remote-desktop org.kde.krdpserver")
    }

    fn permission_reply(values: &[&str]) -> String {
        serde_json::json!({ "type": "as", "data": [values] }).to_string()
    }

    fn provision(password: Option<&str>) -> KrdpCommand {
        KrdpCommand::Provision {
            port: 3389,
            exclusive: true,
            address: None,
            password: password.map(|p| Zeroizing::new(p.to_owned())),
            system_login: false,
        }
    }

    #[test]
    fn ini_edit_preserves_other_content() {
        let edited = set_ini_value(ORIGINAL, "General", "ListenPort", "3390");
        assert!(edited.contains("# comentário do usuário"));
        assert!(edited.contains("[Users]\nmaria=1"));
        assert_eq!(
            get_ini_value(&edited, "General", "ListenPort").as_deref(),
            Some("3390")
        );
        let added = set_ini_value(&edited, "General", "CertificateKey", "/k");
        assert_eq!(
            get_ini_value(&added, "General", "CertificateKey").as_deref(),
            Some("/k")
        );
        assert_eq!(get_ini_value(&added, "Users", "CertificateKey"), None);
    }

    #[test]
    fn ini_creates_missing_section() {
        let edited = set_ini_value("", "General", "ListenPort", "3389");
        assert_eq!(edited, "[General]\nListenPort=3389\n");
    }

    #[test]
    fn apply_and_restore_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("krdpserverrc");
        fs::write(&config, ORIGINAL).unwrap();
        let ctl = KrdpUserControl::new(
            Arc::new(FakeRunner::new()),
            config.clone(),
            dir.path().join("data"),
        )
        .with_user("maria");
        let (fp, changed, dropin) = ctl.apply_endpoint(3390, true, None, false).unwrap();
        assert_eq!(fp.len(), 64);
        assert!(changed && !dropin);
        let applied = fs::read_to_string(&config).unwrap();
        assert_eq!(
            get_ini_value(&applied, "General", "ListenPort").as_deref(),
            Some("3390")
        );
        assert_eq!(
            get_ini_value(&applied, "General", "SystemUserEnabled").as_deref(),
            Some("false")
        );
        assert_eq!(
            get_ini_value(&applied, "General", "Users").as_deref(),
            Some("maria")
        );
        // Reaplicar o mesmo endpoint não muda nada (não justifica reiniciar o servidor).
        assert!(!ctl.apply_endpoint(3390, true, None, false).unwrap().1);
        assert_eq!(
            get_ini_value(&applied, "General", "ExclusiveMode").as_deref(),
            Some("true")
        );
        assert_eq!(
            get_ini_value(&applied, "General", "AutogenerateCertificates").as_deref(),
            Some("false")
        );
        assert!(applied.contains("maria=1"));
        // Segundo provisionamento não sobrescreve o backup do original.
        let (_, _, dropin) = ctl
            .apply_endpoint(3391, true, Some("192.168.0.10".parse().unwrap()), false)
            .unwrap();
        assert!(dropin);
        let unit = fs::read_to_string(ctl.dropin_path()).unwrap();
        assert!(unit.contains("ExecStart=\nExecStart=/usr/bin/krdpserver --address 192.168.0.10"));
        assert_eq!(ctl.restore_config().unwrap(), (true, true));
        assert_eq!(fs::read_to_string(&config).unwrap(), ORIGINAL);
        assert!(!ctl.dropin_path().exists());
    }

    #[test]
    fn system_login_turns_on_pam_and_keeps_the_transport_account() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("krdpserverrc");
        fs::write(&config, ORIGINAL).unwrap();
        let ctl = KrdpUserControl::new(
            Arc::new(FakeRunner::new()),
            config.clone(),
            dir.path().join("data"),
        )
        .with_user("maria");
        ctl.apply_endpoint(3389, true, None, true).unwrap();
        let applied = fs::read_to_string(&config).unwrap();
        assert_eq!(
            get_ini_value(&applied, "General", "SystemUserEnabled").as_deref(),
            Some("true")
        );
        assert_eq!(
            get_ini_value(&applied, "General", "Users").as_deref(),
            Some("maria")
        );
        // Desligar a opção num reaprovisionamento muda a configuração (e reinicia o servidor).
        assert!(ctl.apply_endpoint(3389, true, None, false).unwrap().1);
        ctl.restore_config().unwrap();
        assert_eq!(fs::read_to_string(&config).unwrap(), ORIGINAL);
    }

    #[tokio::test]
    async fn transport_password_goes_to_the_keyring_by_stdin_and_restarts_only_on_change() {
        let fake = Arc::new(FakeRunner::new());
        let store =
            "secret-tool store --label=KRDP user maria server KRDP type plaintext".to_owned();
        fake.respond(&store, 0, "");
        fake.respond(
            "systemctl --user is-active app-org.kde.krdpserver.service",
            0,
            "active\n",
        );
        fake.respond(
            "systemctl --user restart app-org.kde.krdpserver.service",
            0,
            "",
        );
        fake.respond(
            "secret-tool clear user maria server KRDP type plaintext",
            0,
            "",
        );
        // Sessão sem o KCM: a tabela do portal ainda não tem a entrada do KRdp.
        fake.respond(&get_permission(), 1, "");
        fake.respond(&set_permission("1 yes"), 0, "");
        fake.respond(&delete_permission(), 0, "");
        let dir = tempfile::tempdir().unwrap();
        let ctl = KrdpUserControl::new(fake.clone(), dir.path().join("rc"), dir.path().join("d"))
            .with_user("maria");
        ctl.execute(&provision(Some("transporte-forte-123")))
            .await
            .unwrap();
        assert_eq!(fake.stdin_commands(), std::slice::from_ref(&store));
        assert!(
            fake.calls()
                .iter()
                .all(|c| !c.contains("transporte-forte-123"))
        );
        assert!(fake.calls().contains(&set_permission("1 yes")));
        assert!(
            fake.calls()
                .iter()
                .any(|c| c.ends_with("restart app-org.kde.krdpserver.service"))
        );
        // Reaplicação (boot do agente) sem senha e sem mudança: só confere o portal, sem reiniciar a sessão.
        fake.respond(&get_permission(), 0, &permission_reply(&["yes"]));
        let before = fake.calls().len();
        ctl.execute(&provision(None)).await.unwrap();
        assert_eq!(fake.calls()[before..], [get_permission()]);
        ctl.execute(&KrdpCommand::RestoreConfig).await.unwrap();
        let calls = fake.calls();
        assert_eq!(
            calls[calls.len() - 2..],
            [
                "secret-tool clear user maria server KRDP type plaintext".to_owned(),
                delete_permission(),
            ]
        );
    }

    #[tokio::test]
    async fn portal_preauthorization_is_given_back_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        // Valor anterior diferente de "yes": volta exatamente a ele.
        let fake = Arc::new(FakeRunner::new());
        fake.respond(&get_permission(), 0, &permission_reply(&["no"]));
        fake.respond(&set_permission("1 yes"), 0, "");
        fake.respond(&set_permission("1 no"), 0, "");
        let ctl = KrdpUserControl::new(fake.clone(), dir.path().join("rc"), dir.path().join("d"))
            .with_user("maria");
        ctl.execute(&provision(None)).await.unwrap();
        ctl.execute(&KrdpCommand::RestoreConfig).await.unwrap();
        assert_eq!(fake.calls().last(), Some(&set_permission("1 no")));
        assert!(!dir.path().join("d").join(PORTAL_MARKER).exists());
        // Já autorizado pelo KCM: o EveryDesk não grava nada e a desinstalação não mexe.
        let fake = Arc::new(FakeRunner::new());
        fake.respond(&get_permission(), 0, &permission_reply(&["yes"]));
        let ctl = KrdpUserControl::new(fake.clone(), dir.path().join("rc"), dir.path().join("d"))
            .with_user("maria");
        ctl.execute(&provision(None)).await.unwrap();
        ctl.execute(&KrdpCommand::RestoreConfig).await.unwrap();
        assert!(
            fake.calls()
                .iter()
                .all(|c| !c.contains("SetPermission") && !c.contains("DeletePermission"))
        );
    }

    #[tokio::test]
    async fn missing_permission_store_is_a_clear_error() {
        let fake = Arc::new(FakeRunner::new());
        let dir = tempfile::tempdir().unwrap();
        let ctl = KrdpUserControl::new(fake, dir.path().join("rc"), dir.path().join("d"))
            .with_user("maria");
        let err = ctl.execute(&provision(None)).await.unwrap_err();
        assert!(err.to_string().contains("portal de acesso remoto"));
    }

    #[tokio::test]
    async fn missing_wallet_is_a_clear_error() {
        let fake = Arc::new(FakeRunner::new());
        fake.respond(
            "secret-tool store --label=KRDP user maria server KRDP type plaintext",
            1,
            "",
        );
        let dir = tempfile::tempdir().unwrap();
        let ctl = KrdpUserControl::new(fake, dir.path().join("rc"), dir.path().join("d"))
            .with_user("maria");
        let err = ctl
            .store_transport_password(&Zeroizing::new("x".repeat(24)))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("chaveiro do titular indisponível"));
    }

    #[test]
    fn dropin_lives_next_to_the_user_unit_config() {
        let ctl = KrdpUserControl::new(
            Arc::new(FakeRunner::new()),
            "/home/u/.config/krdpserverrc".into(),
            "/home/u/.local/share/everydesk/krdp".into(),
        );
        assert_eq!(
            ctl.dropin_path(),
            Path::new(
                "/home/u/.config/systemd/user/app-org.kde.krdpserver.service.d/everydesk.conf"
            )
        );
    }

    #[tokio::test]
    async fn exclusive_toggle_restarts_only_when_needed() {
        let fake = Arc::new(FakeRunner::new());
        fake.respond(
            "systemctl --user is-active app-org.kde.krdpserver.service",
            0,
            "active\n",
        );
        fake.respond(
            "systemctl --user stop app-org.kde.krdpserver.service",
            0,
            "",
        );
        fake.respond(
            "systemctl --user start app-org.kde.krdpserver.service",
            0,
            "",
        );
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("krdpserverrc");
        fs::write(&config, ORIGINAL).unwrap();
        let ctl = KrdpUserControl::new(fake.clone(), config.clone(), dir.path().join("data"));
        ctl.apply_endpoint(3389, true, None, false).unwrap();
        ctl.execute(&KrdpCommand::SetExclusive { exclusive: true })
            .await
            .unwrap();
        assert!(fake.calls().is_empty(), "sem mudança não reinicia");
        ctl.execute(&KrdpCommand::SetExclusive { exclusive: false })
            .await
            .unwrap();
        assert!(!ctl.exclusive_mode());
        assert_eq!(
            fake.calls(),
            [
                "systemctl --user is-active app-org.kde.krdpserver.service",
                "systemctl --user stop app-org.kde.krdpserver.service",
                "systemctl --user start app-org.kde.krdpserver.service",
            ]
        );
    }

    #[tokio::test]
    async fn unit_commands_use_user_manager() {
        let fake = Arc::new(FakeRunner::new());
        fake.respond(
            "systemctl --user stop app-org.kde.krdpserver.service",
            0,
            "",
        );
        let dir = tempfile::tempdir().unwrap();
        let ctl = KrdpUserControl::new(fake.clone(), dir.path().join("rc"), dir.path().join("d"));
        ctl.execute(&KrdpCommand::Stop).await.unwrap();
        assert_eq!(
            fake.calls(),
            ["systemctl --user stop app-org.kde.krdpserver.service"]
        );
        assert!(ctl.execute(&KrdpCommand::Start).await.is_err());
    }
}
