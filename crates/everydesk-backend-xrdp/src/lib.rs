//! Adaptador xrdp + xorgxrdp (T-504): apenas REMOTE_LOGIN/VIRTUAL_HEADLESS em Xorg, nunca
//! PRIVATE_EXISTING. Cada conexão abre ou retoma uma sessão X separada da console física.
//!
//! O agente não altera `/etc/xrdp` (é somente leitura para ele e pertence ao pacote). Ele gera o próprio
//! `xrdp.ini` a partir do original, em seu diretório de estado, e a unit `everydesk-xrdp.service` roda o
//! xrdp como o usuário `xrdp`, recebendo configuração, certificado e chave por `LoadCredential=`. Assim
//! uma configuração escrita pelo agente nunca é lida por um processo root; o sesman (root) continua com o
//! `sesman.ini` do pacote, que decide quem abre sessão e qual X roda.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use everydesk_core::backend::{
    BackendError, BackendEventStream, BackendProbe, ProvisionMaterial, SessionBackend,
};
use everydesk_core::capability::CapabilityStatus;
use everydesk_core::endpoint::{BindAddress, EndpointSpec};
use everydesk_core::fsm::{TerminateReason, TransportId};
use everydesk_core::mode::{BackendId, Feature, SessionMode, ShareMode};
use everydesk_core::reason::ReasonCode;
use everydesk_probe::exec::CommandRunner;
use everydesk_probe::packages::{self, names};
use tokio::sync::watch;

pub const UNIT: &str = "everydesk-xrdp.service";
pub const STOCK_UNIT: &str = "xrdp.service";
pub const STOCK_CONFIG: &str = "etc/xrdp/xrdp.ini";
/// Onde o systemd entrega as credenciais de `everydesk-xrdp.service` (`%d` na unit).
pub const CREDENTIALS_DIR: &str = "/run/credentials/everydesk-xrdp.service";
const BINARY_PATHS: &[&str] = &["usr/bin/xrdp", "usr/sbin/xrdp"];
const CONFIG_FILE: &str = "xrdp.ini";
const CERT_FILE: &str = "xrdp.crt";
const KEY_FILE: &str = "xrdp.key";
/// Endpoint dono da configuração: um único certificado serve todas as portas do xrdp.
const OWNER_FILE: &str = "endpoint";
/// Marca de que o `xrdp.service` do pacote estava ativo antes, para devolvê-lo ao desligar.
const STOCK_MARKER: &str = "stock-was-active";

/// `port=` do xrdp.ini: número sozinho escuta em todas as interfaces; IP específico usa a forma `tcp://`.
pub fn listen_spec(bind: BindAddress, port: u16) -> String {
    match bind {
        BindAddress::Any => port.to_string(),
        BindAddress::Ip(IpAddr::V4(ip)) => format!("tcp://{ip}:{port}"),
        BindAddress::Ip(IpAddr::V6(ip)) => format!("tcp6://{{{ip}}}:{port}"),
    }
}

/// Edita uma seção INI do xrdp (chaves sem distinção de caixa, `;` e `#` como comentário), preservando o resto.
/// `None` remove a chave.
pub fn set_key(content: &str, section: &str, key: &str, value: Option<&str>) -> String {
    let mut out = Vec::new();
    let mut in_section = false;
    let mut seen = false;
    let mut written = value.is_none();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_section && !written {
                out.push(format!("{key}={}", value.unwrap_or_default()));
                written = true;
            }
            in_section = trimmed[1..trimmed.len() - 1].eq_ignore_ascii_case(section);
            seen |= in_section;
        } else if in_section
            && !trimmed.starts_with(';')
            && !trimmed.starts_with('#')
            && trimmed
                .split_once('=')
                .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(key))
        {
            if let (false, Some(v)) = (written, value) {
                out.push(format!("{key}={v}"));
                written = true;
            }
            continue;
        }
        out.push(line.to_owned());
    }
    if !written {
        if !seen {
            out.push(format!("[{section}]"));
        }
        out.push(format!("{key}={}", value.unwrap_or_default()));
    }
    let mut text = out.join("\n");
    text.push('\n');
    text
}

/// `xrdp.ini` do endpoint a partir do original do pacote: as seções de sessão (Xorg, Xvnc) continuam as da
/// instalação, só muda o que é do produto.
pub fn render_config(stock: &str, listen: &str) -> String {
    let cert = format!("{CREDENTIALS_DIR}/{CERT_FILE}");
    let key = format!("{CREDENTIALS_DIR}/{KEY_FILE}");
    let edits: [(&str, &str, Option<&str>); 9] = [
        ("Globals", "port", Some(listen)),
        // Só TLS: a segurança padrão do RDP (RC4) nunca é oferecida; NLA o xrdp não implementa.
        ("Globals", "security_layer", Some("tls")),
        ("Globals", "certificate", Some(&cert)),
        ("Globals", "key_file", Some(&key)),
        ("Globals", "ssl_protocols", Some("TLSv1.2, TLSv1.3")),
        // O processo já roda como `xrdp`: trocar de usuário exigiria root e um segredo TLS gravado em disco
        // nunca deve existir num serviço de produção.
        ("Globals", "runtime_user", None),
        ("Globals", "runtime_group", None),
        ("Globals", "tls_pms_log_file", None),
        // Sem root não há como abrir /var/log/xrdp.log, e falha ao abrir o log encerra o xrdp.
        ("Logging", "LogFile", Some("/dev/null")),
    ];
    let mut text = format!(
        "; Gerado pelo everydesk-agentd a partir de /{STOCK_CONFIG}; edições manuais são sobrescritas.\n{stock}"
    );
    for (section, key, value) in edits {
        text = set_key(&text, section, key, value);
    }
    set_key(&text, "Logging", "EnableSyslog", Some("true"))
}

fn write_private(path: &Path, content: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("everydesk-tmp");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(tmp, path)
}

#[derive(Debug)]
pub struct XrdpBackend {
    runner: Arc<dyn CommandRunner>,
    root: PathBuf,
    state_dir: PathBuf,
    ports: watch::Sender<Vec<u16>>,
    enabled: Mutex<BTreeMap<String, u16>>,
}

impl XrdpBackend {
    pub fn new(runner: Arc<dyn CommandRunner>, root: PathBuf, state_dir: PathBuf) -> Self {
        let (ports, _) = watch::channel(Vec::new());
        Self {
            runner,
            root,
            state_dir,
            ports,
            enabled: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn config_path(&self) -> PathBuf {
        self.state_dir.join(CONFIG_FILE)
    }

    fn owner(&self) -> Option<String> {
        fs::read_to_string(self.state_dir.join(OWNER_FILE))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    async fn systemctl(&self, args: &[&str]) -> Result<String, BackendError> {
        let out = self.runner.run("systemctl", args, None).await?;
        if out.success() {
            Ok(out.stdout)
        } else {
            Err(BackendError::Command {
                program: format!("systemctl {}", args.first().copied().unwrap_or_default()),
                status: out.status,
                stderr: out.stderr.trim().chars().take(300).collect(),
            })
        }
    }

    async fn stock_active(&self) -> bool {
        self.runner
            .run("systemctl", &["is-active", STOCK_UNIT], None)
            .await
            .is_ok_and(|o| o.stdout.trim() == "active")
    }

    fn refresh_ports(&self) {
        let ports = self
            .enabled
            .lock()
            .map(|e| e.values().copied().collect())
            .unwrap_or_default();
        self.ports.send_replace(ports);
    }

    async fn stop_and_restore_stock(&self) -> Result<(), BackendError> {
        self.systemctl(&["stop", UNIT]).await?;
        let marker = self.state_dir.join(STOCK_MARKER);
        if marker.exists() {
            // O xrdp que o administrador já usava volta como estava antes do EveryDesk.
            self.systemctl(&["start", STOCK_UNIT]).await?;
            let _ = fs::remove_file(marker);
        }
        Ok(())
    }
}

const SHARE_UNSUPPORTED: CapabilityStatus = CapabilityStatus::Unsupported {
    reason: ReasonCode::PrivShareUnsupported,
};

fn check_mode(endpoint: &EndpointSpec) -> Result<(), BackendError> {
    match endpoint.mode {
        SessionMode::RemoteLogin | SessionMode::VirtualHeadless => Ok(()),
        // O xrdp abre sessões X próprias: nunca é a sessão física existente.
        SessionMode::PrivateExisting => {
            Err(BackendError::Unsupported(ReasonCode::PrivModeUnavailable))
        }
        SessionMode::SharedAssistance | SessionMode::Auto | SessionMode::Shadow => Err(
            BackendError::Unsupported(ReasonCode::BackendModeUnavailable),
        ),
    }
}

#[async_trait]
impl SessionBackend for XrdpBackend {
    fn id(&self) -> BackendId {
        BackendId::Xrdp
    }

    async fn probe(&self) -> BackendProbe {
        let manager = packages::detect(&self.root);
        let version = packages::installed_version(self.runner.as_ref(), manager, names::XRDP).await;
        let installed =
            version.is_some() || BINARY_PATHS.iter().any(|p| self.root.join(p).exists());
        let xorgxrdp = self
            .root
            .join("usr/lib64/xorg/modules/libxorgxrdp.so")
            .exists()
            || self
                .root
                .join("usr/lib/xorg/modules/libxorgxrdp.so")
                .exists();
        let mut notes = vec![
            "Sem NLA: o xrdp só autentica depois do TLS, no próprio login (PAM). Clientes EveryDesk recusam; \
             clientes Microsoft conectam com NLA desligado."
                .to_owned(),
            "Cada conexão abre ou retoma uma sessão X separada da console física; nunca PRIVATE_EXISTING."
                .to_owned(),
            "Um endpoint xrdp por host: um único certificado serve todas as portas do xrdp.".to_owned(),
        ];
        if installed && !xorgxrdp {
            notes.push(
                "xorgxrdp ausente: sessões Xorg indisponíveis, só as definidas no xrdp.ini do pacote (ex.: Xvnc)."
                    .to_owned(),
            );
        }
        BackendProbe {
            backend: BackendId::Xrdp,
            installed,
            version,
            result: if installed {
                Ok(())
            } else {
                Err(ReasonCode::BackendMissing)
            },
            curtain_mechanism: None,
            modes: BTreeMap::from([
                (SessionMode::RemoteLogin, CapabilityStatus::Supported),
                (SessionMode::VirtualHeadless, CapabilityStatus::Supported),
            ]),
            // Sessão X própria: não há tela física da sessão para compartilhar.
            features: BTreeMap::from([
                (Feature::SharedAssistanceInPlace, SHARE_UNSUPPORTED),
                (Feature::SharedAssistanceReconnect, SHARE_UNSUPPORTED),
            ]),
            transport_nla: Some(false),
            notes,
        }
    }

    async fn provision(
        &self,
        endpoint: &EndpointSpec,
        material: &ProvisionMaterial,
    ) -> Result<(), BackendError> {
        check_mode(endpoint)?;
        if let Some(owner) = self.owner()
            && owner != endpoint.id
        {
            return Err(BackendError::Other(format!(
                "o xrdp já atende o endpoint '{owner}'; um endpoint xrdp por host"
            )));
        }
        let stock = fs::read_to_string(self.root.join(STOCK_CONFIG)).map_err(|e| {
            BackendError::Other(format!(
                "xrdp.ini do pacote ilegível em /{STOCK_CONFIG}: {e}"
            ))
        })?;
        fs::create_dir_all(&self.state_dir)?;
        // Reaplicação sem material (boot) mantém o certificado já entregue ao xrdp.
        if !material.cert_path.as_os_str().is_empty() {
            write_private(
                &self.state_dir.join(CERT_FILE),
                &fs::read(&material.cert_path)?,
            )?;
            write_private(
                &self.state_dir.join(KEY_FILE),
                &fs::read(&material.key_path)?,
            )?;
        }
        let config = render_config(&stock, &listen_spec(endpoint.bind, endpoint.port));
        write_private(&self.config_path(), config.as_bytes())?;
        write_private(&self.state_dir.join(OWNER_FILE), endpoint.id.as_bytes())?;
        Ok(())
    }

    async fn set_enabled(
        &self,
        endpoint: &EndpointSpec,
        enabled: bool,
    ) -> Result<(), BackendError> {
        check_mode(endpoint)?;
        if enabled {
            if !self.config_path().exists() {
                return Err(BackendError::Other(
                    "endpoint xrdp não provisionado (configuração ausente)".to_owned(),
                ));
            }
            let marker = self.state_dir.join(STOCK_MARKER);
            if !marker.exists() && self.stock_active().await {
                write_private(&marker, b"")?;
            }
            // `Conflicts=` na unit para o xrdp do pacote; `restart` aplica configuração nova se já estava no ar.
            self.systemctl(&["restart", UNIT]).await?;
            if let Ok(mut on) = self.enabled.lock() {
                on.insert(endpoint.id.clone(), endpoint.port);
            }
        } else {
            self.stop_and_restore_stock().await?;
            if let Ok(mut on) = self.enabled.lock() {
                on.remove(&endpoint.id);
            }
        }
        self.refresh_ports();
        Ok(())
    }

    fn subscribe(&self) -> BackendEventStream {
        everydesk_probe::transport::spawn(
            self.root.clone(),
            self.ports.subscribe(),
            Duration::from_millis(500),
        )
    }

    async fn terminate_remote(
        &self,
        _transport: Option<&TransportId>,
        _reason: TerminateReason,
    ) -> Result<(), BackendError> {
        // Reiniciar o front-end derruba os transportes; as sessões X seguem no sesman para reconexão.
        self.systemctl(&["try-restart", UNIT]).await.map(|_| ())
    }

    async fn set_share_mode(&self, _mode: ShareMode) -> Result<(), BackendError> {
        Err(BackendError::Unsupported(ReasonCode::PrivShareUnsupported))
    }

    async fn deprovision(&self) -> Result<(), BackendError> {
        let result = self.stop_and_restore_stock().await;
        for file in [CONFIG_FILE, CERT_FILE, KEY_FILE, OWNER_FILE] {
            match fs::remove_file(self.state_dir.join(file)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        if let Ok(mut on) = self.enabled.lock() {
            on.clear();
        }
        self.refresh_ports();
        result
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use everydesk_probe::exec::FakeRunner;

    use super::*;

    const STOCK: &str = "[Globals]\nini_version=1\nfork=true\nport=3389\n#runtime_user=xrdp\nruntime_user=root\nsecurity_layer=negotiate\ncrypt_level=high\ncertificate=\nkey_file=\ntls_pms_log_file=/tmp/pms.log\n\n[Logging]\nLogFile=xrdp.log\nLogLevel=INFO\n\n[Xorg]\nname=Xorg\nlib=libxup.so\nport=-1\ncode=20\n";

    fn endpoint(mode: SessionMode) -> EndpointSpec {
        EndpointSpec {
            id: "xorg".into(),
            bind: BindAddress::Any,
            port: 3390,
            backend: BackendId::Xrdp,
            mode,
            extra_modes: Vec::new(),
            owner_uid: None,
            explicit_opt_in: true,
            enabled: true,
            system_login: false,
        }
    }

    fn fixture() -> (tempfile::TempDir, ProvisionMaterial) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("root/etc/xrdp")).unwrap();
        fs::write(dir.path().join("root").join(STOCK_CONFIG), STOCK).unwrap();
        fs::write(dir.path().join("ep.crt"), "CERT").unwrap();
        fs::write(dir.path().join("ep.key"), "KEY").unwrap();
        let material = ProvisionMaterial {
            cert_path: dir.path().join("ep.crt"),
            key_path: dir.path().join("ep.key"),
            transport_username: "everydesk".into(),
            transport_password: "nao-usada".into(),
        };
        (dir, material)
    }

    fn backend(dir: &Path, runner: Arc<FakeRunner>) -> XrdpBackend {
        XrdpBackend::new(runner, dir.join("root"), dir.join("state"))
    }

    #[test]
    fn listen_spec_follows_xrdp_syntax() {
        assert_eq!(listen_spec(BindAddress::Any, 3390), "3390");
        assert_eq!(
            listen_spec(BindAddress::Ip("192.168.1.10".parse().unwrap()), 3390),
            "tcp://192.168.1.10:3390"
        );
        assert_eq!(
            listen_spec(BindAddress::Ip("fc00::1".parse().unwrap()), 3390),
            "tcp6://{fc00::1}:3390"
        );
    }

    #[test]
    fn rendered_config_keeps_sessions_and_hardens_globals() {
        let text = render_config(STOCK, "3390");
        let globals = text.split("[Logging]").next().unwrap();
        assert!(globals.contains("port=3390"));
        assert!(globals.contains("security_layer=tls"));
        assert!(globals.contains(&format!("certificate={CREDENTIALS_DIR}/xrdp.crt")));
        assert!(!globals.contains("runtime_user=root"));
        assert!(
            globals.contains("#runtime_user=xrdp"),
            "comentários do pacote ficam"
        );
        assert!(!globals.contains("tls_pms_log_file"));
        assert!(text.contains("LogFile=/dev/null"));
        assert!(text.contains("EnableSyslog=true"));
        // A porta da seção Xorg (sesman) não é a de escuta.
        assert!(text.contains("[Xorg]\nname=Xorg\nlib=libxup.so\nport=-1"));
    }

    #[test]
    fn key_edit_is_case_insensitive_and_removes() {
        let text = set_key("[globals]\nPort=1\n", "Globals", "port", Some("2"));
        assert_eq!(text, "[globals]\nport=2\n");
        let text = set_key(&text, "Globals", "port", None);
        assert_eq!(text, "[globals]\n");
        assert_eq!(
            set_key("", "Logging", "LogFile", Some("/dev/null")),
            "[Logging]\nLogFile=/dev/null\n"
        );
    }

    #[tokio::test]
    async fn provision_writes_private_files_and_refuses_private_mode() {
        let (dir, material) = fixture();
        let b = backend(dir.path(), Arc::new(FakeRunner::new()));
        assert!(matches!(
            b.provision(&endpoint(SessionMode::PrivateExisting), &material)
                .await,
            Err(BackendError::Unsupported(ReasonCode::PrivModeUnavailable))
        ));
        b.provision(&endpoint(SessionMode::RemoteLogin), &material)
            .await
            .unwrap();
        let key = dir.path().join("state/xrdp.key");
        assert_eq!(fs::read_to_string(&key).unwrap(), "KEY");
        assert_eq!(
            fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            fs::read_to_string(b.config_path())
                .unwrap()
                .contains("port=3390")
        );
        // O xrdp.ini do pacote nunca é tocado.
        assert_eq!(
            fs::read_to_string(dir.path().join("root").join(STOCK_CONFIG)).unwrap(),
            STOCK
        );
        let mut other = endpoint(SessionMode::VirtualHeadless);
        other.id = "outro".into();
        assert!(b.provision(&other, &material).await.is_err());
    }

    #[tokio::test]
    async fn enable_disable_restores_stock_xrdp_that_was_running() {
        let (dir, material) = fixture();
        let fake = Arc::new(FakeRunner::new());
        fake.respond("systemctl is-active xrdp.service", 0, "active\n");
        fake.respond("systemctl restart everydesk-xrdp.service", 0, "");
        fake.respond("systemctl stop everydesk-xrdp.service", 0, "");
        fake.respond("systemctl start xrdp.service", 0, "");
        let b = backend(dir.path(), fake.clone());
        let ep = endpoint(SessionMode::RemoteLogin);
        assert!(
            b.set_enabled(&ep, true).await.is_err(),
            "sem provisionar não liga"
        );
        b.provision(&ep, &material).await.unwrap();
        b.set_enabled(&ep, true).await.unwrap();
        assert!(dir.path().join("state").join(STOCK_MARKER).exists());
        b.set_enabled(&ep, false).await.unwrap();
        assert!(!dir.path().join("state").join(STOCK_MARKER).exists());
        assert_eq!(
            fake.calls(),
            [
                "systemctl is-active xrdp.service",
                "systemctl restart everydesk-xrdp.service",
                "systemctl stop everydesk-xrdp.service",
                "systemctl start xrdp.service",
            ]
        );
    }

    #[tokio::test]
    async fn deprovision_removes_generated_files() {
        let (dir, material) = fixture();
        let fake = Arc::new(FakeRunner::new());
        fake.respond("systemctl stop everydesk-xrdp.service", 0, "");
        let b = backend(dir.path(), fake);
        b.provision(&endpoint(SessionMode::RemoteLogin), &material)
            .await
            .unwrap();
        b.deprovision().await.unwrap();
        assert!(!b.config_path().exists());
        assert!(!dir.path().join("state/xrdp.key").exists());
        assert!(b.owner().is_none());
    }

    #[tokio::test]
    async fn probe_declares_no_nla() {
        let (dir, _) = fixture();
        let b = backend(dir.path(), Arc::new(FakeRunner::new()));
        let probe = b.probe().await;
        assert_eq!(probe.transport_nla, Some(false));
        assert!(
            BackendId::Xrdp
                .modes_offered()
                .iter()
                .all(|mode| probe.modes[mode].is_supported())
        );
        assert!(!probe.installed);
        assert_eq!(probe.result, Err(ReasonCode::BackendMissing));
    }
}
