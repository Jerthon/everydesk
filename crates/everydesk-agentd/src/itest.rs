//! Integração D-Bus em barramento privado: `dbus-daemon` próprio, logind e polkit falsos servidos via zbus.
//! Exercita assinaturas reais (polkit, logind, Agent1) sem tocar no barramento de sistema da máquina.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use everydesk_audit::{AuditConfig, AuditLog};
use everydesk_backend_krdp::{KrdpBridge, KrdpCommand};
use everydesk_backend_rdpd::RdpdCommand;
use everydesk_broker::{Broker, BrokerConfig, Inputs};
use everydesk_core::endpoint::EndpointSet;
use everydesk_core::environment::EnvironmentFingerprint;
use everydesk_core::matrix::{Matrix, RuntimeFacts};
use everydesk_core::policy::{PolicyDocument, PolicyProfile};
use everydesk_core::unattended::UnattendedConfig;
use everydesk_probe::ProbeReport;
use everydesk_probe::agent_api::Agent1Proxy;
use everydesk_probe::exec::FakeRunner;
use everydesk_probe::logind::Logind;
use futures_util::StreamExt;
use zbus::{Connection, OwnedObjectPath, OwnedVariant, fdo, interface};

use crate::config::AgentConfig;
use crate::dbus::{Agent1, DbusBridge};
use crate::effects::AgentEffects;
use crate::observer::SystemObserver;
use crate::state::{AgentState, SessionRegistry};

pub(crate) struct PrivateBus {
    child: Child,
    address: String,
    _dir: tempfile::TempDir,
}

impl PrivateBus {
    fn start() -> Option<Self> {
        let dir = tempfile::tempdir().ok()?;
        let config = dir.path().join("bus.conf");
        std::fs::write(
            &config,
            format!(
                r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:dir={}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow receive_sender="*"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>"#,
                dir.path().display()
            ),
        )
        .ok()?;
        let mut child = Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .arg("--nofork")
            .arg("--print-address=1")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut line = String::new();
        BufReader::new(child.stdout.take()?)
            .read_line(&mut line)
            .ok()?;
        Some(Self {
            child,
            address: line.trim().to_owned(),
            _dir: dir,
        })
    }

    pub(crate) async fn connect(&self, name: Option<&str>) -> Connection {
        let mut builder = zbus::connection::Builder::address(self.address.as_str());
        if let Some(n) = name {
            builder = builder.name(n.to_owned());
        }
        builder
            .build()
            .await
            .expect("conexão ao barramento privado")
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

#[derive(Debug, Clone, Default)]
struct FakePolkit {
    allow: Arc<Mutex<HashSet<String>>>,
    seen: Arc<Mutex<Vec<(String, String, u32)>>>,
}

#[interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl FakePolkit {
    fn check_authorization(
        &self,
        subject: (String, HashMap<String, OwnedVariant>),
        action_id: String,
        _details: HashMap<String, String>,
        flags: u32,
        _cancellation_id: String,
    ) -> (bool, bool, HashMap<String, String>) {
        let has_name = subject.1.contains_key("name");
        self.seen.lock().unwrap().push((
            format!("{}:{has_name}", subject.0),
            action_id.clone(),
            flags,
        ));
        (
            self.allow.lock().unwrap().contains(&action_id),
            false,
            HashMap::new(),
        )
    }
}

fn session_path() -> OwnedObjectPath {
    OwnedObjectPath::try_from("/org/freedesktop/login1/session/_32").unwrap()
}

#[derive(Debug)]
struct FakeManager {
    uid: u32,
}

#[interface(name = "org.freedesktop.login1.Manager")]
impl FakeManager {
    fn list_sessions(&self) -> Vec<(String, u32, String, String, OwnedObjectPath)> {
        vec![(
            "2".into(),
            self.uid,
            "teste".into(),
            "seat0".into(),
            session_path(),
        )]
    }

    fn get_session(&self, session_id: String) -> fdo::Result<OwnedObjectPath> {
        if session_id == "2" {
            Ok(session_path())
        } else {
            Err(fdo::Error::Failed("sessão inexistente".into()))
        }
    }

    fn lock_session(&self, _session_id: String) {}

    #[zbus(property)]
    fn idle_action(&self) -> String {
        "ignore".into()
    }
}

#[derive(Debug)]
struct FakeSession {
    uid: u32,
}

#[interface(name = "org.freedesktop.login1.Session")]
impl FakeSession {
    #[zbus(property)]
    fn id(&self) -> String {
        "2".into()
    }
    #[zbus(property)]
    fn user(&self) -> (u32, OwnedObjectPath) {
        (
            self.uid,
            OwnedObjectPath::try_from("/org/freedesktop/login1/user/_1000").unwrap(),
        )
    }
    #[zbus(property)]
    fn name(&self) -> String {
        "teste".into()
    }
    #[zbus(property)]
    fn seat(&self) -> (String, OwnedObjectPath) {
        (
            "seat0".into(),
            OwnedObjectPath::try_from("/org/freedesktop/login1/seat/seat0").unwrap(),
        )
    }
    #[zbus(property)]
    fn class(&self) -> String {
        "user".into()
    }
    #[zbus(property, name = "Type")]
    fn session_type(&self) -> String {
        "wayland".into()
    }
    #[zbus(property)]
    fn state(&self) -> String {
        "active".into()
    }
    #[zbus(property)]
    fn active(&self) -> bool {
        true
    }
    #[zbus(property)]
    fn locked_hint(&self) -> bool {
        false
    }
    #[zbus(property)]
    fn remote(&self) -> bool {
        false
    }
    #[zbus(property, name = "VTNr")]
    fn vtnr(&self) -> u32 {
        2
    }
    #[zbus(property)]
    fn leader(&self) -> u32 {
        1
    }
    #[zbus(property)]
    fn desktop(&self) -> String {
        "KDE".into()
    }
}

#[derive(Debug)]
struct FakeSeat;

#[interface(name = "org.freedesktop.login1.Seat")]
impl FakeSeat {
    #[zbus(property)]
    fn active_session(&self) -> (String, OwnedObjectPath) {
        ("2".into(), session_path())
    }
}

pub(crate) struct World {
    pub(crate) bus: PrivateBus,
    polkit: FakePolkit,
    bridge: Arc<DbusBridge>,
    pub(crate) state: Arc<AgentState>,
    _agent_conn: Connection,
    _fakes: Vec<Connection>,
    _tmp: tempfile::TempDir,
}

pub(crate) async fn world() -> Option<World> {
    world_with(|_, _| {}, None).await
}

async fn world_with(
    configure: impl FnOnce(&mut AgentConfig, &std::path::Path),
    sealer: Option<crate::ntlm::Sealer>,
) -> Option<World> {
    let bus = PrivateBus::start()?;
    let uid = nix::unistd::getuid().as_raw();
    let polkit = FakePolkit::default();
    let polkit_conn = zbus::connection::Builder::address(bus.address.as_str())
        .name("org.freedesktop.PolicyKit1")
        .serve_at("/org/freedesktop/PolicyKit1/Authority", polkit.clone())
        .build()
        .await
        .ok()?;
    let logind_conn = zbus::connection::Builder::address(bus.address.as_str())
        .name("org.freedesktop.login1")
        .serve_at("/org/freedesktop/login1", FakeManager { uid })
        .serve_at(session_path(), FakeSession { uid })
        .serve_at("/org/freedesktop/login1/seat/seat0", FakeSeat)
        .build()
        .await
        .ok()?;

    let tmp = tempfile::tempdir().ok()?;
    // Quem roda o teste é conta local; o teste de Kerberos tira a linha dele.
    let me = nix::unistd::User::from_uid(nix::unistd::getuid()).ok()??;
    let passwd = tmp.path().join("passwd");
    std::fs::write(
        &passwd,
        format!("{}:x:{uid}:{}::/:/bin/sh\n", me.name, me.gid),
    )
    .ok()?;
    let mut config = AgentConfig {
        state_dir: tmp.path().join("state"),
        log_dir: tmp.path().join("log"),
        ..AgentConfig::default()
    };
    configure(&mut config, tmp.path());
    let agent_conn_cell: Arc<OnceLock<Connection>> = Arc::new(OnceLock::new());
    let registry = Arc::new(SessionRegistry::default());
    let bridge = Arc::new(DbusBridge::new(agent_conn_cell.clone(), registry.clone()));
    let audit = Arc::new(AuditLog::open(AuditConfig::new(config.audit_path(), 90)).ok()?);
    let client_for_logind = bus.connect(None).await;
    let logind = Logind::from_connection(client_for_logind);
    let matrix = Matrix {
        schema_version: Matrix::SCHEMA_VERSION,
        entries: vec![],
    };
    let capabilities =
        matrix.evaluate(&EnvironmentFingerprint::default(), &RuntimeFacts::default());
    let inputs = Inputs {
        capabilities,
        policy: PolicyDocument::defaults(PolicyProfile::Personal),
        unattended: UnattendedConfig::default(),
        endpoints: EndpointSet::default(),
        grants: Vec::new(),
    };
    let effects = Arc::new(AgentEffects::new(
        HashMap::new(),
        logind.clone(),
        audit.clone(),
        agent_conn_cell.clone(),
        crate::login_notice::LoginNotice::new(tmp.path().join("login-notice")),
    ));
    let (broker, handle, rx) = Broker::new(
        BrokerConfig::new(config.sessions_dir()),
        effects,
        Arc::new(SystemObserver::new(logind.clone())),
        inputs.clone(),
    );
    tokio::spawn(broker.run(rx));
    // KRdp 6.8, com o modo exclusivo do privado.
    std::fs::create_dir_all(tmp.path().join("usr/bin")).ok()?;
    std::fs::write(tmp.path().join("usr/bin/rpm"), "").ok()?;
    let krdp_runner = Arc::new(FakeRunner::new());
    krdp_runner.respond("rpm -q --qf %{VERSION} krdp", 0, "6.8.3");
    let rdpd = Arc::new(everydesk_backend_rdpd::RdpdBackend::new(
        tmp.path().to_path_buf(),
        bridge.clone(),
        bridge.clone(),
    ));
    let state = Arc::new(AgentState {
        config,
        broker: handle,
        backends: HashMap::from([
            (
                everydesk_core::mode::BackendId::Krdp,
                Arc::new(everydesk_backend_krdp::KrdpBackend::new(
                    krdp_runner,
                    tmp.path().to_path_buf(),
                    bridge.clone(),
                )) as Arc<dyn everydesk_core::backend::SessionBackend>,
            ),
            (
                everydesk_core::mode::BackendId::Everydesk,
                rdpd.clone() as Arc<dyn everydesk_core::backend::SessionBackend>,
            ),
        ]),
        audit,
        logind,
        runner: Arc::new(FakeRunner::new()),
        inputs: Mutex::new(inputs),
        report: Mutex::new(ProbeReport {
            fingerprint: EnvironmentFingerprint::default(),
            drm_connectors: vec![],
            power: Default::default(),
        }),
        matrix: std::sync::RwLock::new(matrix),
        matrix_error: std::sync::RwLock::new(None),
        registry,
        bridge: bridge.clone(),
        cp_status: Mutex::new(Default::default()),
        firewall: Arc::new(crate::firewall::FirewallManager::new(
            Box::new(crate::firewall::Firewalld::new(bus.connect(None).await)),
            tmp.path().join("firewall.toml"),
        )),
        reprobe_lock: Default::default(),
        ntlm: crate::ntlm::NtlmStore::new(tmp.path().join("state/ntlm"), sealer),
        ntlm_pacing: Default::default(),
        kerberos: crate::kerberos::KeytabStore::new(tmp.path().join("state/kerberos"), None),
        media: crate::media::MediaStore::load(tmp.path().join("state/media.toml")),
        passwd,
        root: tmp.path().to_path_buf(),
        rdpd,
        user_endpoint_runs: Default::default(),
    });
    let agent_conn = zbus::connection::Builder::address(bus.address.as_str())
        .name("org.everydesk.Agent1")
        .serve_at(
            "/org/everydesk/Agent1",
            Agent1 {
                state: state.clone(),
            },
        )
        .build()
        .await
        .ok()?;
    let _ = agent_conn_cell.set(agent_conn.clone());
    Some(World {
        bus,
        polkit,
        bridge,
        state,
        _agent_conn: agent_conn,
        _fakes: vec![polkit_conn, logind_conn],
        _tmp: tmp,
    })
}

impl World {
    pub(crate) fn root(&self) -> &std::path::Path {
        self._tmp.path()
    }
}

fn allow(world: &World, actions: &[&str]) {
    let mut set = world.polkit.allow.lock().unwrap();
    set.clear();
    set.extend(actions.iter().map(|a| (*a).to_owned()));
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_api_end_to_end_on_private_bus() {
    let Some(world) = world().await else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    let client = world.bus.connect(None).await;
    let agent = Agent1Proxy::new(&client).await.unwrap();

    // Sem polkit concedendo leitura, até o estado é negado.
    allow(&world, &[]);
    assert!(agent.get_capabilities().await.is_err());

    allow(&world, &["org.everydesk.agent.read-state"]);
    let caps: serde_json::Value =
        serde_json::from_str(&agent.get_capabilities().await.unwrap()).unwrap();
    assert_eq!(caps["schema_version"], 1);
    let seen = world.polkit.seen.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|(subject, action, flags)| subject == "system-bus-name:true"
                && action == "org.everydesk.agent.read-state"
                && *flags == 0)
    );

    // Relatório de áudio de quem não se registrou é recusado.
    assert!(agent.report_audio("2", false, false).await.is_err());

    // Agente de sessão registra-se na própria sessão e recebe comandos por sinal unicast: o do KRdp e o
    // pedido de limpeza do servidor próprio, que vai a toda conta sem endpoint dele.
    let session_conn = world.bus.connect(None).await;
    let session_agent = Agent1Proxy::new(&session_conn).await.unwrap();
    let mut commands = session_agent.receive_backend_command().await.unwrap();
    session_agent.register_session_agent("2").await.unwrap();
    assert!(session_agent.report_audio("2", false, false).await.is_ok());
    assert!(session_agent.register_session_agent("99").await.is_err());

    let responder = tokio::spawn(async move {
        let (mut krdp, mut rdpd) = (false, false);
        while !(krdp && rdpd) {
            let signal = commands.next().await.unwrap();
            let args = signal.args().unwrap();
            let detail =
                if let Ok(command) = serde_json::from_str::<KrdpCommand>(&args.command_json) {
                    assert_eq!(command, KrdpCommand::Start);
                    krdp = true;
                    "ab".repeat(32)
                } else {
                    assert_eq!(
                        serde_json::from_str::<RdpdCommand>(&args.command_json).unwrap(),
                        RdpdCommand::RdpdRemove
                    );
                    rdpd = true;
                    String::new()
                };
            session_agent
                .report_backend_result(args.request_id, true, &detail)
                .await
                .unwrap();
        }
    });
    let uid = nix::unistd::getuid().as_raw();
    let detail = world
        .bridge
        .send(uid, KrdpCommand::Start, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        detail,
        "ab".repeat(32),
        "o detalhe do agente de sessão chega ao adaptador"
    );
    responder.await.unwrap();

    // Compartilhamento: polkit interativo exigido; com o host em uso local a FSM recusa com motivo.
    allow(&world, &["org.everydesk.agent.read-state"]);
    let denied = agent
        .request_physical_share("2", "view_only", 900)
        .await
        .unwrap_err();
    assert!(denied.to_string().contains("não autorizado"));
    allow(
        &world,
        &[
            "org.everydesk.agent.read-state",
            "org.everydesk.share.request",
        ],
    );
    tokio::time::sleep(Duration::from_millis(800)).await;
    let refused = agent
        .request_physical_share("2", "view_only", 900)
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("ED-PRIV-012"), "{refused}");
    let interactive = world
        .polkit
        .seen
        .lock()
        .unwrap()
        .iter()
        .any(|(_, action, flags)| action == "org.everydesk.share.request" && *flags == 1);
    assert!(
        interactive,
        "share.request deve pedir interação (auth_self)"
    );

    // Estado da sessão é publicado pelo broker a partir do logind falso.
    let (handoff, privacy, _, _) = agent.get_state("2").await.unwrap();
    assert_eq!(handoff, "LOCAL_ACTIVE");
    assert_eq!(privacy, "UNSUPPORTED");
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.fedoraproject.FirewallD1")]
enum FirewalldError {
    #[zbus(error)]
    ZBus(zbus::Error),
    Exception(String),
}

type FirewalldRules = Arc<Mutex<Vec<(String, String, i32)>>>;

struct FakeFirewalld;

#[interface(name = "org.fedoraproject.FirewallD1")]
impl FakeFirewalld {
    #[zbus(name = "getDefaultZone")]
    fn get_default_zone(&self) -> String {
        "FedoraWorkstation".into()
    }
}

/// Mesmos nomes camelCase e códigos de erro do firewalld real (ALREADY_ENABLED/NOT_ENABLED no texto).
struct FakeFirewalldZone {
    rules: FirewalldRules,
}

#[interface(name = "org.fedoraproject.FirewallD1.zone")]
impl FakeFirewalldZone {
    #[zbus(name = "getActiveZones")]
    fn get_active_zones(&self) -> HashMap<String, HashMap<String, Vec<String>>> {
        HashMap::from([(
            "FedoraWorkstation".to_owned(),
            HashMap::from([("interfaces".to_owned(), vec!["lo".to_owned()])]),
        )])
    }

    #[zbus(name = "queryPort")]
    fn query_port(&self, _zone: &str, _port: &str, _protocol: &str) -> bool {
        false
    }

    #[zbus(name = "queryService")]
    fn query_service(&self, _zone: &str, _service: &str) -> bool {
        false
    }

    #[zbus(name = "getZoneOfInterface")]
    fn get_zone_of_interface(&self, _interface: &str) -> String {
        "FedoraWorkstation".into()
    }

    #[zbus(name = "addRichRule")]
    fn add_rich_rule(
        &self,
        zone: &str,
        rule: &str,
        timeout: i32,
    ) -> Result<String, FirewalldError> {
        let mut rules = self.rules.lock().unwrap();
        if rules.iter().any(|(z, r, _)| z == zone && r == rule) {
            return Err(FirewalldError::Exception(format!(
                "ALREADY_ENABLED: '{rule}' already in '{zone}'"
            )));
        }
        rules.push((zone.to_owned(), rule.to_owned(), timeout));
        Ok(zone.to_owned())
    }

    #[zbus(name = "removeRichRule")]
    fn remove_rich_rule(&self, zone: &str, rule: &str) -> Result<String, FirewalldError> {
        let mut rules = self.rules.lock().unwrap();
        let before = rules.len();
        rules.retain(|(z, r, _)| !(z == zone && r == rule));
        if rules.len() == before {
            return Err(FirewalldError::Exception(format!(
                "NOT_ENABLED: '{rule}' not in '{zone}'"
            )));
        }
        Ok(zone.to_owned())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn unattended_config_is_read_with_the_state_permission() {
    use everydesk_core::unattended::Acknowledgement;

    let Some(world) = world().await else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    let stored = UnattendedConfig {
        enabled: true,
        acknowledgement: Some(Acknowledgement {
            by_uid: 0,
            by_name: "admin".into(),
            at_unix: 0,
            text_version: "1".into(),
            text_sha256: "00".into(),
        }),
        allowed_uids: vec![1000],
        source_networks: vec!["192.168.56.0/24".parse().unwrap()],
        ..UnattendedConfig::default()
    };
    world.state.inputs.lock().unwrap().unattended = stored.clone();
    let client = world.bus.connect(None).await;
    let agent = Agent1Proxy::new(&client).await.unwrap();

    allow(&world, &["org.everydesk.agent.read-state"]);
    let read: UnattendedConfig =
        serde_json::from_str(&agent.get_unattended_access().await.unwrap()).unwrap();
    assert_eq!(read, stored);
    let seen = world.polkit.seen.lock().unwrap().clone();
    assert!(
        seen.iter()
            .all(|(_, action, flags)| action == "org.everydesk.agent.read-state" && *flags == 0),
        "{seen:?}"
    );

    let blank = serde_json::json!({"config": UnattendedConfig::default()}).to_string();
    assert!(agent.set_unattended_access(&blank).await.is_err());
    assert_eq!(world.state.inputs.lock().unwrap().unattended, stored);
}

#[tokio::test(flavor = "multi_thread")]
async fn announced_certificate_matches_what_the_endpoint_serves() {
    use everydesk_core::endpoint::{BindAddress, EndpointSpec};
    use everydesk_core::mode::{BackendId, SessionMode};

    let Some(world) = world().await else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    let spec = |id: &str, backend| EndpointSpec {
        id: id.into(),
        bind: BindAddress::Any,
        port: 3389,
        backend,
        mode: SessionMode::RemoteLogin,
        extra_modes: Vec::new(),
        owner_uid: Some(1000),
        explicit_opt_in: false,
        enabled: true,
        system_login: false,
    };
    let xrdp = spec("sistema", BackendId::Xrdp);
    assert_eq!(world.state.endpoint_certificate(&xrdp), None);
    let (_, _, fingerprint) = everydesk_probe::certs::ensure_pair(
        &world.state.config.certs_dir(),
        "sistema",
        vec!["host".into()],
    )
    .unwrap();
    assert_eq!(world.state.endpoint_certificate(&xrdp), Some(fingerprint));
    // O par do KRdp mora no $HOME do titular: sem o adaptador ter ouvido o agente de sessão, nada a anunciar.
    let krdp = spec("sistema", BackendId::Krdp);
    assert_eq!(world.state.endpoint_certificate(&krdp), None);
}

#[tokio::test]
async fn firewall_speaks_firewalld_wire_protocol() {
    use everydesk_core::endpoint::{BindAddress, EndpointSpec};
    use everydesk_core::mode::{BackendId, SessionMode};
    use everydesk_core::unattended::{Acknowledgement, MinuteOfDay, SourceGrant, Weekday};

    let Some(bus) = PrivateBus::start() else {
        eprintln!("dbus-daemon indisponível; teste pulado");
        return;
    };
    let rules: FirewalldRules = Arc::default();
    let _firewalld = zbus::connection::Builder::address(bus.address.as_str())
        .name("org.fedoraproject.FirewallD1")
        .serve_at("/org/fedoraproject/FirewallD1", FakeFirewalld)
        .serve_at(
            "/org/fedoraproject/FirewallD1",
            FakeFirewalldZone {
                rules: rules.clone(),
            },
        )
        .build()
        .await
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let manager = crate::firewall::FirewallManager::new(
        Box::new(crate::firewall::Firewalld::new(bus.connect(None).await)),
        tmp.path().join("firewall.toml"),
    );
    let spec = EndpointSpec {
        id: "privado".into(),
        bind: BindAddress::Any,
        port: 3389,
        backend: BackendId::Krdp,
        mode: SessionMode::PrivateExisting,
        extra_modes: Vec::new(),
        owner_uid: Some(1000),
        explicit_opt_in: false,
        enabled: true,
        system_login: false,
    };
    let endpoints: EndpointSet = toml::from_str(&format!(
        "[[endpoint]]\n{}",
        toml::to_string(&spec).unwrap()
    ))
    .unwrap();
    let unattended = UnattendedConfig {
        enabled: true,
        acknowledgement: Some(Acknowledgement {
            by_uid: 0,
            by_name: "admin".into(),
            at_unix: 0,
            text_version: "1".into(),
            text_sha256: "00".into(),
        }),
        allowed_uids: vec![1000],
        source_networks: vec!["198.51.100.0/24".parse().unwrap()],
        ..UnattendedConfig::default()
    };
    let now = crate::state::unix_now();
    let grants = vec![SourceGrant {
        session_id: "cp".into(),
        source: "203.0.113.9".parse().unwrap(),
        port: 3389,
        valid_until_unix: now + 600,
    }];
    let desired = crate::firewall::Desired {
        endpoints: &endpoints,
        unattended: &unattended,
        grants: &grants,
        interfaces: &[],
        weekday: Weekday::Wed,
        minute: MinuteOfDay::new(10, 0).unwrap(),
        now_unix: now,
    };
    manager.reconcile(&desired, true).await;
    let status = manager.status().await;
    assert!(status.managed && status.error.is_none(), "{status:?}");
    {
        let rules = rules.lock().unwrap();
        assert_eq!(rules.len(), 3, "{rules:?}");
        assert!(
            rules
                .iter()
                .any(|(_, r, t)| r.contains("198.51.100.0/24") && *t == 0)
        );
        assert!(
            rules
                .iter()
                .any(|(_, r, t)| r.ends_with("protocol=\"tcp\" reject") && *t == 0)
        );
        assert!(
            rules
                .iter()
                .any(|(_, r, t)| r.contains("203.0.113.9/32") && (590..=600).contains(t))
        );
    }
    // Reaplicar tudo encontra ALREADY_ENABLED e precisa tratar como sucesso.
    manager.reconcile(&desired, true).await;
    assert!(manager.status().await.error.is_none());
    rules.lock().unwrap().clear();
    // Regras levadas por um reload: remover vira NOT_ENABLED, também sucesso.
    assert_eq!(manager.remove_all().await.unwrap(), 3);
}

fn everydesk_endpoint(uid: u32, enabled: bool) -> EndpointSet {
    use everydesk_core::endpoint::{BindAddress, EndpointSpec};
    use everydesk_core::mode::{BackendId, SessionMode};
    let spec = EndpointSpec {
        id: "proprio".into(),
        bind: BindAddress::Any,
        port: 3390,
        backend: BackendId::Everydesk,
        mode: SessionMode::SharedAssistance,
        extra_modes: Vec::new(),
        owner_uid: Some(uid),
        explicit_opt_in: false,
        enabled,
        system_login: false,
    };
    // Sem passar pela checagem de capacidades: o teste não tem matriz nem adaptador do backend.
    serde_json::from_value(serde_json::json!({ "endpoint": [spec] })).unwrap()
}

fn audit_names(world: &World) -> Vec<String> {
    world
        .state
        .audit
        .tail(1000, None)
        .unwrap()
        .into_iter()
        .map(|e| e.event)
        .collect()
}

/// O gancho sobe numa tarefa: espera o socket aparecer.
async fn connect_hook(path: &std::path::Path) -> tokio::net::UnixStream {
    for _ in 0..100 {
        if let Ok(s) = tokio::net::UnixStream::connect(path).await {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("socket do gancho");
}

/// Fala o protocolo do `pam_everydesk`: oferta, e o hash só depois do `yes`.
async fn offer_hash(path: &std::path::Path, user: &str, hash_hex: &str) -> (String, String) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let (read, mut write) = connect_hook(path).await.into_split();
    let mut read = BufReader::new(read);
    write
        .write_all(format!("ntlm? {user} kde\n").as_bytes())
        .await
        .unwrap();
    let mut answer = String::new();
    read.read_line(&mut answer).await.unwrap();
    let mut stored = String::new();
    if answer == "yes\n" {
        write
            .write_all(format!("{hash_hex}\n").as_bytes())
            .await
            .unwrap();
        read.read_line(&mut stored).await.unwrap();
    }
    (answer, stored)
}

/// MS-NLMP 4.2.4: a resposta NTLMv2 de "User" no domínio "Domain", com a senha "Password", ao desafio
/// 0123456789abcdef, e a SessionBaseKey que a conferência devolve.
const SPEC_CHALLENGE: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
const SPEC_SESSION_KEY: [u8; 16] = [
    0x8d, 0xe4, 0x0c, 0xca, 0xdb, 0xc1, 0x4a, 0x82, 0xf1, 0x5c, 0xb0, 0xad, 0x0d, 0xe9, 0x5c, 0xa3,
];

fn spec_response() -> Vec<u8> {
    let utf16le = |text: &str| {
        text.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>()
    };
    let mut response = vec![
        0x68, 0xcd, 0x0a, 0xb8, 0x51, 0xe5, 0x1c, 0x96, 0xaa, 0xbc, 0x92, 0x7b, 0xeb, 0xef, 0x6a,
        0x1c,
    ];
    response.extend([0x01, 0x01, 0, 0, 0, 0, 0, 0]);
    response.extend([0; 8]);
    response.extend([0xaa; 8]);
    response.extend([0; 4]);
    response.extend([0x02, 0x00, 0x0c, 0x00]);
    response.extend(utf16le("Domain"));
    response.extend([0x01, 0x00, 0x0c, 0x00]);
    response.extend(utf16le("Server"));
    response.extend([0; 8]);
    response
}

async fn spec_verify(agent: &Agent1Proxy<'_>, response: &[u8]) -> zbus::fdo::Result<Vec<u8>> {
    agent
        .ntlm_verify("User", "Domain", &SPEC_CHALLENGE, response)
        .await
}

/// Conta que não entra pelo NLA, qualquer que seja a senha: o servidor responde ao cliente que ela não
/// tem direito de logon remoto.
fn not_granted(reply: &zbus::fdo::Result<Vec<u8>>) -> bool {
    matches!(
        reply,
        Err(zbus::fdo::Error::ZBus(zbus::Error::MethodError(name, _, _)))
            if name.as_str() == "org.everydesk.Agent1.Error.LogonNotGranted"
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn ntlm_hash_is_kept_and_checked_only_for_owners_of_the_own_server() {
    use std::os::unix::fs::PermissionsExt;

    let Some(world) = world().await else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    allow(&world, &[]);
    let uid = nix::unistd::getuid().as_raw();
    let me = nix::unistd::User::from_uid(nix::unistd::getuid())
        .unwrap()
        .unwrap()
        .name;
    let client = world.bus.connect(None).await;
    let agent = Agent1Proxy::new(&client).await.unwrap();
    let socket = world._tmp.path().join("reclaim.sock");
    crate::reclaim::spawn(world.state.clone(), socket.clone());
    let hash_file = world._tmp.path().join("state/ntlm").join(uid.to_string());

    let spec_hash = everydesk_pam_client::nt_hash("Password");
    let response = spec_response();

    // Sem endpoint do servidor próprio, ninguém guarda nem confere hash, e o módulo nem calcula.
    assert_eq!(agent.ntlm_status().await.unwrap(), (false, false));
    assert!(agent.set_ntlm_hash(&[1; 16]).await.is_err());
    assert!(not_granted(&spec_verify(&agent, &response).await));
    assert_eq!(
        offer_hash(&socket, &me, &"01".repeat(16)).await,
        ("no\n".to_owned(), String::new())
    );
    assert!(!hash_file.exists());

    world.state.inputs.lock().unwrap().endpoints = everydesk_endpoint(uid, false);
    assert_eq!(agent.ntlm_status().await.unwrap(), (true, false));
    // Endpoint habilitado e senha ainda não confirmada: nenhuma senha entra, e o cliente fica sabendo.
    let enable = |enabled: bool| {
        world
            .state
            .inputs
            .lock()
            .unwrap()
            .endpoints
            .set_enabled("proprio", enabled);
    };
    enable(true);
    assert!(not_granted(&spec_verify(&agent, &response).await));
    enable(false);
    assert!(agent.set_ntlm_hash(&[1; 15]).await.is_err());
    agent.set_ntlm_hash(spec_hash.as_slice()).await.unwrap();
    assert_eq!(agent.ntlm_status().await.unwrap(), (true, true));
    assert_eq!(
        std::fs::metadata(&hash_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Conferência só com o endpoint habilitado; o hash não sai do agente, só a chave da sessão.
    assert!(not_granted(&spec_verify(&agent, &response).await));
    enable(true);
    assert_eq!(
        spec_verify(&agent, &response).await.unwrap(),
        SPEC_SESSION_KEY
    );
    // Resposta alterada é senha errada: `AuthFailed`, que o servidor conta como tentativa.
    let mut altered = response.clone();
    altered[20] ^= 1;
    assert!(matches!(
        spec_verify(&agent, &altered).await,
        Err(zbus::fdo::Error::AuthFailed(_))
    ));
    // Pedido fora do formato não chega à conferência.
    assert!(matches!(
        agent
            .ntlm_verify("User", "Domain", &[0; 7], &response)
            .await,
        Err(zbus::fdo::Error::InvalidArgs(_))
    ));
    assert!(matches!(
        spec_verify(&agent, &vec![0; 5000]).await,
        Err(zbus::fdo::Error::InvalidArgs(_))
    ));

    // Senha que passou pela pilha PAM troca o hash.
    assert_eq!(
        offer_hash(&socket, &me, &"02".repeat(16)).await,
        ("yes\n".to_owned(), "ok\n".to_owned())
    );
    assert!(matches!(
        spec_verify(&agent, &response).await,
        Err(zbus::fdo::Error::AuthFailed(_))
    ));
    assert_eq!(
        offer_hash(&socket, &me, "não-é-hexadecimal").await,
        ("yes\n".to_owned(), String::new())
    );
    assert_eq!(
        offer_hash(&socket, &me, &hex::encode(spec_hash.as_slice())).await,
        ("yes\n".to_owned(), "ok\n".to_owned())
    );
    assert_eq!(
        spec_verify(&agent, &response).await.unwrap(),
        SPEC_SESSION_KEY
    );

    // Remetente de outro UID não grava hash na conta alheia nem fica sabendo se ela quer o hash.
    if uid != 0 {
        assert_eq!(
            offer_hash(&socket, "root", &"03".repeat(16)).await,
            (String::new(), String::new())
        );
        assert!(audit_names(&world).iter().any(|e| e == "ntlm_hash_refused"));
    }
    let names = audit_names(&world);
    assert_eq!(
        names.iter().filter(|e| *e == "ntlm_hash_updated").count(),
        3,
        "{names:?}"
    );

    // O hash sai junto com o último endpoint do servidor próprio do titular.
    world
        .state
        .inputs
        .lock()
        .unwrap()
        .endpoints
        .set_enabled("proprio", false);
    world.state.remove_endpoint("proprio", uid).await.unwrap();
    assert!(!hash_file.exists());
    assert!(audit_names(&world).iter().any(|e| e == "ntlm_hash_removed"));
    assert_eq!(agent.ntlm_status().await.unwrap(), (false, false));
}

/// Espera o `systemd-creds` de mentira começar a selar, confere o agente e libera a selagem. Devolve
/// se o hash já estava guardado.
async fn while_sealing(world: &World, sealer_dir: &std::path::Path, uid: u32) -> bool {
    let sealing = sealer_dir.join("selando");
    for _ in 0..250 {
        if sealing.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(sealing.exists(), "a selagem não começou");
    // A trava dos endpoints e a do cache dos hashes ficam livres enquanto o TPM trabalha.
    assert!(world.state.rdpd_channels(uid).is_some());
    let stored = world.state.ntlm.contains(uid);
    std::fs::write(sealer_dir.join("pode"), "").unwrap();
    stored
}

/// Num runtime de uma thread só, o teste roda enquanto o hash é selado: a selagem não ocupa o worker
/// do agente nem prende as travas que as outras contas usam.
#[tokio::test(flavor = "current_thread")]
async fn sealing_the_ntlm_hash_holds_neither_the_runtime_nor_the_endpoints() {
    let sealer_dir = tempfile::tempdir().unwrap();
    let sealer = crate::ntlm::tests::fake_sealer(sealer_dir.path());
    std::fs::write(sealer_dir.path().join("portao"), "").unwrap();
    let Some(world) = world_with(|_, _| {}, Some(sealer)).await else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    allow(&world, &[]);
    let uid = nix::unistd::getuid().as_raw();
    let me = nix::unistd::User::from_uid(nix::unistd::getuid())
        .unwrap()
        .unwrap()
        .name;
    world.state.inputs.lock().unwrap().endpoints = everydesk_endpoint(uid, true);
    let socket = world._tmp.path().join("reclaim.sock");
    crate::reclaim::spawn(world.state.clone(), socket.clone());
    let saw_go = sealer_dir.path().join("viu-pode");

    // Senha que passou pela pilha PAM.
    let offer = tokio::spawn(async move { offer_hash(&socket, &me, &"01".repeat(16)).await });
    assert!(!while_sealing(&world, sealer_dir.path(), uid).await);
    assert_eq!(
        offer.await.unwrap(),
        ("yes\n".to_owned(), "ok\n".to_owned())
    );
    assert!(saw_go.exists(), "o teste só rodou depois da selagem");

    // Senha confirmada pelo D-Bus.
    for marker in ["selando", "pode", "viu-pode"] {
        std::fs::remove_file(sealer_dir.path().join(marker)).unwrap();
    }
    let client = world.bus.connect(None).await;
    let agent = Agent1Proxy::new(&client).await.unwrap();
    let confirm = tokio::spawn(async move { agent.set_ntlm_hash(&[2; 16]).await });
    assert!(while_sealing(&world, sealer_dir.path(), uid).await);
    confirm.await.unwrap().unwrap();
    assert!(saw_go.exists(), "o teste só rodou depois da selagem");
    assert_eq!(*world.state.ntlm.load(uid).unwrap().unwrap(), [2; 16]);
}

#[tokio::test(flavor = "multi_thread")]
async fn own_server_channels_follow_the_policy_only_for_the_owner() {
    use everydesk_core::policy::{PolicyDocument, PolicyProfile};

    let Some(world) = world().await else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    let uid = nix::unistd::getuid().as_raw();
    let client = world.bus.connect(None).await;
    let agent = Agent1Proxy::new(&client).await.unwrap();
    let channels = |pairs: [(&str, bool); 5]| {
        pairs
            .into_iter()
            .map(|(name, allowed)| (name.to_owned(), allowed))
            .collect::<HashMap<_, _>>()
    };

    // Só a conta com endpoint habilitado do servidor próprio pergunta.
    assert!(agent.rdpd_channels().await.is_err());
    world.state.inputs.lock().unwrap().endpoints = everydesk_endpoint(uid, false);
    assert!(agent.rdpd_channels().await.is_err());
    world
        .state
        .inputs
        .lock()
        .unwrap()
        .endpoints
        .set_enabled("proprio", true);
    assert_eq!(
        agent.rdpd_channels().await.unwrap(),
        channels([
            ("clipboard_client_to_host", true),
            ("clipboard_host_to_client", true),
            ("audio_out", true),
            ("microphone_in", true),
            ("camera_in", true),
        ])
    );

    // A conta desliga o som e a câmera para si (T-242, T-243): vale no pedido seguinte, sem senha.
    agent.set_media_settings(false, true, false).await.unwrap();
    assert_eq!(
        agent.rdpd_channels().await.unwrap(),
        channels([
            ("clipboard_client_to_host", true),
            ("clipboard_host_to_client", true),
            ("audio_out", false),
            ("microphone_in", true),
            ("camera_in", false),
        ])
    );
    agent.set_media_settings(true, true, true).await.unwrap();

    // A política nova vale no pedido seguinte; o corporativo nega a área de transferência. A escolha da
    // conta não libera o que a política proíbe.
    let mut corporate = PolicyDocument::defaults(PolicyProfile::Corporate);
    corporate.microphone_in = false;
    corporate.camera_in = false;
    world.state.replace_policy(corporate).await;
    assert_eq!(
        agent.rdpd_channels().await.unwrap(),
        channels([
            ("clipboard_client_to_host", false),
            ("clipboard_host_to_client", false),
            ("audio_out", true),
            ("microphone_in", false),
            ("camera_in", false),
        ])
    );
    let media: serde_json::Value =
        serde_json::from_str(&agent.media_settings().await.unwrap()).unwrap();
    assert_eq!(
        media,
        serde_json::json!({
            "policy": {"audio_out": true, "microphone_in": false, "camera_in": false},
            "account": {"audio_out": true, "microphone_in": true, "camera_in": true},
        })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn own_server_endpoint_refuses_a_domain_account_with_the_cause() {
    let Some(world) = world().await else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    // UID fora do /etc/passwd: conta que vem do domínio (SSSD, winbind).
    let spec = everydesk_endpoint(3_999_999_999, true)
        .iter()
        .next()
        .cloned()
        .unwrap();
    let refused = world.state.provision_endpoint(spec, 0).await.unwrap_err();
    assert!(refused.contains("conta de domínio"), "{refused}");
    assert!(world.state.inputs.lock().unwrap().endpoints.is_empty());
}

/// Escolha de mídia igual à que já vale não vira evento.
#[tokio::test(flavor = "multi_thread")]
async fn unchanged_media_settings_record_nothing() {
    let Some(world) = world().await else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    allow(&world, &[]);
    let client = world.bus.connect(None).await;
    let agent = Agent1Proxy::new(&client).await.unwrap();
    let changes = || {
        audit_names(&world)
            .iter()
            .filter(|e| *e == "media_settings_changed")
            .count()
    };
    agent.set_media_settings(true, true, true).await.unwrap();
    assert_eq!(changes(), 0);
    agent.set_media_settings(false, true, true).await.unwrap();
    agent.set_media_settings(false, true, true).await.unwrap();
    assert_eq!(changes(), 1);
}

/// Conta local sem privilégio não enche a auditoria: trocas de mídia, leituras da auditoria e recusas
/// do gancho ficam no limite por UID de origem. A troca de mídia em si continua valendo.
#[tokio::test(flavor = "multi_thread")]
async fn local_flood_of_audit_events_is_capped_per_origin() {
    let Some(world) = world().await else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    allow(&world, &[crate::dbus::actions::AUDIT_READ]);
    let client = world.bus.connect(None).await;
    let agent = Agent1Proxy::new(&client).await.unwrap();
    let limit = everydesk_audit::ORIGIN_LIMIT as usize;
    let count = |name: &str| audit_names(&world).iter().filter(|e| *e == name).count();
    for i in 0..limit + 5 {
        agent
            .set_media_settings(i % 2 == 1, true, true)
            .await
            .unwrap();
        agent.read_audit(false, 1).await.unwrap();
    }
    assert_eq!(count("media_settings_changed"), limit);
    assert_eq!(count("audit_read"), limit);
    let media: serde_json::Value =
        serde_json::from_str(&agent.media_settings().await.unwrap()).unwrap();
    assert_eq!(media["account"]["audio_out"], (limit + 4) % 2 == 1);

    // A recusa do gancho conta pelo UID de quem conecta, não pela conta pedida.
    if nix::unistd::getuid().is_root() {
        return;
    }
    let socket = world._tmp.path().join("reclaim.sock");
    crate::reclaim::spawn(world.state.clone(), socket.clone());
    for _ in 0..limit + 5 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = connect_hook(&socket).await;
        stream
            .write_all(b"reclaim root login tty1\n")
            .await
            .unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        assert_eq!(answer, "");
    }
    assert_eq!(count("reclaim_hook_refused"), limit);
}

/// A conta registra o agente de sessão quantas vezes quiser: os registros que chegam durante uma
/// reaplicação dos endpoints dela viram uma rodada só a mais, nunca rodadas em paralelo.
#[tokio::test(flavor = "multi_thread")]
async fn repeated_registrations_coalesce_the_reapply() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let Some(world) = world().await else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    let uid = nix::unistd::getuid().as_raw();
    world.state.inputs.lock().unwrap().endpoints = everydesk_endpoint(uid, true);
    let session_conn = world.bus.connect(None).await;
    let session_agent = Agent1Proxy::new(&session_conn).await.unwrap();
    let mut commands = session_agent.receive_backend_command().await.unwrap();
    // O agente de sessão só responde depois dos registros: a primeira rodada fica em curso até lá.
    for _ in 0..5 {
        session_agent.register_session_agent("2").await.unwrap();
    }
    // Cada rodada termina subindo a unit.
    let rounds = Arc::new(AtomicUsize::new(0));
    let counter = rounds.clone();
    tokio::spawn(async move {
        while let Some(signal) = commands.next().await {
            let args = signal.args().unwrap();
            if let Ok(RdpdCommand::RdpdStart) = serde_json::from_str(&args.command_json) {
                counter.fetch_add(1, Ordering::SeqCst);
            }
            session_agent
                .report_backend_result(args.request_id, true, &"ab".repeat(32))
                .await
                .unwrap();
        }
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        while rounds.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("reaplicação depois do registro");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(rounds.load(Ordering::SeqCst), 2);
}

/// Recusado antes de mexer no backend, com a orientação de usar `*`.
#[tokio::test(flavor = "multi_thread")]
async fn new_endpoint_on_the_unspecified_address_is_refused_with_the_hint() {
    let Some(world) = world().await else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    let mut spec = everydesk_endpoint(nix::unistd::getuid().as_raw(), true)
        .iter()
        .next()
        .cloned()
        .unwrap();
    spec.explicit_opt_in = true;
    spec.bind = everydesk_core::endpoint::BindAddress::Ip("0.0.0.0".parse().unwrap());
    let refused = world.state.provision_endpoint(spec, 0).await.unwrap_err();
    assert!(refused.contains("use *"), "{refused}");
    assert!(world.state.inputs.lock().unwrap().endpoints.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn kerberos_ticket_is_checked_only_for_the_domain_owner_with_the_keytab() {
    use everydesk_kerberos::testing::{HOST, KeytabEntry, REALM, SESSION_KEY, TicketSpec, keytab};

    let Some(world) = world().await else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    allow(&world, &[]);
    let uid = nix::unistd::getuid().as_raw();
    let me = nix::unistd::User::from_uid(nix::unistd::getuid())
        .unwrap()
        .unwrap()
        .name;
    let client = world.bus.connect(None).await;
    let agent = Agent1Proxy::new(&client).await.unwrap();
    let now = time::OffsetDateTime::now_utc();
    let ticket = |client: &str| {
        TicketSpec {
            client,
            ..TicketSpec::valid(now)
        }
        .token(now)
    };
    let principals = vec![format!("TERMSRV/{HOST}@{REALM} (kvno 2, etype 18)")];
    // Quem roda o teste passa a ser conta de domínio: fora do passwd.
    let local = std::fs::read(&world.state.passwd).unwrap();
    std::fs::write(&world.state.passwd, "outra:x:4242:4242::/:/bin/sh\n").unwrap();

    // Sem a keytab, o servidor próprio não aceita a conta de domínio, e diz o que falta.
    let spec = everydesk_endpoint(uid, true)
        .iter()
        .next()
        .cloned()
        .unwrap();
    let refused = world
        .state
        .provision_endpoint(spec.clone(), 0)
        .await
        .unwrap_err();
    assert!(refused.contains("termsrv-keytab"), "{refused}");
    world.state.inputs.lock().unwrap().endpoints = everydesk_endpoint(uid, true);
    assert!(agent.kerberos_verify(&ticket(&me)).await.is_err());

    // A keytab entra só com a ação do polkit; volta só o nome dos principais.
    let bytes = keytab(&[KeytabEntry::service()]);
    assert!(agent.set_termsrv_keytab(&bytes).await.is_err());
    assert!(agent.termsrv_keytab_status().await.is_err());
    allow(
        &world,
        &[
            crate::dbus::actions::KERBEROS,
            crate::dbus::actions::READ_STATE,
        ],
    );
    assert!(agent.set_termsrv_keytab(&[0x05, 0x02]).await.is_err());
    assert_eq!(agent.set_termsrv_keytab(&bytes).await.unwrap(), principals);
    // A mesma keytab de novo, como na sincronização, não é mudança.
    agent.set_termsrv_keytab(&bytes).await.unwrap();
    assert_eq!(
        agent.termsrv_keytab_status().await.unwrap(),
        (true, false, principals.clone())
    );
    let refused = world.state.provision_endpoint(spec, 0).await.unwrap_err();
    assert!(!refused.contains("conta de domínio"), "{refused}");
    allow(&world, &[]);

    // O ticket do titular volta decifrado, com a chave da sessão; a chave do serviço fica no agente.
    let part = agent.kerberos_verify(&ticket(&me)).await.unwrap();
    assert!(part.windows(SESSION_KEY.len()).any(|w| w == SESSION_KEY));
    // Outra conta, outra chave e token grande demais são recusados.
    let other = if me == "maria" { "joana" } else { "maria" };
    assert!(matches!(
        agent.kerberos_verify(&ticket(other)).await,
        Err(fdo::Error::AuthFailed(_))
    ));
    let forged = TicketSpec {
        client: &me,
        service_key: &[0x55; 32],
        ..TicketSpec::valid(now)
    };
    assert!(matches!(
        agent.kerberos_verify(&forged.token(now)).await,
        Err(fdo::Error::AuthFailed(_))
    ));
    assert!(matches!(
        agent.kerberos_verify(&vec![0; 64 * 1024 + 1]).await,
        Err(fdo::Error::InvalidArgs(_))
    ));

    // Endpoint desabilitado ou conta local: não há conferência.
    world.state.inputs.lock().unwrap().endpoints = everydesk_endpoint(uid, false);
    assert!(matches!(
        agent.kerberos_verify(&ticket(&me)).await,
        Err(fdo::Error::Failed(_))
    ));
    world.state.inputs.lock().unwrap().endpoints = everydesk_endpoint(uid, true);
    // Sem ler a lista de contas, não dá para saber se a conta é local: falha, sem abrir o ticket.
    std::fs::remove_file(&world.state.passwd).unwrap();
    assert!(matches!(
        agent.kerberos_verify(&ticket(&me)).await,
        Err(fdo::Error::Failed(_))
    ));
    std::fs::write(&world.state.passwd, &local).unwrap();
    assert!(matches!(
        agent.kerberos_verify(&ticket(&me)).await,
        Err(fdo::Error::Failed(_))
    ));

    // A remoção também pede a ação do polkit.
    assert!(agent.remove_termsrv_keytab().await.is_err());
    allow(
        &world,
        &[
            crate::dbus::actions::KERBEROS,
            crate::dbus::actions::READ_STATE,
        ],
    );
    assert!(agent.remove_termsrv_keytab().await.unwrap());
    assert!(!agent.remove_termsrv_keytab().await.unwrap());
    assert_eq!(
        agent.termsrv_keytab_status().await.unwrap(),
        (false, false, vec![])
    );
    let names = audit_names(&world);
    let count = |name: &str| names.iter().filter(|n| *n == name).count();
    assert_eq!(count("termsrv_keytab_installed"), 1);
    assert_eq!(count("termsrv_keytab_removed"), 1);
}

/// O lado do servidor próprio no barramento, como o `everydesk-rdpd` o usa.
#[zbus::proxy(
    interface = "org.everydesk.Agent1",
    default_service = "org.everydesk.Agent1",
    default_path = "/org/everydesk/Agent1"
)]
trait OwnServer {
    fn rdpd_event(&self, kind: &str, remote: &str) -> zbus::Result<()>;

    #[zbus(signal)]
    fn rdpd_terminate(&self, remote: &str, reason: &str) -> zbus::Result<()>;

    #[zbus(signal)]
    fn rdpd_handoff(&self, remote: &str) -> zbus::Result<()>;
}

#[tokio::test(flavor = "multi_thread")]
async fn own_server_talks_to_the_agent_only_with_an_enabled_endpoint() {
    use everydesk_core::backend::SessionBackend as _;
    use everydesk_core::fsm::{TerminateReason, TransportId};

    let Some(world) = world().await else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    let uid = nix::unistd::getuid().as_raw();
    let server_conn = world.bus.connect(None).await;
    let server = OwnServerProxy::new(&server_conn).await.unwrap();
    let mut terminations = server.receive_rdpd_terminate().await.unwrap();
    let mut handoffs = server.receive_rdpd_handoff().await.unwrap();
    let other_conn = world.bus.connect(None).await;
    let other = OwnServerProxy::new(&other_conn).await.unwrap();
    let mut eavesdropped = other.receive_rdpd_terminate().await.unwrap();
    let mut other_handoffs = other.receive_rdpd_handoff().await.unwrap();

    assert!(
        server.rdpd_event("listening", "").await.is_err(),
        "sem endpoint habilitado o agente não aceita evento"
    );
    world.state.inputs.lock().unwrap().endpoints = everydesk_endpoint(uid, true);
    assert!(server.rdpd_event("hijack", "").await.is_err());
    assert!(
        server
            .rdpd_event("authenticated", "10.0.0.2:50000")
            .await
            .is_err(),
        "conexão que o /proc não mostra não vira sessão"
    );
    server.rdpd_event("listening", "").await.unwrap();

    world
        .state
        .rdpd
        .terminate_remote(
            Some(&TransportId("tcp:3390:10.0.0.2:50000".into())),
            TerminateReason::Reclaim,
        )
        .await
        .unwrap();
    let signal = tokio::time::timeout(Duration::from_secs(5), terminations.next())
        .await
        .unwrap()
        .unwrap();
    let args = signal.args().unwrap();
    assert_eq!((args.remote, args.reason), ("10.0.0.2:50000", "reclaim"));
    assert!(
        tokio::time::timeout(Duration::from_millis(300), eavesdropped.next())
            .await
            .is_err(),
        "pedido de queda é unicast ao servidor que relatou"
    );

    // A ordem de tirar a sessão da tela física também vai só ao servidor que relatou.
    world
        .state
        .rdpd
        .engage_curtain(&TransportId("tcp:3390:10.0.0.2:50000".into()))
        .await
        .unwrap();
    let signal = tokio::time::timeout(Duration::from_secs(5), handoffs.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(signal.args().unwrap().remote, "10.0.0.2:50000");
    assert!(
        tokio::time::timeout(Duration::from_millis(300), other_handoffs.next())
            .await
            .is_err(),
        "ordem de cortina é unicast ao servidor que relatou"
    );
}

/// Configuração de antes da regra de instância única, como a vista numa VM: o compartilhado e depois o
/// privado do mesmo titular no KRdp, que tem um `krdpserverrc` por conta. Só o último escuta; o login não reaplica o outro (o que
/// trocaria a porta), e o diagnóstico mostra o encoberto.
#[tokio::test(flavor = "multi_thread")]
async fn endpoints_sharing_the_krdp_config_apply_only_the_last() {
    use everydesk_core::endpoint::{BindAddress, EndpointSpec};
    use everydesk_core::mode::{BackendId, SessionMode};
    use everydesk_core::reason::ReasonCode;

    let Some(world) = world().await else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    let uid = nix::unistd::getuid().as_raw();
    let spec = |id: &str, port, mode| EndpointSpec {
        id: id.into(),
        bind: BindAddress::Any,
        port,
        backend: BackendId::Krdp,
        mode,
        extra_modes: Vec::new(),
        owner_uid: Some(uid),
        explicit_opt_in: true,
        enabled: true,
        system_login: false,
    };
    let legacy = [
        spec("compartilhado", 3388, SessionMode::SharedAssistance),
        spec("privado", 3389, SessionMode::PrivateExisting),
    ];
    {
        let mut inputs = world.state.inputs.lock().unwrap();
        inputs.endpoints =
            serde_json::from_value(serde_json::json!({ "endpoint": legacy })).unwrap();
        inputs
            .capabilities
            .backends
            .push(everydesk_core::capability::BackendCapabilities {
                backend: BackendId::Krdp,
                version: Some("6.8.3".into()),
                matrix_entry: None,
                curtain_mechanism: None,
                modes: [SessionMode::SharedAssistance, SessionMode::PrivateExisting]
                    .into_iter()
                    .map(|mode| {
                        (
                            mode,
                            everydesk_core::capability::CapabilityStatus::Supported,
                        )
                    })
                    .collect(),
                features: Default::default(),
                transport_nla: Some(true),
            });
    }

    let session_conn = world.bus.connect(None).await;
    let session_agent = Agent1Proxy::new(&session_conn).await.unwrap();
    let mut commands = session_agent.receive_backend_command().await.unwrap();
    session_agent.register_session_agent("2").await.unwrap();
    // O agente de sessão responde a tudo; cada passo confere o que chegou a ele.
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Some(signal) = commands.next().await {
            let args = signal.args().unwrap();
            let line = match serde_json::from_str::<KrdpCommand>(&args.command_json) {
                Ok(KrdpCommand::Provision { port, .. }) => format!("provision {port}"),
                Ok(KrdpCommand::Start) => "start".to_owned(),
                Ok(KrdpCommand::Stop) => "stop".to_owned(),
                Ok(other) => format!("{other:?}"),
                Err(_) => "rdpd".to_owned(),
            };
            log.lock().unwrap().push(line);
            session_agent
                .report_backend_result(args.request_id, true, &"ab".repeat(32))
                .await
                .unwrap();
        }
    });
    let take = || std::mem::take(&mut *seen.lock().unwrap());
    let shadowed = |diagnosis: crate::state::Diagnosis| {
        diagnosis
            .remediation
            .into_iter()
            .filter(|r| r.code == ReasonCode::PortServerShared)
            .map(|r| r.detail)
            .collect::<Vec<_>>()
    };

    // A limpeza do servidor próprio vem depois dos endpoints do KRdp.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !seen.lock().unwrap().contains(&"rdpd".to_owned()) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("comandos do login");
    assert_eq!(take(), ["provision 3389", "start", "rdpd"]);
    assert_eq!(
        shadowed(world.state.diagnose().await),
        [Some(
            "endpoint compartilhado (porta 3388) fora do ar: o servidor escuta na porta 3389 de 'privado'"
                .to_owned()
        )]
    );

    // Desabilitar o encoberto para o servidor, que volta na hora com o outro.
    world
        .state
        .set_endpoint_enabled("compartilhado", false, uid)
        .await
        .unwrap();
    assert_eq!(take(), ["stop", "provision 3389", "start"]);
    let refused = world
        .state
        .set_endpoint_enabled("compartilhado", true, uid)
        .await
        .unwrap_err();
    assert_eq!(
        refused,
        "o KRdp atende um endpoint por conta; já existe o endpoint 'privado' (ED-PORT-006)"
    );
    assert!(take().is_empty());

    // Removido o outro, o que sobra entra com a própria porta, não com a que ficou no servidor.
    world.state.remove_endpoint("privado", uid).await.unwrap();
    assert_eq!(take(), ["stop"]);
    world
        .state
        .set_endpoint_enabled("compartilhado", true, uid)
        .await
        .unwrap();
    assert_eq!(take(), ["provision 3388", "start"]);
    assert!(shadowed(world.state.diagnose().await).is_empty());
}

/// Privado e compartilhado da mesma conta no servidor próprio (T-198): a unit escuta nas portas dos dois,
/// e reaplicar, habilitar, desabilitar ou remover um não tira o outro do ar.
#[tokio::test(flavor = "multi_thread")]
async fn own_server_serves_every_endpoint_of_the_account() {
    use everydesk_core::capability::{BackendCapabilities, CapabilityStatus};
    use everydesk_core::endpoint::{BindAddress, EndpointSpec};
    use everydesk_core::mode::{BackendId, SessionMode};

    let Some(world) = world().await else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    let uid = nix::unistd::getuid().as_raw();
    let root = world._tmp.path();
    // O privado exige display manager que troca o seat.
    let dm = root.join("etc/systemd/system/display-manager.service");
    std::fs::create_dir_all(dm.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("/usr/lib/systemd/system/plasmalogin.service", dm).unwrap();
    let spec = |id: &str, port, mode| EndpointSpec {
        id: id.into(),
        bind: BindAddress::Any,
        port,
        backend: BackendId::Everydesk,
        mode,
        extra_modes: Vec::new(),
        owner_uid: Some(uid),
        explicit_opt_in: true,
        enabled: true,
        system_login: false,
    };
    let modes = [SessionMode::SharedAssistance, SessionMode::PrivateExisting];
    {
        let mut inputs = world.state.inputs.lock().unwrap();
        inputs.endpoints = serde_json::from_value(serde_json::json!({ "endpoint": [
            spec("compartilhado", 3388, modes[0]),
            spec("privado", 3389, modes[1]),
        ] }))
        .unwrap();
        inputs.capabilities.backends.push(BackendCapabilities {
            backend: BackendId::Everydesk,
            version: Some(env!("CARGO_PKG_VERSION").into()),
            matrix_entry: None,
            curtain_mechanism: None,
            modes: modes
                .into_iter()
                .map(|mode| (mode, CapabilityStatus::Supported))
                .collect(),
            features: Default::default(),
            transport_nla: Some(true),
        });
    }

    let session_conn = world.bus.connect(None).await;
    let session_agent = Agent1Proxy::new(&session_conn).await.unwrap();
    let mut commands = session_agent.receive_backend_command().await.unwrap();
    session_agent.register_session_agent("2").await.unwrap();
    // O agente de sessão responde a tudo; cada passo confere as portas que chegaram a ele.
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Some(signal) = commands.next().await {
            let args = signal.args().unwrap();
            let line = match serde_json::from_str::<RdpdCommand>(&args.command_json) {
                Ok(RdpdCommand::RdpdProvision { port, others, .. }) => {
                    let mut ports: Vec<u16> = others.iter().map(|l| l.port).collect();
                    ports.push(port);
                    ports.sort_unstable();
                    format!("provision {ports:?}")
                }
                Ok(other) => format!("{other:?}"),
                Err(_) => "krdp".to_owned(),
            };
            log.lock().unwrap().push(line);
            session_agent
                .report_backend_result(args.request_id, true, &"ab".repeat(32))
                .await
                .unwrap();
        }
    });
    let take = || std::mem::take(&mut *seen.lock().unwrap());
    let both = "provision [3388, 3389]";

    // No login, e no agentd reiniciado com a unit no ar, cada provisionamento já leva as duas portas: o
    // arquivo de ambiente não muda e ninguém cai.
    tokio::time::timeout(Duration::from_secs(10), async {
        while seen.lock().unwrap().len() < 6 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("comandos do login");
    assert_eq!(take(), [both, both, "RdpdStart", both, both, "RdpdStart"]);
    let mut ports = world.state.rdpd_ports(uid);
    ports.sort_unstable();
    assert_eq!(ports, [3388, 3389]);

    // A conexão do privado chega pela segunda porta, e o agente a encontra lá.
    let hex = |ip: [u8; 4], port: u16| format!("{:08X}:{port:04X}", u32::from_le_bytes(ip));
    std::fs::create_dir_all(root.join("proc/net")).unwrap();
    std::fs::write(
        root.join("proc/net/tcp"),
        format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: {} {} 01 00000000:00000000 00:00000000 00000000 {uid:>5}        0 4242 1\n",
            hex([10, 0, 0, 1], 3389),
            hex([10, 0, 0, 2], 50000),
        ),
    )
    .unwrap();
    let server_conn = world.bus.connect(None).await;
    let server = OwnServerProxy::new(&server_conn).await.unwrap();
    server
        .rdpd_event("connected", "10.0.0.2:50000")
        .await
        .unwrap();

    // Desabilitar um não para a unit: ela volta só na porta do outro.
    world
        .state
        .set_endpoint_enabled("compartilhado", false, uid)
        .await
        .unwrap();
    assert_eq!(take(), ["provision [3389]"]);
    assert_eq!(world.state.rdpd_ports(uid), [3389]);
    // Habilitar de novo não é recusado: o servidor próprio atende os dois.
    world
        .state
        .set_endpoint_enabled("compartilhado", true, uid)
        .await
        .unwrap();
    assert_eq!(take(), [both, "RdpdStart"]);
    // Removido o privado, o compartilhado continua, com a configuração dele no $HOME.
    world.state.remove_endpoint("privado", uid).await.unwrap();
    assert_eq!(take(), ["provision [3388]"]);
    world
        .state
        .set_endpoint_enabled("compartilhado", false, uid)
        .await
        .unwrap();
    assert_eq!(take(), ["RdpdStop"]);
}

type Routes = Arc<Mutex<HashMap<String, Vec<u8>>>>;

// Canal da matriz em loopback: serve o que estiver publicado no caminho pedido.
async fn serve_routes(routes: Routes) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let routes = routes.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let request = String::from_utf8_lossy(&buf).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("/");
                let found = routes.lock().unwrap().get(path).cloned();
                let (status, body) = found.map_or((404, Vec::new()), |b| (200, b));
                let head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&body).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

fn publish_matrix(routes: &Routes, pair: &minisign::KeyPair, matrix: &str, serial: u64) {
    let signature = minisign::sign(
        Some(&pair.pk),
        &pair.sk,
        matrix.as_bytes(),
        Some(&format!("serial={serial}")),
        None,
    )
    .unwrap()
    .into_string();
    let mut routes = routes.lock().unwrap();
    routes.insert("/canal/matrix.toml".into(), matrix.as_bytes().to_vec());
    routes.insert("/canal/matrix.toml.minisig".into(), signature.into_bytes());
}

#[tokio::test(flavor = "multi_thread")]
async fn matrix_changed_over_dbus_is_enforced_before_the_reply() {
    use everydesk_core::endpoint::{BindAddress, EndpointSpec};
    use everydesk_core::mode::{BackendId, SessionMode};

    let routes: Routes = Arc::default();
    let base = serve_routes(routes.clone()).await;
    let pair = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let public = pair.pk.to_box().unwrap().into_string();
    let Some(world) = world_with(
        |config, tmp| {
            let keys = tmp.join("keys");
            std::fs::create_dir_all(&keys).unwrap();
            std::fs::write(keys.join("lab.pub"), &public).unwrap();
            config.trusted_keys_dir = keys;
            config.matrix_path = tmp.join("sem-matriz-do-pacote.toml");
            config.matrix_channel_url = Some(format!("{base}/canal/"));
        },
        None,
    )
    .await
    else {
        eprintln!("dbus-daemon indisponível; teste de integração pulado");
        return;
    };
    let uid = nix::unistd::getuid().as_raw();
    // O privado do KRdp 6.8 exige display manager que troca o seat.
    let dm = world
        ._tmp
        .path()
        .join("etc/systemd/system/display-manager.service");
    std::fs::create_dir_all(dm.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("/usr/lib/systemd/system/sddm.service", dm).unwrap();
    let private = || {
        world
            .state
            .capabilities()
            .status(BackendId::Krdp, SessionMode::PrivateExisting)
    };
    let applied = || world.state.matrix.read().unwrap().entries.len();
    let enabled = || {
        let inputs = world.state.inputs.lock().unwrap();
        inputs.endpoints.get("privado").map(|e| e.enabled)
    };
    let open_endpoint = || {
        let spec = EndpointSpec {
            id: "privado".into(),
            bind: BindAddress::Any,
            port: 3389,
            backend: BackendId::Krdp,
            mode: SessionMode::PrivateExisting,
            extra_modes: Vec::new(),
            owner_uid: Some(uid),
            explicit_opt_in: true,
            enabled: true,
            system_login: false,
        };
        world.state.inputs.lock().unwrap().endpoints =
            serde_json::from_value(serde_json::json!({ "endpoint": [spec] })).unwrap();
    };
    world.state.reprobe().await;
    assert!(private().is_supported());
    open_endpoint();
    let fingerprint = world.state.report.lock().unwrap().fingerprint.clone();
    // Mesma distro do host e KRdp da sonda: a entrada casa e reprova o privado.
    let restrictive = format!(
        "schema_version = 1\n\n[[entry]]\nid = \"restricao\"\n\
         distro = {{ id = \"{}\", version = \"{}\" }}\n\
         backend = {{ id = \"krdp\", version = \">=6.8\" }}\n\n\
         [entry.results]\nPRIVATE_EXISTING = \"UNSUPPORTED\"\n",
        fingerprint.distro_id, fingerprint.distro_version
    );
    let client = world.bus.connect(None).await;
    let agent = Agent1Proxy::new(&client).await.unwrap();
    allow(&world, &[crate::dbus::actions::MATRIX_UPDATE]);

    publish_matrix(&routes, &pair, &restrictive, 1);
    agent.update_matrix().await.unwrap();
    assert_eq!(applied(), 1);
    assert!(!private().is_available());
    assert_eq!(enabled(), Some(false));

    publish_matrix(&routes, &pair, "schema_version = 1\n", 2);
    agent.update_matrix().await.unwrap();
    assert_eq!(applied(), 0);
    assert!(private().is_supported());

    // O rollback volta à série 1, que reprova de novo o privado reaberto.
    open_endpoint();
    agent.rollback_matrix().await.unwrap();
    assert_eq!(applied(), 1);
    assert!(!private().is_available());
    assert_eq!(enabled(), Some(false));
}
