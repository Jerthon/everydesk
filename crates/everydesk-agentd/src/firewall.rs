//! Liberações de firewall gerenciadas pelo agente.
//!
//! Só regras de runtime do firewalld: reload ou reboot sem o agente fecham tudo (fail-closed), e cada
//! liberação dinâmica leva timeout próprio, então expira mesmo que o agente morra. O agente nunca abre a
//! porta para a zona inteira; abre só para origens (redes do acesso não assistido ou IP do `dynamic_grant`)
//! e rejeita o resto. As duas regras têm prioridade negativa, que o firewalld avalia antes das portas e
//! serviços da zona: a restrição vale até na FedoraWorkstation, que abre 1025-65535 para todos.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;

use async_trait::async_trait;
use everydesk_core::endpoint::{BindAddress, EndpointSet, EndpointSpec};
use everydesk_core::mode::SessionMode;
use everydesk_core::unattended::{
    IpNet, MinuteOfDay, SourceGrant, UnattendedConfig, Weekday, canonical, default_source_networks,
};
use everydesk_probe::firewall::{FirewallDProxy, FirewallZoneProxy, error_code};
use everydesk_probe::net::InterfaceAddr;
use serde::{Deserialize, Serialize};

/// Zonas de redes não confiáveis. As faixas privadas padrão não entram nelas porque Wi-Fi público
/// também usa endereço privado; redes configuradas explicitamente e grants do CP entram.
const UNTRUSTED_ZONES: &[&str] = &["public", "external", "dmz", "block", "drop"];
/// Menor valor roda primeiro: a liberação por origem precisa vir antes do bloqueio da porta.
const ALLOW_PRIORITY: i16 = -20;
const GUARD_PRIORITY: i16 = -10;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RuleKey {
    pub zone: String,
    pub rule: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredRule {
    pub key: RuleKey,
    /// Unix; `None` para regra de rede, que vale enquanto a configuração valer.
    pub expires_unix: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoneView {
    pub default_zone: String,
    pub active_zones: BTreeSet<String>,
    pub zone_of_interface: BTreeMap<String, String>,
}

/// Estado do agente que define as liberações; o firewalld só entra como visão de zonas.
pub struct Desired<'a> {
    pub endpoints: &'a EndpointSet,
    pub unattended: &'a UnattendedConfig,
    pub grants: &'a [SourceGrant],
    pub interfaces: &'a [InterfaceAddr],
    pub weekday: Weekday,
    pub minute: MinuteOfDay,
    pub now_unix: i64,
}

pub struct PlanInput<'a> {
    pub endpoints: &'a EndpointSet,
    pub unattended: &'a UnattendedConfig,
    pub grants: &'a [SourceGrant],
    pub interfaces: &'a [InterfaceAddr],
    pub zones: &'a ZoneView,
    pub weekday: Weekday,
    pub minute: MinuteOfDay,
    pub now_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guard {
    pub endpoint: String,
    pub port: u16,
    pub key: RuleKey,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub rules: Vec<DesiredRule>,
    /// Bloqueio de cada endpoint por zona: se ele não entrar e a zona abrir a porta para todos, a restrição
    /// de origem não vale nada (ED-PORT-004).
    pub guards: Vec<Guard>,
    pub notes: Vec<String>,
}

/// Regra rica do firewalld; `None` quando origem e destino são de famílias diferentes e nunca casariam.
pub fn rich_rule(source: &IpNet, dest: Option<IpAddr>, port: u16) -> Option<String> {
    let family = match source {
        IpNet::V4(_) => "ipv4",
        IpNet::V6(_) => "ipv6",
    };
    let dest_part = match dest.map(canonical) {
        Some(IpAddr::V4(d)) if family == "ipv4" => format!(" destination address=\"{d}\""),
        Some(IpAddr::V6(d)) if family == "ipv6" => format!(" destination address=\"{d}\""),
        Some(_) => return None,
        None => String::new(),
    };
    Some(format!(
        "rule priority=\"{ALLOW_PRIORITY}\" family=\"{family}\" source address=\"{}\"{dest_part} port port=\"{port}\" protocol=\"tcp\" accept",
        source.trunc()
    ))
}

/// Rejeita (em vez de descartar) para o cliente fora das origens falhar na hora, sem esperar timeout.
/// Sem destino, a regra não tem família e vale para IPv4 e IPv6.
pub fn guard_rule(dest: Option<IpAddr>, port: u16) -> String {
    let dest_part = match dest.map(canonical) {
        Some(IpAddr::V4(d)) => format!(" family=\"ipv4\" destination address=\"{d}\""),
        Some(IpAddr::V6(d)) => format!(" family=\"ipv6\" destination address=\"{d}\""),
        None => String::new(),
    };
    format!(
        "rule priority=\"{GUARD_PRIORITY}\"{dest_part} port port=\"{port}\" protocol=\"tcp\" reject"
    )
}

fn zones_for(ep: &EndpointSpec, input: &PlanInput<'_>) -> (BTreeSet<String>, Option<IpAddr>) {
    match ep.bind {
        BindAddress::Any => {
            let mut zones = input.zones.active_zones.clone();
            if !input.zones.default_zone.is_empty() {
                zones.insert(input.zones.default_zone.clone());
            }
            (zones, None)
        }
        BindAddress::Ip(ip) => {
            let zones = input
                .interfaces
                .iter()
                .filter(|i| canonical(i.addr) == canonical(ip))
                .filter_map(|i| {
                    input
                        .zones
                        .zone_of_interface
                        .get(&i.interface)
                        .cloned()
                        .or_else(|| {
                            (!input.zones.default_zone.is_empty())
                                .then(|| input.zones.default_zone.clone())
                        })
                })
                .collect();
            (zones, Some(ip))
        }
    }
}

fn host_net(ip: IpAddr) -> IpNet {
    match canonical(ip) {
        IpAddr::V4(v4) => IpNet::V4(v4.into()),
        IpAddr::V6(v6) => IpNet::V6(v6.into()),
    }
}

/// Modos que entram numa sessão existente: o broker exige acesso não assistido habilitado, então o
/// firewall também. Login remoto e headless autenticam no greeter (PAM) e não passam pelo broker: para
/// eles o firewall é o ponto de aplicação das redes de origem.
fn attaches_to_existing_session(mode: SessionMode) -> bool {
    matches!(
        mode,
        SessionMode::PrivateExisting | SessionMode::SharedAssistance | SessionMode::Auto
    )
}

/// Plano puro: o que deve existir no firewall agora. Acesso não assistido desligado ou fora da janela
/// não abre endpoint de sessão existente, porque o broker negaria a conexão de qualquer jeito.
pub fn plan(input: &PlanInput<'_>) -> Plan {
    let mut out = Plan::default();
    let cfg = input.unattended;
    let unattended_on = cfg.enabled && cfg.acknowledgement.is_some();
    // Janelas só valem com o acesso não assistido ligado: é onde foram configuradas e aceitas.
    let window_open = !unattended_on
        || cfg.time_windows.is_empty()
        || cfg
            .time_windows
            .iter()
            .any(|w| w.contains(input.weekday, input.minute));
    if !window_open {
        out.notes
            .push("fora da janela de horário do acesso não assistido: nenhuma liberação".into());
    }
    let explicit = !cfg.source_networks.is_empty();
    let networks = if explicit {
        cfg.source_networks.clone()
    } else {
        default_source_networks()
    };
    let mut seen = BTreeSet::new();
    let mut push = |out: &mut Plan, key: RuleKey, expires_unix: Option<i64>| {
        if seen.insert(key.clone()) {
            out.rules.push(DesiredRule { key, expires_unix });
        }
    };
    for ep in input.endpoints.iter().filter(|e| e.enabled) {
        let (zones, dest) = zones_for(ep, input);
        if zones.is_empty() {
            out.notes.push(format!(
                "endpoint {}: endereço de escuta sem interface ativa; nada liberado",
                ep.id
            ));
            continue;
        }
        // O bloqueio vale enquanto o endpoint existir: sem liberação, a porta fica fechada para todos.
        for zone in &zones {
            let key = RuleKey {
                zone: zone.clone(),
                rule: guard_rule(dest, ep.port),
            };
            out.guards.push(Guard {
                endpoint: ep.id.clone(),
                port: ep.port,
                key: key.clone(),
            });
            push(&mut out, key, None);
        }
        if !window_open || (ep.modes().any(attaches_to_existing_session) && !unattended_on) {
            continue;
        }
        for zone in &zones {
            let untrusted = UNTRUSTED_ZONES.contains(&zone.as_str());
            if untrusted && !explicit {
                out.notes.push(format!(
                    "endpoint {}: zona '{zone}' não confiável; redes padrão não são liberadas nela (configure redes de origem)",
                    ep.id
                ));
            } else {
                for net in &networks {
                    if let Some(rule) = rich_rule(net, dest, ep.port) {
                        push(
                            &mut out,
                            RuleKey {
                                zone: zone.clone(),
                                rule,
                            },
                            None,
                        );
                    }
                }
            }
            for grant in input
                .grants
                .iter()
                .filter(|g| g.port == ep.port && g.valid_until_unix > input.now_unix)
            {
                if let Some(rule) = rich_rule(&host_net(grant.source), dest, ep.port) {
                    push(
                        &mut out,
                        RuleKey {
                            zone: zone.clone(),
                            rule,
                        },
                        Some(grant.valid_until_unix),
                    );
                }
            }
        }
    }
    out
}

#[async_trait]
pub trait FirewallBackend: Send + Sync {
    async fn zone_view(&self) -> Result<ZoneView, String>;
    /// Idempotente: regra já presente conta como sucesso.
    async fn add(&self, key: &RuleKey, timeout_secs: u32) -> Result<(), String>;
    /// Idempotente: regra ausente (expirada ou levada por um reload) conta como sucesso.
    async fn remove(&self, key: &RuleKey) -> Result<(), String>;
    async fn open_zone_wide(&self, zone: &str, port: u16) -> Result<bool, String>;
}

pub struct Firewalld {
    conn: zbus::Connection,
}

impl Firewalld {
    pub fn new(conn: zbus::Connection) -> Self {
        Self { conn }
    }

    async fn zone(&self) -> Result<FirewallZoneProxy<'_>, String> {
        FirewallZoneProxy::new(&self.conn)
            .await
            .map_err(|e| e.to_string())
    }
}

#[async_trait]
impl FirewallBackend for Firewalld {
    async fn zone_view(&self) -> Result<ZoneView, String> {
        let zone = self.zone().await?;
        let active = zone.get_active_zones().await.map_err(|e| e.to_string())?;
        let default_zone = FirewallDProxy::new(&self.conn)
            .await
            .map_err(|e| e.to_string())?
            .get_default_zone()
            .await
            .map_err(|e| e.to_string())?;
        let mut view = ZoneView {
            default_zone,
            ..ZoneView::default()
        };
        for (name, settings) in active {
            for iface in settings.get("interfaces").into_iter().flatten() {
                view.zone_of_interface.insert(iface.clone(), name.clone());
            }
            view.active_zones.insert(name);
        }
        Ok(view)
    }

    async fn add(&self, key: &RuleKey, timeout_secs: u32) -> Result<(), String> {
        let timeout = i32::try_from(timeout_secs).unwrap_or(i32::MAX);
        match self
            .zone()
            .await?
            .add_rich_rule(&key.zone, &key.rule, timeout)
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if error_code(&e) == Some("ALREADY_ENABLED") => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn remove(&self, key: &RuleKey) -> Result<(), String> {
        match self
            .zone()
            .await?
            .remove_rich_rule(&key.zone, &key.rule)
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if matches!(error_code(&e), Some("NOT_ENABLED" | "INVALID_ZONE")) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn open_zone_wide(&self, zone: &str, port: u16) -> Result<bool, String> {
        let proxy = self.zone().await?;
        let by_port = proxy
            .query_port(zone, &port.to_string(), "tcp")
            .await
            .map_err(|e| e.to_string())?;
        let by_service = port == 3389
            && proxy
                .query_service(zone, "rdp")
                .await
                .map_err(|e| e.to_string())?;
        Ok(by_port || by_service)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallStatus {
    pub managed: bool,
    pub error: Option<String>,
    pub rules: usize,
    /// ED-PORT-004: a zona abre a porta para todos e a restrição de origem não tem efeito.
    pub conflicts: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Ledger {
    #[serde(default)]
    rule: Vec<LedgerEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct LedgerEntry {
    zone: String,
    rule: String,
    expires_unix: Option<i64>,
}

struct ManagerState {
    /// Regras que o agente criou; só elas são removidas, nunca regras do administrador.
    ledger: BTreeMap<RuleKey, Option<i64>>,
    status: FirewallStatus,
}

pub struct FirewallManager {
    backend: Box<dyn FirewallBackend>,
    ledger_path: PathBuf,
    state: tokio::sync::Mutex<ManagerState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Changes {
    pub added: usize,
    pub removed: usize,
}

impl FirewallManager {
    pub fn new(backend: Box<dyn FirewallBackend>, ledger_path: PathBuf) -> Self {
        let ledger = std::fs::read_to_string(&ledger_path)
            .ok()
            .and_then(|t| toml::from_str::<Ledger>(&t).ok())
            .unwrap_or_default()
            .rule
            .into_iter()
            .map(|e| {
                (
                    RuleKey {
                        zone: e.zone,
                        rule: e.rule,
                    },
                    e.expires_unix,
                )
            })
            .collect();
        Self {
            backend,
            ledger_path,
            state: tokio::sync::Mutex::new(ManagerState {
                ledger,
                status: FirewallStatus::default(),
            }),
        }
    }

    pub async fn status(&self) -> FirewallStatus {
        self.state.lock().await.status.clone()
    }

    /// `full` reaplica tudo (início, reload ou reinício do firewalld, que levam as regras de runtime);
    /// sem `full`, só aplica a diferença em relação ao que o agente já criou.
    pub async fn reconcile(&self, d: &Desired<'_>, full: bool) -> Changes {
        let now_unix = d.now_unix;
        let mut st = self.state.lock().await;
        let view = match self.backend.zone_view().await {
            Ok(v) => v,
            Err(e) => {
                st.status = FirewallStatus {
                    managed: false,
                    error: Some(format!("firewalld indisponível: {e}")),
                    rules: st.ledger.len(),
                    ..FirewallStatus::default()
                };
                return Changes::default();
            }
        };
        let plan = plan(&PlanInput {
            endpoints: d.endpoints,
            unattended: d.unattended,
            grants: d.grants,
            interfaces: d.interfaces,
            zones: &view,
            weekday: d.weekday,
            minute: d.minute,
            now_unix,
        });
        let desired: BTreeMap<RuleKey, Option<i64>> = plan
            .rules
            .iter()
            .map(|r| (r.key.clone(), r.expires_unix))
            .collect();
        let mut changes = Changes::default();
        let mut errors = Vec::new();
        // Remover antes de adicionar: renovar um grant exige tirar a regra antiga, porque o firewalld
        // não estende o timeout de regra já presente.
        let stale: Vec<RuleKey> = st
            .ledger
            .iter()
            .filter(|(k, exp)| desired.get(*k) != Some(*exp))
            .map(|(k, _)| k.clone())
            .collect();
        for key in stale {
            match self.backend.remove(&key).await {
                Ok(()) => {
                    st.ledger.remove(&key);
                    changes.removed += 1;
                }
                Err(e) => errors.push(e),
            }
        }
        for (key, expires) in &desired {
            if !full && st.ledger.contains_key(key) {
                continue;
            }
            let timeout = match expires {
                Some(until) => match u32::try_from(until - now_unix) {
                    Ok(secs) if secs > 0 => secs,
                    _ => continue,
                },
                None => 0,
            };
            match self.backend.add(key, timeout).await {
                Ok(()) => {
                    if st.ledger.insert(key.clone(), *expires).is_none() {
                        changes.added += 1;
                    }
                }
                Err(e) => errors.push(e),
            }
        }
        // Com o bloqueio no lugar, zona que abre a porta para todos não importa: ele roda antes dela.
        let mut conflicts = Vec::new();
        for guard in plan
            .guards
            .iter()
            .filter(|g| !st.ledger.contains_key(&g.key))
        {
            if self
                .backend
                .open_zone_wide(&guard.key.zone, guard.port)
                .await
                .unwrap_or(false)
            {
                conflicts.push(format!(
                    "endpoint {}: porta {} aberta para toda a zona '{}' e o bloqueio do agente não entrou; a restrição de origem não tem efeito",
                    guard.endpoint, guard.port, guard.key.zone
                ));
            }
        }
        if changes != Changes::default()
            && let Err(e) = self.persist(&st.ledger)
        {
            errors.push(format!("ledger do firewall: {e}"));
        }
        st.status = FirewallStatus {
            managed: true,
            error: (!errors.is_empty()).then(|| errors.join("; ")),
            rules: st.ledger.len(),
            conflicts,
            notes: plan.notes,
        };
        changes
    }

    /// Reload do firewalld descarta as regras de runtime: o ledger deixa de refletir a realidade.
    pub async fn forget_runtime(&self) {
        let mut st = self.state.lock().await;
        st.ledger.clear();
        if let Err(e) = self.persist(&st.ledger) {
            tracing::warn!(error = %e, "falha ao limpar o ledger do firewall");
        }
    }

    /// Desprovisionamento: tira tudo o que o agente criou.
    pub async fn remove_all(&self) -> Result<usize, String> {
        let mut st = self.state.lock().await;
        let keys: Vec<RuleKey> = st.ledger.keys().cloned().collect();
        let mut removed = 0;
        let mut errors = Vec::new();
        for key in keys {
            match self.backend.remove(&key).await {
                Ok(()) => {
                    st.ledger.remove(&key);
                    removed += 1;
                }
                Err(e) => errors.push(e),
            }
        }
        self.persist(&st.ledger).map_err(|e| e.to_string())?;
        if errors.is_empty() {
            Ok(removed)
        } else {
            Err(errors.join("; "))
        }
    }

    fn persist(&self, ledger: &BTreeMap<RuleKey, Option<i64>>) -> anyhow::Result<()> {
        let doc = Ledger {
            rule: ledger
                .iter()
                .map(|(k, exp)| LedgerEntry {
                    zone: k.zone.clone(),
                    rule: k.rule.clone(),
                    expires_unix: *exp,
                })
                .collect(),
        };
        crate::config::write_toml(&self.ledger_path, &doc)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use everydesk_core::mode::{BackendId, SessionMode};
    use everydesk_core::unattended::{Acknowledgement, TimeWindow};

    use super::*;

    fn endpoint(id: &str, bind: BindAddress, port: u16) -> EndpointSpec {
        EndpointSpec {
            id: id.into(),
            bind,
            port,
            backend: BackendId::Krdp,
            mode: SessionMode::PrivateExisting,
            extra_modes: Vec::new(),
            owner_uid: Some(1000),
            explicit_opt_in: false,
            enabled: true,
            system_login: false,
        }
    }

    fn endpoints(list: Vec<EndpointSpec>) -> EndpointSet {
        let body: String = list
            .iter()
            .map(|e| format!("[[endpoint]]\n{}\n", toml::to_string(e).unwrap()))
            .collect();
        toml::from_str(&body).unwrap()
    }

    fn unattended(networks: &[&str]) -> UnattendedConfig {
        UnattendedConfig {
            enabled: true,
            acknowledgement: Some(Acknowledgement {
                by_uid: 0,
                by_name: "admin".into(),
                at_unix: 0,
                text_version: "1".into(),
                text_sha256: "00".into(),
            }),
            allowed_uids: vec![1000],
            source_networks: networks.iter().map(|n| n.parse().unwrap()).collect(),
            ..UnattendedConfig::default()
        }
    }

    fn view() -> ZoneView {
        ZoneView {
            default_zone: "FedoraWorkstation".into(),
            active_zones: ["FedoraWorkstation".to_owned(), "public".to_owned()].into(),
            zone_of_interface: [
                ("eth0".to_owned(), "FedoraWorkstation".to_owned()),
                ("wlan0".to_owned(), "public".to_owned()),
            ]
            .into(),
        }
    }

    fn ifaces() -> Vec<InterfaceAddr> {
        vec![
            InterfaceAddr {
                interface: "eth0".into(),
                addr: "192.168.1.10".parse().unwrap(),
            },
            InterfaceAddr {
                interface: "wlan0".into(),
                addr: "10.9.0.4".parse().unwrap(),
            },
        ]
    }

    fn input<'a>(
        eps: &'a EndpointSet,
        cfg: &'a UnattendedConfig,
        grants: &'a [SourceGrant],
        ifaces: &'a [InterfaceAddr],
        zones: &'a ZoneView,
    ) -> PlanInput<'a> {
        PlanInput {
            endpoints: eps,
            unattended: cfg,
            grants,
            interfaces: ifaces,
            zones,
            weekday: Weekday::Wed,
            minute: MinuteOfDay::new(10, 0).unwrap(),
            now_unix: 1_000,
        }
    }

    fn allows(p: &Plan) -> Vec<&DesiredRule> {
        p.rules
            .iter()
            .filter(|r| r.key.rule.ends_with(" accept"))
            .collect()
    }

    fn guards(p: &Plan) -> Vec<&DesiredRule> {
        p.rules
            .iter()
            .filter(|r| r.key.rule.ends_with(" reject"))
            .collect()
    }

    #[test]
    fn rule_text_matches_firewalld_syntax() {
        let net: IpNet = "10.1.2.3/8".parse().unwrap();
        assert_eq!(
            rich_rule(&net, Some("192.168.1.10".parse().unwrap()), 3389).unwrap(),
            "rule priority=\"-20\" family=\"ipv4\" source address=\"10.0.0.0/8\" destination address=\"192.168.1.10\" port port=\"3389\" protocol=\"tcp\" accept"
        );
        let v6: IpNet = "fc00::/7".parse().unwrap();
        assert!(rich_rule(&v6, Some("192.168.1.10".parse().unwrap()), 3389).is_none());
        assert!(
            rich_rule(&v6, None, 3389)
                .unwrap()
                .starts_with("rule priority=\"-20\" family=\"ipv6\"")
        );
        assert_eq!(
            guard_rule(None, 3389),
            "rule priority=\"-10\" port port=\"3389\" protocol=\"tcp\" reject"
        );
        assert_eq!(
            guard_rule(Some("::ffff:192.168.1.10".parse().unwrap()), 3389),
            "rule priority=\"-10\" family=\"ipv4\" destination address=\"192.168.1.10\" port port=\"3389\" protocol=\"tcp\" reject"
        );
    }

    /// Visto em VM: a FedoraWorkstation abre 1025-65535, então sem bloqueio próprio a porta ficava aberta
    /// para todos com o acesso não assistido desligado.
    #[test]
    fn disabled_unattended_only_blocks_the_port_in_every_zone() {
        let eps = endpoints(vec![endpoint("p", BindAddress::Any, 3389)]);
        let cfg = UnattendedConfig::default();
        let (ifs, zones) = (ifaces(), view());
        let grant = [SourceGrant {
            session_id: "s".into(),
            source: "203.0.113.9".parse().unwrap(),
            port: 3389,
            valid_until_unix: 2_000,
        }];
        let p = plan(&input(&eps, &cfg, &grant, &ifs, &zones));
        assert!(allows(&p).is_empty());
        let zones: BTreeSet<_> = guards(&p).iter().map(|r| r.key.zone.as_str()).collect();
        assert_eq!(zones, BTreeSet::from(["FedoraWorkstation", "public"]));
        assert_eq!(p.guards.len(), 2);
    }

    #[test]
    fn default_networks_skip_untrusted_zones() {
        let eps = endpoints(vec![endpoint("p", BindAddress::Any, 3389)]);
        let cfg = unattended(&[]);
        let (ifs, zones) = (ifaces(), view());
        let p = plan(&input(&eps, &cfg, &[], &ifs, &zones));
        assert!(!allows(&p).is_empty());
        assert!(allows(&p).iter().all(|r| r.key.zone == "FedoraWorkstation"));
        assert!(guards(&p).iter().any(|r| r.key.zone == "public"));
        assert!(p.notes.iter().any(|n| n.contains("'public'")));
        assert!(p.rules.iter().all(|r| r.expires_unix.is_none()));
    }

    #[test]
    fn explicit_networks_apply_to_every_zone_of_the_endpoint() {
        let eps = endpoints(vec![endpoint("p", BindAddress::Any, 3390)]);
        let cfg = unattended(&["198.51.100.0/24"]);
        let (ifs, zones) = (ifaces(), view());
        let p = plan(&input(&eps, &cfg, &[], &ifs, &zones));
        let zones: BTreeSet<_> = allows(&p).iter().map(|r| r.key.zone.as_str()).collect();
        assert_eq!(zones, BTreeSet::from(["FedoraWorkstation", "public"]));
        assert!(
            allows(&p)
                .iter()
                .all(|r| r.key.rule.contains("198.51.100.0/24") && r.key.rule.contains("3390"))
        );
    }

    #[test]
    fn bound_endpoint_uses_its_interface_zone_and_destination() {
        let eps = endpoints(vec![endpoint(
            "p",
            BindAddress::Ip("10.9.0.4".parse().unwrap()),
            3389,
        )]);
        let cfg = unattended(&["10.9.0.0/24"]);
        let (ifs, zones) = (ifaces(), view());
        let p = plan(&input(&eps, &cfg, &[], &ifs, &zones));
        assert_eq!(p.rules.len(), 2);
        assert!(
            p.rules.iter().all(|r| r.key.zone == "public"
                && r.key.rule.contains("destination address=\"10.9.0.4\""))
        );
        assert_eq!(allows(&p).len(), 1);
    }

    #[test]
    fn grants_open_only_their_ip_until_expiry() {
        let eps = endpoints(vec![endpoint("p", BindAddress::Any, 3389)]);
        let cfg = unattended(&[]);
        let (ifs, zones) = (ifaces(), view());
        let grants = [
            SourceGrant {
                session_id: "vale".into(),
                source: "203.0.113.9".parse().unwrap(),
                port: 3389,
                valid_until_unix: 1_600,
            },
            SourceGrant {
                session_id: "vencido".into(),
                source: "203.0.113.10".parse().unwrap(),
                port: 3389,
                valid_until_unix: 900,
            },
            SourceGrant {
                session_id: "outra-porta".into(),
                source: "203.0.113.11".parse().unwrap(),
                port: 4000,
                valid_until_unix: 1_600,
            },
        ];
        let p = plan(&input(&eps, &cfg, &grants, &ifs, &zones));
        let grant_rules: Vec<_> = p
            .rules
            .iter()
            .filter(|r| r.expires_unix.is_some())
            .collect();
        // Grant vale também na zona pública: é liberação explícita de um IP, por tempo limitado.
        assert_eq!(grant_rules.len(), 2);
        assert!(
            grant_rules
                .iter()
                .all(|r| r.key.rule.contains("203.0.113.9/32") && r.expires_unix == Some(1_600))
        );
    }

    #[test]
    fn remote_login_is_filtered_by_network_even_without_unattended() {
        let mut login = endpoint("login", BindAddress::Any, 3390);
        login.mode = SessionMode::RemoteLogin;
        let eps = endpoints(vec![endpoint("p", BindAddress::Any, 3389), login]);
        let cfg = UnattendedConfig::default();
        let (ifs, zones) = (ifaces(), view());
        let p = plan(&input(&eps, &cfg, &[], &ifs, &zones));
        assert!(!allows(&p).is_empty());
        assert!(
            allows(&p)
                .iter()
                .all(|r| r.key.rule.contains("port=\"3390\""))
        );
        assert!(
            guards(&p)
                .iter()
                .any(|r| r.key.rule.contains("port=\"3389\""))
        );
    }

    #[test]
    fn closed_window_opens_nothing() {
        let eps = endpoints(vec![endpoint("p", BindAddress::Any, 3389)]);
        let mut cfg = unattended(&[]);
        cfg.time_windows = vec![TimeWindow {
            days: vec![Weekday::Sat],
            start: MinuteOfDay::new(8, 0).unwrap(),
            end: MinuteOfDay::new(9, 0).unwrap(),
        }];
        let (ifs, zones) = (ifaces(), view());
        let p = plan(&input(&eps, &cfg, &[], &ifs, &zones));
        assert!(allows(&p).is_empty());
        assert!(!guards(&p).is_empty());
    }

    #[derive(Default)]
    struct Fake {
        rules: Mutex<BTreeMap<RuleKey, u32>>,
        open_zone_wide: Mutex<BTreeSet<String>>,
        /// Regras com este trecho falham ao entrar (firewalld sem suporte, por exemplo).
        refuse: Mutex<Option<String>>,
        down: Mutex<bool>,
        calls: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl FirewallBackend for Arc<Fake> {
        async fn zone_view(&self) -> Result<ZoneView, String> {
            if *self.down.lock().unwrap() {
                return Err("org.freedesktop.DBus.Error.ServiceUnknown".into());
            }
            Ok(view())
        }
        async fn add(&self, key: &RuleKey, timeout_secs: u32) -> Result<(), String> {
            self.calls.lock().unwrap().push(format!("add {}", key.zone));
            if let Some(needle) = self.refuse.lock().unwrap().as_deref()
                && key.rule.contains(needle)
            {
                return Err("INVALID_RULE".into());
            }
            self.rules
                .lock()
                .unwrap()
                .entry(key.clone())
                .or_insert(timeout_secs);
            Ok(())
        }
        async fn remove(&self, key: &RuleKey) -> Result<(), String> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("remove {}", key.zone));
            self.rules.lock().unwrap().remove(key);
            Ok(())
        }
        async fn open_zone_wide(&self, zone: &str, _port: u16) -> Result<bool, String> {
            Ok(self.open_zone_wide.lock().unwrap().contains(zone))
        }
    }

    fn manager(fake: &Arc<Fake>, dir: &tempfile::TempDir) -> FirewallManager {
        FirewallManager::new(Box::new(fake.clone()), dir.path().join("firewall.toml"))
    }

    fn desired<'a>(
        eps: &'a EndpointSet,
        cfg: &'a UnattendedConfig,
        grants: &'a [SourceGrant],
        ifs: &'a [InterfaceAddr],
    ) -> Desired<'a> {
        Desired {
            endpoints: eps,
            unattended: cfg,
            grants,
            interfaces: ifs,
            weekday: Weekday::Wed,
            minute: MinuteOfDay::new(10, 0).unwrap(),
            now_unix: 1_000,
        }
    }

    #[tokio::test]
    async fn reconcile_adds_removes_and_survives_restart() {
        let fake = Arc::new(Fake::default());
        let dir = tempfile::tempdir().unwrap();
        let eps = endpoints(vec![endpoint("p", BindAddress::Any, 3389)]);
        let cfg = unattended(&["198.51.100.0/24"]);
        let ifs = ifaces();
        let m = manager(&fake, &dir);
        let c = m.reconcile(&desired(&eps, &cfg, &[], &ifs), true).await;
        // Liberação e bloqueio nas duas zonas ativas.
        assert_eq!(c.added, 4);
        assert_eq!(fake.rules.lock().unwrap().len(), 4);
        // Sem mudança, a reconciliação incremental não chama o firewalld.
        let calls = fake.calls.lock().unwrap().len();
        m.reconcile(&desired(&eps, &cfg, &[], &ifs), false).await;
        assert_eq!(fake.calls.lock().unwrap().len(), calls);
        // Reinício do agente: o ledger em disco permite remover o que deixou de valer.
        drop(m);
        let m = manager(&fake, &dir);
        let off = UnattendedConfig::default();
        let c = m.reconcile(&desired(&eps, &off, &[], &ifs), false).await;
        assert_eq!(c.removed, 2);
        assert!(
            fake.rules
                .lock()
                .unwrap()
                .keys()
                .all(|k| k.rule.ends_with(" reject"))
        );
        // Sem endpoint, nem o bloqueio fica.
        let none = EndpointSet::default();
        let c = m.reconcile(&desired(&none, &off, &[], &ifs), false).await;
        assert_eq!(c.removed, 2);
        assert!(fake.rules.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn grant_renewal_replaces_rule_and_revocation_removes_it() {
        let fake = Arc::new(Fake::default());
        let dir = tempfile::tempdir().unwrap();
        let eps = endpoints(vec![endpoint(
            "p",
            BindAddress::Ip("192.168.1.10".parse().unwrap()),
            3389,
        )]);
        let cfg = unattended(&["192.168.1.0/24"]);
        let ifs = ifaces();
        let m = manager(&fake, &dir);
        let grant = |until| SourceGrant {
            session_id: "s".into(),
            source: "203.0.113.9".parse().unwrap(),
            port: 3389,
            valid_until_unix: until,
        };
        m.reconcile(&desired(&eps, &cfg, &[grant(1_300)], &ifs), false)
            .await;
        let timeouts: Vec<u32> = fake.rules.lock().unwrap().values().copied().collect();
        assert!(timeouts.contains(&300));
        m.reconcile(&desired(&eps, &cfg, &[grant(1_900)], &ifs), false)
            .await;
        let timeouts: Vec<u32> = fake.rules.lock().unwrap().values().copied().collect();
        assert!(timeouts.contains(&900) && !timeouts.contains(&300));
        let c = m.reconcile(&desired(&eps, &cfg, &[], &ifs), false).await;
        assert_eq!(c.removed, 1);
        // Ficam a rede do acesso não assistido e o bloqueio.
        assert_eq!(fake.rules.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn firewalld_down_keeps_ledger_and_reports() {
        let fake = Arc::new(Fake::default());
        let dir = tempfile::tempdir().unwrap();
        let eps = endpoints(vec![endpoint("p", BindAddress::Any, 3389)]);
        let cfg = unattended(&[]);
        let ifs = ifaces();
        let m = manager(&fake, &dir);
        m.reconcile(&desired(&eps, &cfg, &[], &ifs), true).await;
        let before = fake.rules.lock().unwrap().len();
        *fake.down.lock().unwrap() = true;
        m.reconcile(&desired(&eps, &cfg, &[], &ifs), true).await;
        let st = m.status().await;
        assert!(!st.managed);
        assert!(st.error.is_some());
        assert_eq!(st.rules, before);
    }

    #[tokio::test]
    async fn zone_wide_port_is_a_conflict_only_without_the_guard() {
        let fake = Arc::new(Fake::default());
        fake.open_zone_wide
            .lock()
            .unwrap()
            .insert("FedoraWorkstation".into());
        let dir = tempfile::tempdir().unwrap();
        let eps = endpoints(vec![endpoint("p", BindAddress::Any, 3389)]);
        let cfg = unattended(&[]);
        let m = manager(&fake, &dir);
        let ifs = ifaces();
        m.reconcile(&desired(&eps, &cfg, &[], &ifs), true).await;
        assert!(m.status().await.conflicts.is_empty());
        let fake = Arc::new(Fake::default());
        fake.open_zone_wide
            .lock()
            .unwrap()
            .insert("FedoraWorkstation".into());
        *fake.refuse.lock().unwrap() = Some(" reject".into());
        let dir = tempfile::tempdir().unwrap();
        let m = manager(&fake, &dir);
        m.reconcile(&desired(&eps, &cfg, &[], &ifs), true).await;
        let st = m.status().await;
        assert_eq!(st.conflicts.len(), 1);
        assert!(st.conflicts[0].contains("FedoraWorkstation"));
    }
}
