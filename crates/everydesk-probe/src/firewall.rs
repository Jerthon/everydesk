//! Exposição da porta RDP segundo o firewalld (SEC-02).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use everydesk_core::unattended::is_private_or_local;
use serde::{Deserialize, Serialize};
use zbus::{Connection, proxy};

use crate::net::InterfaceAddr;

#[proxy(
    interface = "org.fedoraproject.FirewallD1.zone",
    default_service = "org.fedoraproject.FirewallD1",
    default_path = "/org/fedoraproject/FirewallD1"
)]
pub trait FirewallZone {
    // O firewalld usa camelCase nos nomes D-Bus; sem `name` o zbus chamaria `GetActiveZones` e o
    // firewalld responderia UnknownMethod, que a sonda confundiria com "firewalld ausente".
    #[zbus(name = "getActiveZones")]
    fn get_active_zones(&self) -> zbus::Result<HashMap<String, HashMap<String, Vec<String>>>>;

    #[zbus(name = "queryPort")]
    fn query_port(&self, zone: &str, port: &str, protocol: &str) -> zbus::Result<bool>;

    #[zbus(name = "queryService")]
    fn query_service(&self, zone: &str, service: &str) -> zbus::Result<bool>;

    #[zbus(name = "getZoneOfInterface")]
    fn get_zone_of_interface(&self, interface: &str) -> zbus::Result<String>;

    /// Regra só de runtime; `timeout` > 0 faz o próprio firewalld removê-la, mesmo sem o agente.
    #[zbus(name = "addRichRule")]
    fn add_rich_rule(&self, zone: &str, rule: &str, timeout: i32) -> zbus::Result<String>;

    #[zbus(name = "removeRichRule")]
    fn remove_rich_rule(&self, zone: &str, rule: &str) -> zbus::Result<String>;
}

#[proxy(
    interface = "org.fedoraproject.FirewallD1",
    default_service = "org.fedoraproject.FirewallD1",
    default_path = "/org/fedoraproject/FirewallD1"
)]
pub trait FirewallD {
    #[zbus(name = "getDefaultZone")]
    fn get_default_zone(&self) -> zbus::Result<String>;

    /// Reload descarta todas as regras de runtime, inclusive as do agente.
    #[zbus(signal, name = "Reloaded")]
    fn reloaded(&self) -> zbus::Result<()>;
}

/// Erros do firewalld chegam como `org.fedoraproject.FirewallD1.Exception` com o código no texto.
pub fn error_code(err: &zbus::Error) -> Option<&str> {
    match err {
        zbus::Error::MethodError(_, Some(msg), _) => msg.split(':').next().map(str::trim),
        _ => None,
    }
}

/// Zonas pensadas para redes não confiáveis; abrir RDP nelas é exposição.
const UNTRUSTED_ZONES: &[&str] = &["public", "external", "dmz"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exposure {
    pub zone_by_interface: BTreeMap<String, String>,
    pub open_in_zones: Vec<String>,
    pub publicly_exposed: bool,
    pub reasons: Vec<String>,
}

/// Regra pura para testes: porta aberta em zona não confiável, ou aberta em zona cuja interface tem IP público.
pub fn assess(
    zones: &HashMap<String, Vec<String>>,
    open_zones: &[String],
    interfaces: &[InterfaceAddr],
) -> Exposure {
    let mut zone_by_interface = BTreeMap::new();
    for (zone, ifaces) in zones {
        for iface in ifaces {
            zone_by_interface.insert(iface.clone(), zone.clone());
        }
    }
    let mut reasons = Vec::new();
    for zone in open_zones {
        if UNTRUSTED_ZONES.contains(&zone.as_str()) {
            reasons.push(format!("porta aberta na zona não confiável '{zone}'"));
        }
        for addr in interfaces {
            let in_zone = zone_by_interface.get(&addr.interface) == Some(zone);
            if in_zone && is_public(addr.addr) {
                reasons.push(format!(
                    "porta aberta na zona '{zone}' da interface {} com IP público",
                    addr.interface
                ));
            }
        }
    }
    Exposure {
        zone_by_interface,
        open_in_zones: open_zones.to_vec(),
        publicly_exposed: !reasons.is_empty(),
        reasons,
    }
}

fn is_public(ip: IpAddr) -> bool {
    !is_private_or_local(ip) && !ip.is_unspecified() && !ip.is_multicast()
}

/// `Ok(None)` quando o firewalld não está presente: a exposição fica desconhecida, não presumida segura.
pub async fn exposure(
    conn: &Connection,
    port: u16,
    interfaces: &[InterfaceAddr],
) -> zbus::Result<Option<Exposure>> {
    let proxy = match FirewallZoneProxy::new(conn).await {
        Ok(p) => p,
        Err(_) => return Ok(None),
    };
    let active = match proxy.get_active_zones().await {
        Ok(zones) => zones,
        Err(zbus::Error::MethodError(..)) | Err(zbus::Error::FDO(_)) => return Ok(None),
        Err(e) => return Err(e),
    };
    let zones: HashMap<String, Vec<String>> = active
        .into_iter()
        .map(|(zone, settings)| {
            (
                zone,
                settings.get("interfaces").cloned().unwrap_or_default(),
            )
        })
        .collect();
    let port_text = port.to_string();
    let mut open = Vec::new();
    for zone in zones.keys() {
        let by_port = proxy
            .query_port(zone, &port_text, "tcp")
            .await
            .unwrap_or(false);
        let by_service = port == 3389 && proxy.query_service(zone, "rdp").await.unwrap_or(false);
        if by_port || by_service {
            open.push(zone.clone());
        }
    }
    open.sort();
    Ok(Some(assess(&zones, &open, interfaces)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, ip: &str) -> InterfaceAddr {
        InterfaceAddr {
            interface: name.into(),
            addr: ip.parse().unwrap(),
        }
    }

    #[test]
    fn closed_port_is_not_exposed() {
        let zones = HashMap::from([("public".to_owned(), vec!["eth0".to_owned()])]);
        let e = assess(&zones, &[], &[iface("eth0", "203.0.113.5")]);
        assert!(!e.publicly_exposed);
    }

    #[test]
    fn open_in_public_zone_is_exposed() {
        let zones = HashMap::from([("public".to_owned(), vec!["eth0".to_owned()])]);
        let e = assess(
            &zones,
            &["public".to_owned()],
            &[iface("eth0", "192.168.0.2")],
        );
        assert!(e.publicly_exposed);
    }

    #[test]
    fn trusted_zone_with_public_ip_is_exposed() {
        let zones = HashMap::from([("home".to_owned(), vec!["eth0".to_owned()])]);
        let e = assess(
            &zones,
            &["home".to_owned()],
            &[iface("eth0", "203.0.113.5")],
        );
        assert!(e.publicly_exposed);
        let lan = assess(
            &zones,
            &["home".to_owned()],
            &[iface("eth0", "192.168.0.5")],
        );
        assert!(!lan.publicly_exposed);
    }
}
