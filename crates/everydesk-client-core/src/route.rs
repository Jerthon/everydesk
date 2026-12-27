use std::net::IpAddr;

use everydesk_core::profile::RoutePreference;
use serde::{Deserialize, Serialize};

use crate::settings::ClientSettings;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    Direct,
    ViaGateway,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RouteReason {
    PolicyNever,
    PolicyGatewayAlways,
    InternalNetwork { interface: String },
    VpnInterface { interface: String },
    ExternalNetwork,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteDecision {
    pub route: Route,
    pub reason: RouteReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RouteError {
    #[error("a rota exige RD Gateway, mas o perfil não tem gateway configurado")]
    GatewayRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalInterface {
    pub name: String,
    pub addr: IpAddr,
    pub up: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkSnapshot {
    pub interfaces: Vec<LocalInterface>,
}

impl NetworkSnapshot {
    /// Sem acesso às interfaces, a rota `ExternalOnly` cai no gateway: errar para o lado
    /// protegido é melhor que expor o host direto.
    pub fn detect() -> Self {
        match if_addrs::get_if_addrs() {
            Ok(interfaces) => Self {
                interfaces: interfaces
                    .into_iter()
                    .filter(|i| !i.is_loopback())
                    .map(|i| LocalInterface {
                        up: i.is_oper_up(),
                        addr: i.ip(),
                        name: i.name,
                    })
                    .collect(),
            },
            Err(e) => {
                tracing::warn!(erro = %e, "não foi possível listar interfaces de rede");
                Self::default()
            }
        }
    }
}

/// Escolhe a rota da conexão. Não recebe resolvedor de nomes de propósito: com gateway o nome do host
/// segue intacto para o gateway resolver, e uma consulta DNS local vazaria o destino.
pub fn decide_route(
    preference: RoutePreference,
    has_gateway: bool,
    settings: &ClientSettings,
    network: &NetworkSnapshot,
) -> Result<RouteDecision, RouteError> {
    let via_gateway = |reason| {
        if has_gateway {
            Ok(RouteDecision {
                route: Route::ViaGateway,
                reason,
            })
        } else {
            Err(RouteError::GatewayRequired)
        }
    };
    match preference {
        RoutePreference::Never => Ok(RouteDecision {
            route: Route::Direct,
            reason: RouteReason::PolicyNever,
        }),
        RoutePreference::GatewayAlways => via_gateway(RouteReason::PolicyGatewayAlways),
        RoutePreference::ExternalOnly => match internal_reason(settings, network) {
            Some(reason) => Ok(RouteDecision {
                route: Route::Direct,
                reason,
            }),
            None => via_gateway(RouteReason::ExternalNetwork),
        },
    }
}

fn internal_reason(settings: &ClientSettings, network: &NetworkSnapshot) -> Option<RouteReason> {
    let up = || network.interfaces.iter().filter(|i| i.up);
    if let Some(i) = up().find(|i| {
        settings
            .internal_networks
            .iter()
            .any(|n| n.contains(&i.addr))
    }) {
        return Some(RouteReason::InternalNetwork {
            interface: i.name.clone(),
        });
    }
    // Só link-local não alcança rede nenhuma: o macOS mantém `utun` assim mesmo sem VPN.
    up().filter(|i| !is_link_local(i.addr))
        .find(|i| {
            settings
                .vpn_interface_prefixes
                .iter()
                .any(|prefix| !prefix.is_empty() && i.name.starts_with(prefix.as_str()))
        })
        .map(|i| RouteReason::VpnInterface {
            interface: i.name.clone(),
        })
}

fn is_link_local(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, addr: &str, up: bool) -> LocalInterface {
        LocalInterface {
            name: name.to_owned(),
            addr: addr.parse().unwrap(),
            up,
        }
    }

    fn settings(networks: &[&str]) -> ClientSettings {
        ClientSettings {
            internal_networks: networks.iter().map(|n| n.parse().unwrap()).collect(),
            ..ClientSettings::default()
        }
    }

    #[test]
    fn never_is_direct_even_with_gateway() {
        let d = decide_route(
            RoutePreference::Never,
            true,
            &settings(&[]),
            &NetworkSnapshot::default(),
        );
        assert_eq!(d.unwrap().route, Route::Direct);
    }

    #[test]
    fn gateway_always_ignores_internal_network() {
        let net = NetworkSnapshot {
            interfaces: vec![
                iface("eth0", "10.1.2.3", true),
                iface("wg0", "10.9.0.2", true),
            ],
        };
        let d = decide_route(
            RoutePreference::GatewayAlways,
            true,
            &settings(&["10.0.0.0/8"]),
            &net,
        )
        .unwrap();
        assert_eq!(d.route, Route::ViaGateway);
        assert_eq!(
            decide_route(RoutePreference::GatewayAlways, false, &settings(&[]), &net),
            Err(RouteError::GatewayRequired)
        );
    }

    #[test]
    fn external_only_goes_direct_inside_configured_network() {
        let net = NetworkSnapshot {
            interfaces: vec![iface("eth0", "192.168.10.20", true)],
        };
        let d = decide_route(
            RoutePreference::ExternalOnly,
            true,
            &settings(&["192.168.10.0/24"]),
            &net,
        )
        .unwrap();
        assert_eq!(
            d,
            RouteDecision {
                route: Route::Direct,
                reason: RouteReason::InternalNetwork {
                    interface: "eth0".to_owned()
                }
            }
        );
    }

    #[test]
    fn external_only_goes_direct_with_active_vpn() {
        let net = NetworkSnapshot {
            interfaces: vec![
                iface("wlp2s0", "172.20.1.5", true),
                iface("wg0", "100.64.0.7", true),
            ],
        };
        let d = decide_route(RoutePreference::ExternalOnly, true, &settings(&[]), &net).unwrap();
        assert_eq!(d.route, Route::Direct);
        assert!(matches!(d.reason, RouteReason::VpnInterface { .. }));
    }

    /// O macOS mantém `utun0..3` ativas só com endereço link-local, sem VPN nenhuma; um `tap` de
    /// máquina virtual fica igual no Linux.
    #[test]
    fn link_local_only_tunnel_is_not_a_vpn() {
        let net = NetworkSnapshot {
            interfaces: vec![
                iface("en0", "203.0.113.7", true),
                iface("utun0", "fe80::1", true),
                iface("tap0", "169.254.3.4", true),
            ],
        };
        let d = decide_route(RoutePreference::ExternalOnly, true, &settings(&[]), &net).unwrap();
        assert_eq!(d.route, Route::ViaGateway);
    }

    #[test]
    fn external_only_uses_gateway_outside_and_ignores_down_interfaces() {
        let net = NetworkSnapshot {
            interfaces: vec![
                iface("eth0", "10.1.2.3", false),
                iface("tun0", "10.8.0.2", false),
            ],
        };
        let d = decide_route(
            RoutePreference::ExternalOnly,
            true,
            &settings(&["10.0.0.0/8"]),
            &net,
        )
        .unwrap();
        assert_eq!(d.route, Route::ViaGateway);
        assert_eq!(
            decide_route(
                RoutePreference::ExternalOnly,
                false,
                &settings(&["10.0.0.0/8"]),
                &net
            ),
            Err(RouteError::GatewayRequired)
        );
    }
}
