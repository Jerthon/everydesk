//! Estado da VPN self-hosted (T-410): acesso externo deve chegar por WireGuard/Headscale,
//! nunca por porta RDP pública. O agente só observa; MFA e ACL ficam no servidor da VPN.

use std::fs;
use std::net::IpAddr;
use std::path::Path;

use everydesk_core::unattended::IpNet;
use serde::{Deserialize, Serialize};

use crate::net::InterfaceAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnKind {
    WireGuard,
    /// Tailscale ou cliente Headscale (`tailscale0`).
    Tailscale,
    /// TUN genérico (OpenVPN e afins).
    Tun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnInterface {
    pub name: String,
    pub kind: VpnKind,
    pub up: bool,
    pub addrs: Vec<IpAddr>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnReport {
    pub interfaces: Vec<VpnInterface>,
    /// Redes de origem do acesso não assistido que não pertencem a nenhuma VPN ativa nem a faixas privadas.
    pub networks_outside_vpn: Vec<IpNet>,
}

impl VpnReport {
    pub fn any_up(&self) -> bool {
        self.interfaces.iter().any(|i| i.up)
    }
}

fn read(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

/// `root` é a raiz do sistema de arquivos (testes usam um diretório temporário).
pub fn interfaces(root: &Path, addrs: &[InterfaceAddr]) -> Vec<VpnInterface> {
    let Ok(entries) = fs::read_dir(root.join("sys/class/net")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().into_owned();
        let dir = entry.path();
        let uevent = read(&dir.join("uevent")).unwrap_or_default();
        let kind = if uevent.lines().any(|l| l == "DEVTYPE=wireguard") {
            VpnKind::WireGuard
        } else if name.starts_with("tailscale") {
            VpnKind::Tailscale
        } else if dir.join("tun_flags").exists() {
            VpnKind::Tun
        } else {
            continue;
        };
        // TUN e WireGuard reportam "unknown" quando estão no ar: não têm portadora para sinalizar.
        let up = matches!(
            read(&dir.join("operstate")).as_deref(),
            Some("up" | "unknown")
        );
        let addrs = addrs
            .iter()
            .filter(|a| a.interface == name)
            .map(|a| a.addr)
            .collect();
        out.push(VpnInterface {
            name,
            kind,
            up,
            addrs,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Rede configurada pelo administrador que não é privada nem cobre um endereço de VPN ativa indica
/// acesso direto pela Internet, que não é recomendado.
pub fn report(root: &Path, addrs: &[InterfaceAddr], source_networks: &[IpNet]) -> VpnReport {
    let interfaces = interfaces(root, addrs);
    let vpn_addrs: Vec<IpAddr> = interfaces
        .iter()
        .filter(|i| i.up)
        .flat_map(|i| i.addrs.iter().copied())
        .collect();
    let networks_outside_vpn = source_networks
        .iter()
        .filter(|net| {
            !everydesk_core::unattended::is_private_or_local(net.network())
                && !vpn_addrs.iter().any(|a| net.contains(a))
        })
        .copied()
        .collect();
    VpnReport {
        interfaces,
        networks_outside_vpn,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(root: &Path, name: &str, uevent: &str, operstate: &str, tun: bool) {
        let dir = root.join("sys/class/net").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("uevent"), uevent).unwrap();
        fs::write(dir.join("operstate"), operstate).unwrap();
        if tun {
            fs::write(dir.join("tun_flags"), "0x1001").unwrap();
        }
    }

    fn addr(name: &str, ip: &str) -> InterfaceAddr {
        InterfaceAddr {
            interface: name.into(),
            addr: ip.parse().unwrap(),
        }
    }

    #[test]
    fn detects_wireguard_tailscale_and_tun() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        iface(root, "eth0", "INTERFACE=eth0\n", "up", false);
        iface(
            root,
            "wg0",
            "DEVTYPE=wireguard\nINTERFACE=wg0\n",
            "unknown",
            false,
        );
        iface(
            root,
            "tailscale0",
            "INTERFACE=tailscale0\n",
            "unknown",
            true,
        );
        iface(root, "tun0", "INTERFACE=tun0\n", "down", true);
        let found = interfaces(
            root,
            &[addr("wg0", "10.8.0.2"), addr("eth0", "192.168.0.5")],
        );
        let kinds: Vec<_> = found
            .iter()
            .map(|i| (i.name.as_str(), i.kind, i.up))
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("tailscale0", VpnKind::Tailscale, true),
                ("tun0", VpnKind::Tun, false),
                ("wg0", VpnKind::WireGuard, true),
            ]
        );
        assert_eq!(found[2].addrs, vec!["10.8.0.2".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn public_network_outside_vpn_is_flagged() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        iface(root, "wg0", "DEVTYPE=wireguard\n", "unknown", false);
        let nets: Vec<IpNet> = ["198.51.100.0/24", "10.8.0.0/24", "203.0.113.0/24"]
            .iter()
            .map(|n| n.parse().unwrap())
            .collect();
        let report = report(root, &[addr("wg0", "203.0.113.7")], &nets);
        assert!(report.any_up());
        assert_eq!(
            report.networks_outside_vpn,
            vec!["198.51.100.0/24".parse::<IpNet>().unwrap()]
        );
    }
}
