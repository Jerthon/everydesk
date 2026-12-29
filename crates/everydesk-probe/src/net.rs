use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpState {
    Established,
    Listen,
    Other(u8),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketEntry {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: TcpState,
    pub uid: u32,
    pub inode: u64,
}

fn parse_addr(hex: &str) -> Option<SocketAddr> {
    let (ip_hex, port_hex) = hex.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    // O kernel imprime cada palavra de 32 bits na ordem de bytes do host (little-endian em x86/arm).
    let ip = match ip_hex.len() {
        8 => IpAddr::V4(Ipv4Addr::from(
            u32::from_str_radix(ip_hex, 16).ok()?.to_le_bytes(),
        )),
        32 => {
            let mut bytes = [0u8; 16];
            for (i, chunk) in bytes.chunks_mut(4).enumerate() {
                let word = u32::from_str_radix(ip_hex.get(i * 8..i * 8 + 8)?, 16).ok()?;
                chunk.copy_from_slice(&word.to_le_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// Linhas de `/proc/net/tcp` e `/proc/net/tcp6`.
pub fn parse_proc_net_tcp(content: &str) -> Vec<SocketEntry> {
    content
        .lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                return None;
            }
            let state = match u8::from_str_radix(cols[3], 16).ok()? {
                0x01 => TcpState::Established,
                0x0a => TcpState::Listen,
                other => TcpState::Other(other),
            };
            Some(SocketEntry {
                local: parse_addr(cols[1])?,
                remote: parse_addr(cols[2])?,
                state,
                uid: cols[7].parse().ok()?,
                inode: cols[9].parse().ok()?,
            })
        })
        .collect()
}

pub fn tcp_sockets(root: &Path) -> io::Result<Vec<SocketEntry>> {
    let mut all = parse_proc_net_tcp(&fs::read_to_string(root.join("proc/net/tcp"))?);
    if let Ok(v6) = fs::read_to_string(root.join("proc/net/tcp6")) {
        all.extend(parse_proc_net_tcp(&v6));
    }
    Ok(all)
}

pub fn listeners_on(entries: &[SocketEntry], port: u16) -> Vec<&SocketEntry> {
    entries
        .iter()
        .filter(|e| e.state == TcpState::Listen && e.local.port() == port)
        .collect()
}

/// Conexões estabelecidas cujo lado local é a porta do endpoint: é o "transporte" visto pelo agente.
pub fn established_on(entries: &[SocketEntry], port: u16) -> Vec<&SocketEntry> {
    entries
        .iter()
        .filter(|e| e.state == TcpState::Established && e.local.port() == port)
        .collect()
}

/// Dono do socket varrendo `/proc/*/fd`; só enxerga processos que o agente pode ler, por isso é "melhor esforço".
pub fn socket_owner_pid(root: &Path, inode: u64) -> Option<u32> {
    let needle = format!("socket:[{inode}]");
    let proc_dir = fs::read_dir(root.join("proc")).ok()?;
    for entry in proc_dir.filter_map(Result::ok) {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.filter_map(Result::ok) {
            if fs::read_link(fd.path()).is_ok_and(|target| target.to_string_lossy() == needle) {
                return Some(pid);
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceAddr {
    pub interface: String,
    pub addr: IpAddr,
}

pub fn interface_addresses() -> Vec<InterfaceAddr> {
    let Ok(addrs) = nix::ifaddrs::getifaddrs() else {
        return Vec::new();
    };
    addrs
        .filter_map(|ifa| {
            let storage = ifa.address?;
            let addr = match storage.as_sockaddr_in() {
                Some(v4) => IpAddr::V4(v4.ip()),
                None => IpAddr::V6(storage.as_sockaddr_in6()?.ip()),
            };
            Some(InterfaceAddr {
                interface: ifa.interface_name,
                addr,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0D3D 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 41234 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0D3D 0A00A8C0:C35A 01 00000000:00000000 00:00000000 00000000  1000        0 41299 1 0000000000000000 20 4 30 10 -1
";

    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0D3D 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5555 1 0000000000000000 100 0 0 10 0
";

    #[test]
    fn parses_ipv4_listener_and_connection() {
        let entries = parse_proc_net_tcp(TCP);
        assert_eq!(entries.len(), 2);
        assert_eq!(listeners_on(&entries, 3389).len(), 1);
        let conn = established_on(&entries, 3389);
        assert_eq!(conn.len(), 1);
        assert_eq!(conn[0].local.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(conn[0].remote, "192.168.0.10:50010".parse().unwrap());
        assert_eq!(conn[0].uid, 1000);
    }

    #[test]
    fn parses_ipv6_loopback() {
        let entries = parse_proc_net_tcp(TCP6);
        assert_eq!(entries[0].local, "[::1]:3389".parse().unwrap());
        assert_eq!(entries[0].state, TcpState::Listen);
    }

    #[test]
    fn address_with_multibyte_text_is_skipped() {
        // 32 bytes, com o "é" na divisa entre duas palavras: achado do fuzzing.
        let line = format!(
            "cab\n 0: 0000000é{0}:0D3D 0:0 0A 0 0 0 0 0 1",
            "0".repeat(23)
        );
        assert!(parse_proc_net_tcp(&line).is_empty());
    }

    #[test]
    fn real_proc_is_readable() {
        assert!(tcp_sockets(Path::new("/")).is_ok());
        let _ = interface_addresses();
    }
}
