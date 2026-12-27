#![no_main]
//! Limite de falhas por origem com origens e horários escolhidos por quem ataca: é o que vem antes do
//! pedido do hash ao agente. A espera nunca passa de 5 min, a tabela nunca passa do teto, a senha certa
//! libera a origem, e o IPv6 conta pelo /64, com o IPv4 mapeado contando como IPv4.

use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use arbitrary::Arbitrary;
use everydesk_rdpd::limit::{FailureLimit, Origin};
use libfuzzer_sys::fuzz_target;

const MAX_BLOCK: Duration = Duration::from_secs(300);
const MAX_ORIGINS: usize = 4096;
/// Origens forjadas por entrada: passa do teto, que é o que interessa, sem gastar a rodada abrindo vaga
/// numa tabela cheia (cada origem nova custa uma volta nela).
const FLOOD_BUDGET: u32 = 4096 + 16;

#[derive(Debug, Arbitrary)]
enum Step {
    Failed {
        ip: IpAddr,
        later: u16,
    },
    Succeeded {
        ip: IpAddr,
    },
    /// Muitas origens forjadas de uma vez, cada uma com uma falha.
    Flood {
        base: u32,
        count: u16,
        later: u16,
    },
}

fn mapped(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
}

/// O IPv4 mapeado no IPv6, ou outro endereço da mesma /64.
fn same_network(ip: IpAddr, host: u64) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V6(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => {
            let network = u128::from(v6) & !u128::from(u64::MAX);
            IpAddr::V6(Ipv6Addr::from(network | u128::from(host)))
        }
    }
}

fuzz_target!(|input: (u64, Vec<Step>)| {
    let (host, steps) = input;
    let start = Instant::now();
    let mut elapsed = Duration::ZERO;
    let mut limit = FailureLimit::default();
    let mut budget = FLOOD_BUDGET;
    for step in steps {
        match step {
            Step::Failed { ip, later } => {
                elapsed += Duration::from_secs(u64::from(later));
                let origin = Origin::of(ip);
                let other = same_network(ip, host);
                if ip.is_ipv4() || !(mapped(ip) || mapped(other)) {
                    assert_eq!(Origin::of(other), origin, "{ip} {other}");
                }
                let now = start + elapsed;
                if let Some(block) = limit.failed(origin, now) {
                    assert!(!block.is_zero() && block <= MAX_BLOCK, "{block:?}");
                }
                assert!(limit.blocked(origin, now).is_none_or(|b| b <= MAX_BLOCK));
            }
            Step::Succeeded { ip } => {
                let origin = Origin::of(ip);
                limit.succeeded(origin);
                assert_eq!(limit.blocked(origin, start + elapsed), None);
            }
            Step::Flood { base, count, later } => {
                elapsed += Duration::from_secs(u64::from(later));
                let count = u32::from(count).min(budget);
                budget -= count;
                for n in 0..count {
                    let ip = IpAddr::from(base.wrapping_add(n).to_be_bytes());
                    limit.failed(Origin::of(ip), start + elapsed);
                }
            }
        }
        assert!(limit.tracked() <= MAX_ORIGINS, "{}", limit.tracked());
    }
});
