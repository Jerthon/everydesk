use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Janela fixa por origem, em memória. Basta para conter força bruta em enrollment e autenticação
/// numa instância; com várias instâncias o limite passa a valer por instância.
#[derive(Debug)]
pub struct RateLimiter {
    max: u32,
    window: Duration,
    hits: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl RateLimiter {
    pub fn new(max: u32, window: Duration) -> Self {
        Self {
            max,
            window,
            hits: Mutex::new(HashMap::new()),
        }
    }

    /// Conta a tentativa; `false` quando a origem já esgotou a janela.
    pub fn try_acquire(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut hits = self.hits.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = hits.entry(bucket(ip)).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        if entry.1 >= self.max {
            return false;
        }
        entry.1 += 1;
        true
    }

    pub fn is_blocked(&self, ip: IpAddr) -> bool {
        let hits = self.hits.lock().unwrap_or_else(PoisonError::into_inner);
        hits.get(&bucket(ip))
            .is_some_and(|(start, count)| start.elapsed() < self.window && *count >= self.max)
    }

    pub fn record(&self, ip: IpAddr) {
        let _ = self.try_acquire(ip);
    }

    pub fn purge(&self) {
        let mut hits = self.hits.lock().unwrap_or_else(PoisonError::into_inner);
        hits.retain(|_, (start, _)| start.elapsed() < self.window);
    }
}

/// IPv6 agrupado por /64: um único cliente costuma controlar o prefixo inteiro.
fn bucket(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut segments = v6.segments();
            segments[4..].fill(0);
            IpAddr::V6(Ipv6Addr::from(segments))
        }
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_after_limit_within_window() {
        let limiter = RateLimiter::new(2, Duration::from_secs(60));
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        assert!(limiter.try_acquire(ip));
        assert!(!limiter.is_blocked(ip));
        assert!(limiter.try_acquire(ip));
        assert!(limiter.is_blocked(ip));
        assert!(!limiter.try_acquire(ip));
        assert!(limiter.try_acquire("192.0.2.11".parse().unwrap()));
    }

    #[test]
    fn window_expiry_resets_counter() {
        let limiter = RateLimiter::new(1, Duration::from_millis(1));
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        assert!(limiter.try_acquire(ip));
        std::thread::sleep(Duration::from_millis(5));
        assert!(limiter.try_acquire(ip));
    }

    #[test]
    fn ipv6_is_grouped_by_prefix() {
        let limiter = RateLimiter::new(1, Duration::from_secs(60));
        limiter.record("2001:db8::1".parse().unwrap());
        assert!(limiter.is_blocked("2001:db8::ffff".parse().unwrap()));
        assert!(!limiter.is_blocked("2001:db8:0:1::1".parse().unwrap()));
    }
}
