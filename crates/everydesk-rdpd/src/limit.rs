//! Limite de falhas por origem (SPEC §6.18). Senha errada para no NTLM, antes do PAM, e o
//! `pam_faillock` não a conta: sem este limite, quem alcança a porta tentaria senhas à vontade. A
//! origem bloqueada nem chega ao handshake, nem à conferência pelo agente. Muitas origens, cada uma com
//! as tentativas grátis dela, esbarram no atraso global: uma espera antes de cada conferência, para
//! todos, que cresce com as falhas do último minuto e não tranca ninguém. À parte, o teto de conexões
//! por origem no minuto, com ou sem senha: cada uma custa uma frente nova e eventos ao agente. E as vagas
//! de quem ainda não autenticou (`Pending`).

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::rc::Rc;
use std::time::{Duration, Instant};

use tokio::sync::Notify;

/// Falhas seguidas antes da primeira espera: quem errou a senha uma ou duas vezes não espera.
const FREE_FAILURES: u32 = 3;
const MAX_BLOCK: Duration = Duration::from_secs(300);
/// Origem sem falha nova por esse tempo volta do zero.
const FORGET_AFTER: Duration = Duration::from_secs(3600);
/// Teto da tabela: origens forjadas aos milhares não esgotam a memória.
const MAX_ORIGINS: usize = 4096;
const GLOBAL_WINDOW: Duration = Duration::from_secs(60);
/// Falhas de todas as origens na janela antes de o atraso começar: o titular que erra a senha não espera.
const GLOBAL_FREE: usize = 10;
const DELAY_STEP: Duration = Duration::from_millis(500);
const MAX_DELAY: Duration = Duration::from_secs(10);
/// O atraso chega ao teto bem antes disso.
const MAX_RECENT: usize = 64;
const RATE_WINDOW: Duration = Duration::from_secs(60);
/// Bem acima do que o titular faz: o mstsc reconecta sozinho até 20 vezes.
const RATE_MAX: u32 = 30;
/// Conexões simultâneas antes da autenticação, somadas todas as portas, e as de uma mesma origem: quem
/// abre conexões e não fala nada não toma as vagas do titular, e uma origem sozinha não toma nem a
/// maioria.
const MAX_PENDING: usize = 8;
const PENDING_PER_ORIGIN: usize = 2;

/// IPv4, ou o prefixo /64 do IPv6: uma rede IPv6 doméstica tem endereços de sobra para trocar a
/// cada tentativa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Origin(IpAddr);

impl Origin {
    pub fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self(ip),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self(IpAddr::V4(v4)),
                None => {
                    let mut segments = v6.segments();
                    segments[4..].fill(0);
                    Self(IpAddr::V6(Ipv6Addr::from(segments)))
                }
            },
        }
    }
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            IpAddr::V4(ip) => write!(f, "{ip}"),
            IpAddr::V6(ip) => write!(f, "{ip}/64"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    failures: u32,
    blocked_until: Option<Instant>,
    last_failure: Instant,
}

#[derive(Debug, Default)]
pub struct FailureLimit {
    origins: HashMap<Origin, Entry>,
    /// As falhas mais recentes de todas as origens, da mais velha à mais nova.
    recent: VecDeque<Instant>,
}

impl FailureLimit {
    /// Quanto falta para a origem poder tentar de novo.
    pub fn blocked(&self, origin: Origin, now: Instant) -> Option<Duration> {
        let until = self.origins.get(&origin)?.blocked_until?;
        until.checked_duration_since(now).filter(|d| !d.is_zero())
    }

    /// Espera antes de uma conferência, pelas falhas de todas as origens no último minuto.
    pub fn delay(&mut self, now: Instant) -> Duration {
        while self
            .recent
            .front()
            .is_some_and(|&at| now.saturating_duration_since(at) >= GLOBAL_WINDOW)
        {
            self.recent.pop_front();
        }
        let excess = self.recent.len().saturating_sub(GLOBAL_FREE);
        DELAY_STEP
            .saturating_mul(u32::try_from(excess).unwrap_or(u32::MAX))
            .min(MAX_DELAY)
    }

    /// Senha recusada, ou vaga ocupada até o prazo sem autenticar. Devolve a espera nova, se a falha
    /// abriu uma.
    pub fn failed(&mut self, origin: Origin, now: Instant) -> Option<Duration> {
        if self.recent.len() == MAX_RECENT {
            self.recent.pop_front();
        }
        self.recent.push_back(now);
        if !self.origins.contains_key(&origin) {
            self.make_room(now);
        }
        let entry = self.origins.entry(origin).or_insert(Entry {
            failures: 0,
            blocked_until: None,
            last_failure: now,
        });
        if now.duration_since(entry.last_failure) > FORGET_AFTER {
            entry.failures = 0;
        }
        entry.failures = entry.failures.saturating_add(1);
        entry.last_failure = now;
        let extra = entry
            .failures
            .checked_sub(FREE_FAILURES)
            .filter(|&n| n > 0)?;
        // 2 s na primeira espera, dobrando até o teto.
        let block = Duration::from_secs(1u64 << extra.min(16)).min(MAX_BLOCK);
        entry.blocked_until = Some(now + block);
        Some(block)
    }

    /// Senha certa zera a contagem da origem.
    pub fn succeeded(&mut self, origin: Origin) {
        self.origins.remove(&origin);
    }

    /// Alvo de fuzzing (T-195): o teto da tabela.
    #[cfg(fuzzing)]
    pub fn tracked(&self) -> usize {
        self.origins.len()
    }

    fn make_room(&mut self, now: Instant) {
        if self.origins.len() < MAX_ORIGINS {
            return;
        }
        self.origins.retain(|_, e| {
            now.duration_since(e.last_failure) <= FORGET_AFTER
                || e.blocked_until.is_some_and(|until| until > now)
        });
        if self.origins.len() >= MAX_ORIGINS
            && let Some(oldest) = self
                .origins
                .iter()
                .min_by_key(|(_, e)| e.last_failure)
                .map(|(origin, _)| *origin)
        {
            self.origins.remove(&oldest);
        }
    }
}

/// Conexões aceitas por origem numa janela fixa.
#[derive(Debug, Default)]
pub struct ConnectionRate {
    origins: HashMap<Origin, Window>,
}

#[derive(Debug, Clone, Copy)]
struct Window {
    start: Instant,
    count: u32,
}

impl ConnectionRate {
    /// Conta a conexão; `false` quando a origem passou do teto na janela.
    pub fn admit(&mut self, origin: Origin, now: Instant) -> bool {
        if !self.origins.contains_key(&origin) && self.origins.len() >= MAX_ORIGINS {
            self.origins
                .retain(|_, w| now.saturating_duration_since(w.start) < RATE_WINDOW);
            if self.origins.len() >= MAX_ORIGINS
                && let Some(oldest) = self
                    .origins
                    .iter()
                    .min_by_key(|(_, w)| w.start)
                    .map(|(origin, _)| *origin)
            {
                self.origins.remove(&oldest);
            }
        }
        let window = self.origins.entry(origin).or_insert(Window {
            start: now,
            count: 0,
        });
        if now.saturating_duration_since(window.start) >= RATE_WINDOW {
            *window = Window {
                start: now,
                count: 0,
            };
        }
        window.count = window.count.saturating_add(1);
        window.count <= RATE_MAX
    }
}

/// Vaga de quem ainda não autenticou, dividida entre a conexão e a tabela.
#[derive(Debug, Clone)]
pub struct Claim {
    id: u64,
    origin: Origin,
    /// Desde quando a conexão, com o handshake TLS já assinado, espera o cliente chegar à conferência
    /// do CredSSP.
    pub quiet: Rc<Cell<Option<Instant>>>,
    /// Avisada quando a vaga vai para outra conexão.
    pub evicted: Rc<Notify>,
}

/// Vagas de quem ainda não autenticou. Com elas cheias, a conexão parada depois da assinatura do
/// handshake há `grace` ou mais cede a vaga à que chega: sem isso, assinar o handshake e se calar
/// seguraria a vaga até o prazo da autenticação. Quem para ali para digitar a senha (FreeRDP, Remmina)
/// só perde a conexão com as vagas tomadas.
#[derive(Debug)]
pub struct Pending {
    grace: Duration,
    next: u64,
    claims: Vec<Claim>,
}

impl Pending {
    pub fn new(grace: Duration) -> Self {
        Self {
            grace,
            next: 0,
            claims: Vec::new(),
        }
    }

    /// `None` sem vaga no total ou na origem, mesmo depois de tirar as conexões paradas que ajudariam.
    pub fn take(&mut self, origin: Origin, now: Instant) -> Option<Claim> {
        if !self.fits(origin) {
            let everywhere = self.claims.len() >= MAX_PENDING;
            let grace = self.grace;
            self.claims.retain(|claim| {
                let stalled = claim
                    .quiet
                    .get()
                    .is_some_and(|since| now.saturating_duration_since(since) >= grace);
                let evict = stalled && (everywhere || claim.origin == origin);
                if evict {
                    claim.evicted.notify_one();
                }
                !evict
            });
            if !self.fits(origin) {
                return None;
            }
        }
        self.next += 1;
        let claim = Claim {
            id: self.next,
            origin,
            quiet: Rc::default(),
            evicted: Rc::default(),
        };
        self.claims.push(claim.clone());
        Some(claim)
    }

    /// A vaga cedida já saiu da tabela.
    pub fn release(&mut self, claim: &Claim) {
        self.claims.retain(|c| c.id != claim.id);
    }

    fn fits(&self, origin: Origin) -> bool {
        self.claims.len() < MAX_PENDING
            && self.claims.iter().filter(|c| c.origin == origin).count() < PENDING_PER_ORIGIN
    }
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt as _;

    use super::*;

    fn ip(text: &str) -> Origin {
        Origin::of(text.parse().unwrap())
    }

    #[test]
    fn waits_grow_after_the_free_failures_and_reset_on_success() {
        let mut limit = FailureLimit::default();
        let origin = ip("10.0.0.7");
        let now = Instant::now();
        for _ in 0..FREE_FAILURES {
            assert_eq!(limit.failed(origin, now), None);
            assert_eq!(limit.blocked(origin, now), None);
        }
        assert_eq!(limit.failed(origin, now), Some(Duration::from_secs(2)));
        assert_eq!(
            limit.blocked(origin, now + Duration::from_secs(1)),
            Some(Duration::from_secs(1))
        );
        assert_eq!(limit.blocked(origin, now + Duration::from_secs(2)), None);
        assert_eq!(limit.failed(origin, now), Some(Duration::from_secs(4)));
        for _ in 0..20 {
            limit.failed(origin, now);
        }
        assert_eq!(limit.blocked(origin, now), Some(MAX_BLOCK));
        assert_eq!(limit.blocked(ip("10.0.0.8"), now), None);
        limit.succeeded(origin);
        assert_eq!(limit.blocked(origin, now), None);
        assert_eq!(limit.failed(origin, now), None);
    }

    #[test]
    fn old_failures_are_forgotten() {
        let mut limit = FailureLimit::default();
        let origin = ip("10.0.0.7");
        let start = Instant::now();
        for _ in 0..FREE_FAILURES {
            limit.failed(origin, start);
        }
        let later = start + FORGET_AFTER + Duration::from_secs(1);
        assert_eq!(limit.failed(origin, later), None);
    }

    #[test]
    fn ipv6_counts_by_prefix_and_mapped_ipv4_as_ipv4() {
        assert_eq!(ip("2001:db8:1:2::1"), ip("2001:db8:1:2:ffff::9"));
        assert_ne!(ip("2001:db8:1:2::1"), ip("2001:db8:1:3::1"));
        assert_eq!(ip("::ffff:10.0.0.7"), ip("10.0.0.7"));
        assert_eq!(ip("2001:db8:1:2::1").to_string(), "2001:db8:1:2::/64");
    }

    #[test]
    fn failures_from_many_origins_slow_everyone_without_locking_anyone() {
        let mut limit = FailureLimit::default();
        let now = Instant::now();
        let origin = |n: usize| Origin::of(IpAddr::from([10, 0, 0, u8::try_from(n).unwrap()]));
        for n in 0..GLOBAL_FREE {
            limit.failed(origin(n), now);
        }
        assert_eq!(limit.delay(now), Duration::ZERO);
        for n in GLOBAL_FREE..GLOBAL_FREE + 4 {
            limit.failed(origin(n), now);
        }
        assert_eq!(limit.delay(now), DELAY_STEP * 4);
        for n in 0..200 {
            limit.failed(origin(n % 250), now);
        }
        assert_eq!(limit.delay(now), MAX_DELAY);
        assert!(limit.recent.len() <= MAX_RECENT);
        assert_eq!(limit.blocked(origin(5), now), None);
        assert_eq!(limit.delay(now + GLOBAL_WINDOW), Duration::ZERO);
    }

    #[test]
    fn table_has_a_ceiling() {
        let mut limit = FailureLimit::default();
        let now = Instant::now();
        for n in 0..u32::try_from(MAX_ORIGINS + 10).unwrap() {
            limit.failed(Origin::of(IpAddr::from(n.to_be_bytes())), now);
        }
        assert!(limit.origins.len() <= MAX_ORIGINS);
    }

    #[test]
    fn connections_per_origin_have_a_ceiling_per_window() {
        let mut rate = ConnectionRate::default();
        let origin = ip("10.0.0.7");
        let start = Instant::now();
        for _ in 0..RATE_MAX {
            assert!(rate.admit(origin, start));
        }
        assert!(!rate.admit(origin, start + Duration::from_secs(59)));
        assert!(rate.admit(ip("10.0.0.8"), start));
        assert!(rate.admit(origin, start + RATE_WINDOW));
        for n in 0..u32::try_from(MAX_ORIGINS + 10).unwrap() {
            rate.admit(Origin::of(IpAddr::from(n.to_be_bytes())), start);
        }
        assert!(rate.origins.len() <= MAX_ORIGINS);
    }

    const GRACE: Duration = Duration::from_secs(10);

    fn evicted(claim: &Claim) -> bool {
        claim.evicted.notified().now_or_never().is_some()
    }

    /// Quatro origens com duas conexões cada enchem as vagas. A conexão que chega só toma a vaga de
    /// uma parada depois da assinatura há o prazo inteiro; a que está no meio do CredSSP fica.
    #[test]
    fn full_slots_go_only_to_connections_stalled_after_the_handshake() {
        let mut pending = Pending::new(GRACE);
        let now = Instant::now();
        let origin = |n: u8| Origin::of(IpAddr::from([10, 0, 0, n]));
        let claims: Vec<Claim> = (1..=4)
            .flat_map(|n| [n, n])
            .map(|n| pending.take(origin(n), now).unwrap())
            .collect();
        assert!(pending.take(origin(9), now).is_none());
        claims[0].quiet.set(Some(now));
        assert!(pending.take(origin(9), now + GRACE / 2).is_none());
        assert!(!evicted(&claims[0]));
        let late = now + GRACE;
        let taken = pending.take(origin(9), late);
        assert!(taken.is_some());
        assert!(evicted(&claims[0]));
        assert!(claims[1..].iter().all(|claim| !evicted(claim)));
        // A conexão cortada solta a vaga que já não tinha: nenhuma sobra para a próxima.
        pending.release(&claims[0]);
        assert!(pending.take(origin(10), late).is_none());
        pending.release(&taken.unwrap());
        assert!(pending.take(origin(10), late).is_some());
    }

    /// Sem a origem caber, só as paradas dela cedem: a das outras não ajudaria.
    #[test]
    fn a_full_origin_takes_back_only_its_own_stalled_slot() {
        let mut pending = Pending::new(GRACE);
        let now = Instant::now();
        let (mine, other) = (ip("10.0.0.7"), ip("10.0.0.8"));
        let theirs = pending.take(other, now).unwrap();
        let first = pending.take(mine, now).unwrap();
        let _second = pending.take(mine, now).unwrap();
        theirs.quiet.set(Some(now));
        assert!(pending.take(mine, now + GRACE).is_none());
        assert!(!evicted(&theirs));
        first.quiet.set(Some(now));
        assert!(pending.take(mine, now + GRACE).is_some());
        assert!(evicted(&first));
        assert!(!evicted(&theirs));
    }
}
