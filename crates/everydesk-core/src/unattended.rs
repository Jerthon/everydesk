use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

pub use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::reason::ReasonCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    pub const fn previous(self) -> Self {
        match self {
            Self::Mon => Self::Sun,
            Self::Tue => Self::Mon,
            Self::Wed => Self::Tue,
            Self::Thu => Self::Wed,
            Self::Fri => Self::Thu,
            Self::Sat => Self::Fri,
            Self::Sun => Self::Sat,
        }
    }

    /// Converte o padrão ISO (segunda = 1).
    pub fn from_iso(day: u8) -> Option<Self> {
        Some(match day {
            1 => Self::Mon,
            2 => Self::Tue,
            3 => Self::Wed,
            4 => Self::Thu,
            5 => Self::Fri,
            6 => Self::Sat,
            7 => Self::Sun,
            _ => return None,
        })
    }
}

/// Minuto do dia (0..1440), serializado como `HH:MM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MinuteOfDay(u16);

impl MinuteOfDay {
    pub fn new(hour: u8, minute: u8) -> Option<Self> {
        (hour < 24 && minute < 60).then(|| Self(u16::from(hour) * 60 + u16::from(minute)))
    }

    pub const fn get(self) -> u16 {
        self.0
    }

    pub const MIDNIGHT: Self = Self(0);
}

impl fmt::Display for MinuteOfDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.0 / 60, self.0 % 60)
    }
}

impl FromStr for MinuteOfDay {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (h, m) = s
            .trim()
            .split_once(':')
            .ok_or_else(|| format!("horário inválido: {s}"))?;
        let hour: u8 = h.parse().map_err(|_| format!("hora inválida: {s}"))?;
        let minute: u8 = m.parse().map_err(|_| format!("minuto inválido: {s}"))?;
        Self::new(hour, minute).ok_or_else(|| format!("horário fora do intervalo: {s}"))
    }
}

impl Serialize for MinuteOfDay {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MinuteOfDay {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// Janela de acesso; `end < start` atravessa a meia-noite e `start == end` cobre o dia inteiro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeWindow {
    pub days: Vec<Weekday>,
    pub start: MinuteOfDay,
    pub end: MinuteOfDay,
}

impl TimeWindow {
    pub fn contains(&self, day: Weekday, minute: MinuteOfDay) -> bool {
        let has = |d: Weekday| self.days.contains(&d);
        if self.start == self.end {
            has(day)
        } else if self.start < self.end {
            has(day) && minute >= self.start && minute < self.end
        } else {
            (has(day) && minute >= self.start) || (has(day.previous()) && minute < self.end)
        }
    }
}

/// Registro verificável do aceite explícito do administrador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acknowledgement {
    pub by_uid: u32,
    pub by_name: String,
    pub at_unix: i64,
    pub text_version: String,
    pub text_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnattendedError {
    #[error("habilitar exige o aceite explícito registrado")]
    MissingAcknowledgement,
    #[error("habilitar exige ao menos um titular autorizado (UID ou grupo)")]
    NoPrincipals,
    #[error("janela de horário sem dias")]
    EmptyWindow,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnattendedConfig {
    pub enabled: bool,
    #[serde(default)]
    pub acknowledgement: Option<Acknowledgement>,
    #[serde(default)]
    pub allowed_uids: Vec<u32>,
    #[serde(default)]
    pub allowed_gids: Vec<u32>,
    #[serde(default)]
    pub source_networks: Vec<IpNet>,
    #[serde(default)]
    pub time_windows: Vec<TimeWindow>,
}

#[derive(Debug, Clone)]
pub struct AccessRequest<'a> {
    pub uid: u32,
    pub gids: &'a [u32],
    pub source: Option<IpAddr>,
    pub weekday: Weekday,
    pub minute: MinuteOfDay,
}

impl UnattendedConfig {
    pub fn validate(&self) -> Result<(), UnattendedError> {
        if self.time_windows.iter().any(|w| w.days.is_empty()) {
            return Err(UnattendedError::EmptyWindow);
        }
        if !self.enabled {
            return Ok(());
        }
        if self.acknowledgement.is_none() {
            return Err(UnattendedError::MissingAcknowledgement);
        }
        if self.allowed_uids.is_empty() && self.allowed_gids.is_empty() {
            return Err(UnattendedError::NoPrincipals);
        }
        Ok(())
    }

    /// Guarda G3 (rede de origem). Origem desconhecida é negada: sem ela não há como aplicar a regra de rede.
    pub fn authorize(&self, req: &AccessRequest<'_>) -> Result<(), ReasonCode> {
        self.authorize_with_grant(req, false)
    }

    /// `granted`: a origem tem liberação do Control Plane (§8.5). Ela substitui só a regra de rede;
    /// titular, aceite e janela de horário continuam valendo, porque são a política local do dono.
    pub fn authorize_with_grant(
        &self,
        req: &AccessRequest<'_>,
        granted: bool,
    ) -> Result<(), ReasonCode> {
        if !self.enabled || self.acknowledgement.is_none() {
            return Err(ReasonCode::PolUnattendedDisabled);
        }
        let principal_ok = self.allowed_uids.contains(&req.uid)
            || req.gids.iter().any(|g| self.allowed_gids.contains(g));
        if !principal_ok {
            return Err(ReasonCode::PolDenied);
        }
        // Backend em socket dual-stack (KRdp) reporta o IPv4 do cliente como `::ffff:a.b.c.d`, que nenhuma
        // rede IPv4 configurada contém (visto em VM).
        let Some(source) = req.source.map(canonical) else {
            return Err(ReasonCode::PolDenied);
        };
        let source_ok = if granted {
            true
        } else if self.source_networks.is_empty() {
            is_private_or_local(source)
        } else {
            self.source_networks.iter().any(|net| net.contains(&source))
        };
        if !source_ok {
            return Err(ReasonCode::PolDenied);
        }
        if !self.time_windows.is_empty()
            && !self
                .time_windows
                .iter()
                .any(|w| w.contains(req.weekday, req.minute))
        {
            return Err(ReasonCode::PolDenied);
        }
        Ok(())
    }
}

/// Liberação temporária de uma origem pelo Control Plane (`dynamic_grant`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceGrant {
    pub session_id: String,
    pub source: IpAddr,
    pub port: u16,
    pub valid_until_unix: i64,
}

impl SourceGrant {
    /// Conexão nova só entra dentro da validade. Sessão já admitida segue até revogação explícita:
    /// a validade limita a abertura do firewall, não a duração da sessão.
    pub fn admits(&self, source: IpAddr, port: u16, now_unix: i64, admission: bool) -> bool {
        canonical(self.source) == canonical(source)
            && self.port == port
            && (!admission || now_unix < self.valid_until_unix)
    }
}

/// Backend em socket dual-stack reporta IPv4 como `::ffff:a.b.c.d`; o CP manda o IPv4 puro.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Faixas aceitas quando não há redes configuradas; espelho de [`is_private_or_local`] para o firewall.
pub fn default_source_networks() -> Vec<IpNet> {
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    ]
    .iter()
    .filter_map(|n| n.parse().ok())
    .collect()
}

/// Sem redes configuradas, só origens de LAN/VPN são aceitas (SEC-02); inclui 100.64/10 usado por Headscale.
pub fn is_private_or_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_or_local(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_stack_mapped_source_matches_ipv4_network() {
        let cfg = UnattendedConfig {
            enabled: true,
            acknowledgement: Some(ack()),
            allowed_uids: vec![1000],
            source_networks: vec!["10.0.2.0/24".parse().unwrap()],
            ..Default::default()
        };
        let request = |source: &str| AccessRequest {
            uid: 1000,
            gids: &[],
            source: Some(source.parse().unwrap()),
            weekday: Weekday::Mon,
            minute: MinuteOfDay::new(10, 0).unwrap(),
        };
        assert_eq!(cfg.authorize(&request("::ffff:10.0.2.2")), Ok(()));
        assert_eq!(
            cfg.authorize(&request("::ffff:192.0.2.1")),
            Err(ReasonCode::PolDenied)
        );
    }

    fn ack() -> Acknowledgement {
        Acknowledgement {
            by_uid: 0,
            by_name: "admin".into(),
            at_unix: 1_795_000_000,
            text_version: "1".into(),
            text_sha256: "00".repeat(32),
        }
    }

    fn enabled() -> UnattendedConfig {
        UnattendedConfig {
            enabled: true,
            acknowledgement: Some(ack()),
            allowed_uids: vec![1000],
            ..Default::default()
        }
    }

    fn req(uid: u32, source: &str) -> AccessRequest<'static> {
        AccessRequest {
            uid,
            gids: &[],
            source: Some(source.parse().unwrap()),
            weekday: Weekday::Wed,
            minute: MinuteOfDay::new(10, 0).unwrap(),
        }
    }

    #[test]
    fn disabled_denies_everything() {
        let cfg = UnattendedConfig::default();
        assert_eq!(
            cfg.authorize(&req(1000, "192.168.0.5")),
            Err(ReasonCode::PolUnattendedDisabled)
        );
    }

    #[test]
    fn enabling_requires_ack_and_principal() {
        let mut cfg = enabled();
        cfg.acknowledgement = None;
        assert_eq!(cfg.validate(), Err(UnattendedError::MissingAcknowledgement));
        let mut cfg = enabled();
        cfg.allowed_uids.clear();
        assert_eq!(cfg.validate(), Err(UnattendedError::NoPrincipals));
    }

    #[test]
    fn grant_replaces_only_the_network_rule() {
        let cfg = enabled();
        assert!(
            cfg.authorize_with_grant(&req(1000, "203.0.113.9"), true)
                .is_ok()
        );
        assert_eq!(
            cfg.authorize_with_grant(&req(1001, "203.0.113.9"), true),
            Err(ReasonCode::PolDenied)
        );
        let off = UnattendedConfig::default();
        assert_eq!(
            off.authorize_with_grant(&req(1000, "203.0.113.9"), true),
            Err(ReasonCode::PolUnattendedDisabled)
        );
        let mut windowed = enabled();
        windowed.time_windows = vec![TimeWindow {
            days: vec![Weekday::Sat],
            start: MinuteOfDay::new(8, 0).unwrap(),
            end: MinuteOfDay::new(9, 0).unwrap(),
        }];
        assert_eq!(
            windowed.authorize_with_grant(&req(1000, "203.0.113.9"), true),
            Err(ReasonCode::PolDenied)
        );
    }

    #[test]
    fn grant_admits_new_connections_only_while_valid() {
        let grant = SourceGrant {
            session_id: "s".into(),
            source: "203.0.113.9".parse().unwrap(),
            port: 3389,
            valid_until_unix: 1_000,
        };
        let mapped: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
        assert!(grant.admits(mapped, 3389, 999, true));
        assert!(!grant.admits(mapped, 3389, 1_000, true));
        assert!(grant.admits(mapped, 3389, 5_000, false));
        assert!(!grant.admits(mapped, 3390, 999, true));
        assert!(!grant.admits("203.0.113.8".parse().unwrap(), 3389, 999, true));
    }

    #[test]
    fn default_networks_match_private_predicate() {
        for net in default_source_networks() {
            assert!(is_private_or_local(net.network()), "{net}");
        }
    }

    #[test]
    fn default_networks_accept_only_lan_vpn() {
        let cfg = enabled();
        assert!(cfg.authorize(&req(1000, "10.1.2.3")).is_ok());
        assert!(cfg.authorize(&req(1000, "100.64.10.2")).is_ok());
        assert!(cfg.authorize(&req(1000, "fd00::1")).is_ok());
        assert_eq!(
            cfg.authorize(&req(1000, "203.0.113.9")),
            Err(ReasonCode::PolDenied)
        );
    }

    #[test]
    fn unknown_principal_or_source_is_denied() {
        let cfg = enabled();
        assert_eq!(
            cfg.authorize(&req(1001, "10.1.2.3")),
            Err(ReasonCode::PolDenied)
        );
        let mut r = req(1000, "10.1.2.3");
        r.source = None;
        assert_eq!(cfg.authorize(&r), Err(ReasonCode::PolDenied));
    }

    #[test]
    fn explicit_networks_replace_default() {
        let mut cfg = enabled();
        cfg.source_networks = vec!["198.51.100.0/24".parse().unwrap()];
        assert!(cfg.authorize(&req(1000, "198.51.100.7")).is_ok());
        assert_eq!(
            cfg.authorize(&req(1000, "10.0.0.1")),
            Err(ReasonCode::PolDenied)
        );
    }

    #[test]
    fn overnight_window_spans_midnight() {
        let w = TimeWindow {
            days: vec![Weekday::Fri],
            start: "22:00".parse().unwrap(),
            end: "06:00".parse().unwrap(),
        };
        assert!(w.contains(Weekday::Fri, "23:30".parse().unwrap()));
        assert!(w.contains(Weekday::Sat, "05:59".parse().unwrap()));
        assert!(!w.contains(Weekday::Sat, "06:00".parse().unwrap()));
        assert!(!w.contains(Weekday::Thu, "23:30".parse().unwrap()));
    }

    #[test]
    fn window_restricts_access() {
        let mut cfg = enabled();
        cfg.time_windows = vec![TimeWindow {
            days: vec![Weekday::Mon],
            start: "08:00".parse().unwrap(),
            end: "18:00".parse().unwrap(),
        }];
        assert_eq!(
            cfg.authorize(&req(1000, "10.0.0.1")),
            Err(ReasonCode::PolDenied)
        );
    }
}
