//! Regras do Firewall do Windows no formato persistido no registro
//! (`v2.xx|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|…|`).

use serde::Serialize;

const TCP: u16 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Domain,
    Private,
    Public,
}

impl Profile {
    pub const ALL: [Profile; 3] = [Profile::Domain, Profile::Private, Profile::Public];

    pub fn label(self) -> &'static str {
        match self {
            Profile::Domain => "Domínio",
            Profile::Private => "Privado",
            Profile::Public => "Público",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "domain" => Some(Profile::Domain),
            "private" => Some(Profile::Private),
            "public" => Some(Profile::Public),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    Block,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub active: bool,
    pub action: Action,
    pub inbound: bool,
    /// `None` = qualquer protocolo.
    pub protocol: Option<u16>,
    /// `None` = qualquer porta; palavras-chave (`RPC`, `Teredo`…) não entram na lista numérica.
    pub local_ports: Option<Vec<(u16, u16)>>,
    /// Vazio = todos os perfis.
    pub profiles: Vec<Profile>,
    pub app: Option<String>,
    pub service: Option<String>,
}

impl Rule {
    pub fn parse(raw: &str) -> Option<Rule> {
        let mut rule = Rule {
            active: false,
            action: Action::Other,
            inbound: false,
            protocol: None,
            local_ports: None,
            profiles: Vec::new(),
            app: None,
            service: None,
        };
        let mut recognized = false;
        for (key, value) in raw.split('|').filter_map(|field| field.split_once('=')) {
            recognized = true;
            match key {
                "Active" => rule.active = value.eq_ignore_ascii_case("TRUE"),
                "Action" => {
                    rule.action = match value.to_ascii_lowercase().as_str() {
                        "allow" => Action::Allow,
                        "block" => Action::Block,
                        _ => Action::Other,
                    }
                }
                "Dir" => rule.inbound = value.eq_ignore_ascii_case("In"),
                "Protocol" => rule.protocol = value.parse().ok(),
                "Profile" => rule.profiles.extend(Profile::parse(value)),
                "App" => rule.app = Some(value.to_owned()),
                "Svc" => rule.service = Some(value.to_owned()),
                key if key == "LPort" || key.starts_with("LPort2_") => {
                    let ports = rule.local_ports.get_or_insert_with(Vec::new);
                    ports.extend(value.split(',').filter_map(parse_port_range));
                }
                _ => {}
            }
        }
        recognized.then_some(rule)
    }

    /// O RDP nativo escuta no svchost do TermService: regras de outros executáveis não o alcançam.
    pub fn applies_to_rdp(&self, profile: Profile, port: u16) -> bool {
        self.active
            && self.inbound
            && self.protocol.is_none_or(|protocol| protocol == TCP)
            && (self.profiles.is_empty() || self.profiles.contains(&profile))
            && self.local_ports.as_ref().is_none_or(|ranges| {
                ranges
                    .iter()
                    .any(|&(first, last)| (first..=last).contains(&port))
            })
            && self
                .app
                .as_deref()
                .is_none_or(|app| app.to_ascii_lowercase().ends_with("\\svchost.exe"))
            && self
                .service
                .as_deref()
                .is_none_or(|service| service == "*" || service.eq_ignore_ascii_case("termservice"))
    }
}

fn parse_port_range(value: &str) -> Option<(u16, u16)> {
    match value.split_once('-') {
        Some((first, last)) => Some((first.trim().parse().ok()?, last.trim().parse().ok()?)),
        None => {
            let port = value.trim().parse().ok()?;
            Some((port, port))
        }
    }
}

/// Regra de bloqueio prevalece sobre liberação, como no próprio Firewall do Windows.
pub fn port_open(firewall_enabled: bool, rules: &[Rule], profile: Profile, port: u16) -> bool {
    if !firewall_enabled {
        return true;
    }
    let mut allowed = false;
    for rule in rules
        .iter()
        .filter(|rule| rule.applies_to_rdp(profile, port))
    {
        match rule.action {
            Action::Block => return false,
            Action::Allow => allowed = true,
            Action::Other => {}
        }
    }
    allowed
}

#[cfg(test)]
mod tests {
    use super::*;

    const RDP_TCP_DISABLED: &str = r"v2.33|Action=Allow|Active=FALSE|Dir=In|Protocol=6|LPort=3389|App=%SystemRoot%\system32\svchost.exe|Svc=termservice|Name=@FirewallAPI.dll,-28775|Desc=@FirewallAPI.dll,-28756|EmbedCtxt=@FirewallAPI.dll,-28752|";
    const RDP_UDP: &str = r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=3389|App=%SystemRoot%\system32\svchost.exe|Svc=termservice|Name=@FirewallAPI.dll,-28776|";
    const SHADOW: &str = r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=%SystemRoot%\system32\RdpSa.exe|Name=@FirewallAPI.dll,-28778|Edge=TRUE|Defer=App|";

    fn enabled(raw: &str) -> String {
        raw.replace("Active=FALSE", "Active=TRUE")
    }

    fn parse_all(raw: &[&str]) -> Vec<Rule> {
        raw.iter().filter_map(|rule| Rule::parse(rule)).collect()
    }

    #[test]
    fn parses_builtin_remote_desktop_rule() {
        let rule = Rule::parse(RDP_TCP_DISABLED).unwrap();
        assert!(!rule.active);
        assert!(rule.inbound);
        assert_eq!(rule.action, Action::Allow);
        assert_eq!(rule.protocol, Some(6));
        assert_eq!(rule.local_ports, Some(vec![(3389, 3389)]));
        assert!(rule.profiles.is_empty());
        assert_eq!(rule.service.as_deref(), Some("termservice"));
    }

    #[test]
    fn ignores_garbage() {
        assert_eq!(Rule::parse(""), None);
        assert_eq!(Rule::parse("v2.33|"), None);
    }

    #[test]
    fn disabled_builtin_rule_keeps_port_closed() {
        let rules = parse_all(&[RDP_TCP_DISABLED, RDP_UDP, SHADOW]);
        for profile in Profile::ALL {
            assert!(!port_open(true, &rules, profile, 3389));
        }
    }

    #[test]
    fn enabled_rule_without_profile_opens_every_profile() {
        let rules = parse_all(&[&enabled(RDP_TCP_DISABLED)]);
        for profile in Profile::ALL {
            assert!(port_open(true, &rules, profile, 3389));
        }
        assert!(!port_open(true, &rules, Profile::Domain, 3390));
    }

    #[test]
    fn profile_restriction_is_respected() {
        let raw =
            enabled(RDP_TCP_DISABLED).replace("|LPort=", "|Profile=Domain|Profile=Private|LPort=");
        let rules = parse_all(&[&raw]);
        assert!(port_open(true, &rules, Profile::Domain, 3389));
        assert!(port_open(true, &rules, Profile::Private, 3389));
        assert!(!port_open(true, &rules, Profile::Public, 3389));
    }

    #[test]
    fn block_rule_wins_over_allow() {
        let block = "v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=3389|Profile=Public|Name=Bloqueio|";
        let rules = parse_all(&[&enabled(RDP_TCP_DISABLED), block]);
        assert!(port_open(true, &rules, Profile::Private, 3389));
        assert!(!port_open(true, &rules, Profile::Public, 3389));
    }

    #[test]
    fn other_applications_and_protocols_do_not_count() {
        let rules = parse_all(&[SHADOW, RDP_UDP]);
        assert!(!port_open(true, &rules, Profile::Private, 3389));

        let other_service = enabled(RDP_TCP_DISABLED).replace("Svc=termservice", "Svc=sshd");
        assert!(!port_open(
            true,
            &parse_all(&[&other_service]),
            Profile::Private,
            3389
        ));
    }

    #[test]
    fn ranges_keywords_and_any_port() {
        let range = "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3000-4000|";
        assert!(port_open(true, &parse_all(&[range]), Profile::Public, 3389));

        let keyword = "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=RPC|";
        assert!(!port_open(
            true,
            &parse_all(&[keyword]),
            Profile::Public,
            3389
        ));

        let any = "v2.33|Action=Allow|Active=TRUE|Dir=In|Name=Tudo|";
        assert!(port_open(true, &parse_all(&[any]), Profile::Public, 3389));

        let outbound = "v2.33|Action=Allow|Active=TRUE|Dir=Out|Protocol=6|LPort=3389|";
        assert!(!port_open(
            true,
            &parse_all(&[outbound]),
            Profile::Public,
            3389
        ));
    }

    #[test]
    fn disabled_firewall_leaves_port_open() {
        assert!(port_open(false, &[], Profile::Public, 3389));
    }
}
