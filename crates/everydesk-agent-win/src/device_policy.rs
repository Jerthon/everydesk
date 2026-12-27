//! Políticas de dispositivo do servidor RDP (T-506): redirecionamentos e limites de sessão, com a
//! origem de cada bloqueio (GPO ou configuração local). O cliente já sabe quando quem bloqueia é a
//! política dele; este relatório diferencia o lado do servidor sem jamais alterá-lo.

use std::fmt::Write as _;

use serde::Serialize;

use crate::diagnosis::{Finding, Setting, Severity, Source, unverified};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Redirection {
    Clipboard,
    Drives,
    AudioPlayback,
    AudioCapture,
    Camera,
    Printers,
    ComPorts,
    LptPorts,
    PlugAndPlay,
    SmartCard,
}

impl Redirection {
    pub const ALL: [Redirection; 10] = [
        Self::Clipboard,
        Self::Drives,
        Self::AudioPlayback,
        Self::AudioCapture,
        Self::Camera,
        Self::Printers,
        Self::ComPorts,
        Self::LptPorts,
        Self::PlugAndPlay,
        Self::SmartCard,
    ];

    /// Nome do valor em `Terminal Services` (GPO) e em `WinStations\RDP-Tcp` (local).
    pub const fn value_name(self) -> &'static str {
        match self {
            Self::Clipboard => "fDisableClip",
            Self::Drives => "fDisableCdm",
            // "Permitir redirecionamento de reprodução de áudio e vídeo".
            Self::AudioPlayback => "fDisableCam",
            Self::AudioCapture => "fDisableAudioCapture",
            Self::Camera => "fDisableCameraRedir",
            Self::Printers => "fDisableCpm",
            Self::ComPorts => "fDisableCcm",
            Self::LptPorts => "fDisableLPT",
            Self::PlugAndPlay => "fDisablePNPRedir",
            Self::SmartCard => "fEnableSmartCard",
        }
    }

    /// Todos são `fDisable*` (1 bloqueia), menos o cartão inteligente, em que 0 bloqueia.
    const fn blocks(self, raw: u32) -> bool {
        match self {
            Self::SmartCard => raw == 0,
            _ => raw != 0,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Clipboard => "área de transferência",
            Self::Drives => "unidades",
            Self::AudioPlayback => "áudio do host",
            Self::AudioCapture => "microfone",
            Self::Camera => "câmera",
            Self::Printers => "impressoras",
            Self::ComPorts => "portas COM",
            Self::LptPorts => "portas LPT",
            Self::PlugAndPlay => "dispositivos Plug and Play",
            Self::SmartCard => "cartão inteligente",
        }
    }
}

/// Limites de sessão do servidor, em milissegundos como no registro (0 ou ausente = sem limite).
#[derive(Debug, Clone)]
pub struct SessionLimits {
    pub max_connection: Setting<u32>,
    pub max_idle: Setting<u32>,
    pub max_disconnection: Setting<u32>,
}

impl SessionLimits {
    pub const MAX_CONNECTION: &'static str = "MaxConnectionTime";
    pub const MAX_IDLE: &'static str = "MaxIdleTime";
    pub const MAX_DISCONNECTION: &'static str = "MaxDisconnectionTime";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedirectionFact {
    pub redirection: Redirection,
    pub allowed: Option<bool>,
    /// Ausente quando nenhum valor está configurado (padrão do Windows: permitido).
    pub source: Option<Source>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SessionLimitsFact {
    pub max_connection_minutes: Option<u32>,
    pub max_idle_minutes: Option<u32>,
    pub max_disconnection_minutes: Option<u32>,
    pub source: Option<Source>,
}

const POLICY_REMEDIATION: &str = "É política do domínio: o EveryDesk respeita e não altera. Se o \
                                  recurso for necessário, peça a liberação ao administrador do \
                                  domínio.";

pub fn evaluate_redirections(
    settings: &[(Redirection, Setting<u32>)],
    findings: &mut Vec<Finding>,
) -> Vec<RedirectionFact> {
    let mut facts = Vec::new();
    let mut by_policy = Vec::new();
    let mut by_local = Vec::new();
    let mut unreadable = Vec::new();
    for (redirection, setting) in settings {
        let fact = match setting.effective() {
            Ok(Some((raw, source))) => {
                let blocked = redirection.blocks(raw);
                if blocked {
                    match source {
                        Source::Policy => by_policy.push(redirection.label()),
                        Source::Local => by_local.push(redirection.label()),
                    }
                }
                RedirectionFact {
                    redirection: *redirection,
                    allowed: Some(!blocked),
                    source: Some(source),
                }
            }
            Ok(None) => RedirectionFact {
                redirection: *redirection,
                allowed: Some(true),
                source: None,
            },
            Err(_) => {
                unreadable.push(redirection.label());
                RedirectionFact {
                    redirection: *redirection,
                    allowed: None,
                    source: None,
                }
            }
        };
        facts.push(fact);
    }
    if !by_policy.is_empty() {
        findings.push(Finding {
            code: "ED-WIN-013",
            severity: Severity::Info,
            message: format!(
                "A política do domínio (GPO) bloqueia no servidor o redirecionamento de: {}.",
                by_policy.join(", ")
            ),
            remediation: POLICY_REMEDIATION.to_owned(),
        });
    }
    if !by_local.is_empty() {
        findings.push(Finding {
            code: "ED-WIN-014",
            severity: Severity::Info,
            message: format!(
                "A configuração local do servidor (RDP-Tcp) desativa o redirecionamento de: {}.",
                by_local.join(", ")
            ),
            remediation: "Quem administra o host decide; o agente não altera essa configuração."
                .to_owned(),
        });
    }
    if !unreadable.is_empty() {
        findings.push(unverified(
            "o redirecionamento de dispositivos",
            &format!("valores ilegíveis para {}", unreadable.join(", ")),
        ));
    }
    facts
}

fn minutes(raw: u32) -> Option<u32> {
    (raw > 0).then(|| raw.div_ceil(60_000))
}

pub fn evaluate_limits(limits: &SessionLimits, findings: &mut Vec<Finding>) -> SessionLimitsFact {
    let mut fact = SessionLimitsFact::default();
    let mut sources = Vec::new();
    let mut read = |setting: &Setting<u32>, what: &str| match setting.effective() {
        Ok(Some((raw, source))) => {
            let value = minutes(raw);
            if value.is_some() {
                sources.push(source);
            }
            value
        }
        Ok(None) => None,
        Err(err) => {
            findings.push(unverified(what, &err));
            None
        }
    };
    fact.max_connection_minutes = read(&limits.max_connection, "o limite de sessão ativa");
    fact.max_idle_minutes = read(&limits.max_idle, "o limite de sessão ociosa");
    fact.max_disconnection_minutes =
        read(&limits.max_disconnection, "o limite de sessão desconectada");
    // Qualquer limite vindo de GPO prevalece na mensagem: é o que o administrador do host não muda.
    fact.source = if sources.contains(&Source::Policy) {
        Some(Source::Policy)
    } else {
        sources.first().copied()
    };

    let mut parts = Vec::new();
    if let Some(value) = fact.max_connection_minutes {
        parts.push(format!("ativa {value} min"));
    }
    if let Some(value) = fact.max_idle_minutes {
        parts.push(format!("ociosa {value} min"));
    }
    if let Some(value) = fact.max_disconnection_minutes {
        parts.push(format!("desconectada {value} min"));
    }
    if !parts.is_empty() {
        let origin = match fact.source {
            Some(Source::Policy) => "política do domínio (GPO)",
            _ => "configuração local",
        };
        findings.push(Finding {
            code: "ED-WIN-015",
            severity: Severity::Info,
            message: format!(
                "O servidor encerra sessões por tempo ({origin}): {}.",
                parts.join(", ")
            ),
            remediation: "Esses limites valem além da expiração e da inatividade configuradas no \
                          EveryDesk; uma desconexão por tempo pode vir do servidor, não do cliente."
                .to_owned(),
        });
    }
    fact
}

pub fn render(redirections: &[RedirectionFact], limits: &SessionLimitsFact, out: &mut String) {
    out.push_str("\nRedirecionamento de dispositivos\n");
    for fact in redirections {
        let state = match (fact.allowed, fact.source) {
            (Some(true), _) => "permitido".to_owned(),
            (Some(false), Some(Source::Policy)) => "bloqueado por GPO".to_owned(),
            (Some(false), _) => "desativado localmente".to_owned(),
            (None, _) => "indeterminado".to_owned(),
        };
        let _ = writeln!(out, "  {:<26} {state}", fact.redirection.label());
    }
    out.push_str("\nLimites de sessão do servidor\n");
    let show =
        |value: Option<u32>| value.map_or_else(|| "sem limite".to_owned(), |m| format!("{m} min"));
    let _ = writeln!(
        out,
        "  {:<26} {}",
        "Sessão ativa",
        show(limits.max_connection_minutes)
    );
    let _ = writeln!(
        out,
        "  {:<26} {}",
        "Sessão ociosa",
        show(limits.max_idle_minutes)
    );
    let _ = writeln!(
        out,
        "  {:<26} {}",
        "Sessão desconectada",
        show(limits.max_disconnection_minutes)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none() -> Setting<u32> {
        Setting {
            local: Ok(None),
            policy: Ok(None),
        }
    }

    fn policy(value: u32) -> Setting<u32> {
        Setting {
            local: Ok(None),
            policy: Ok(Some(value)),
        }
    }

    fn local(value: u32) -> Setting<u32> {
        Setting {
            local: Ok(Some(value)),
            policy: Ok(None),
        }
    }

    fn all_default() -> Vec<(Redirection, Setting<u32>)> {
        Redirection::ALL.iter().map(|r| (*r, none())).collect()
    }

    #[test]
    fn defaults_allow_everything_without_findings() {
        let mut findings = Vec::new();
        let facts = evaluate_redirections(&all_default(), &mut findings);
        assert!(findings.is_empty());
        assert!(
            facts
                .iter()
                .all(|f| f.allowed == Some(true) && f.source.is_none())
        );
    }

    #[test]
    fn policy_and_local_blocks_are_told_apart() {
        let mut settings = all_default();
        settings[0].1 = policy(1);
        settings[3].1 = Setting {
            local: Ok(Some(1)),
            // GPO explícita liberando prevalece sobre o valor local.
            policy: Ok(Some(0)),
        };
        settings[1].1 = local(1);
        let mut findings = Vec::new();
        let facts = evaluate_redirections(&settings, &mut findings);
        let codes: Vec<_> = findings.iter().map(|f| f.code).collect();
        assert_eq!(codes, ["ED-WIN-013", "ED-WIN-014"]);
        assert!(findings[0].message.contains("área de transferência"));
        assert!(findings[1].message.contains("unidades"));
        assert_eq!(facts[3].allowed, Some(true));
        assert_eq!(facts[3].source, Some(Source::Policy));
    }

    #[test]
    fn smart_card_uses_inverted_polarity() {
        let mut settings = all_default();
        let index = Redirection::ALL
            .iter()
            .position(|r| *r == Redirection::SmartCard)
            .unwrap();
        settings[index].1 = policy(0);
        let mut findings = Vec::new();
        let facts = evaluate_redirections(&settings, &mut findings);
        assert_eq!(facts[index].allowed, Some(false));
        assert!(findings[0].message.contains("cartão inteligente"));
    }

    #[test]
    fn limits_report_minutes_and_origin() {
        let limits = SessionLimits {
            max_connection: policy(8 * 3_600_000),
            max_idle: local(900_000),
            max_disconnection: none(),
        };
        let mut findings = Vec::new();
        let fact = evaluate_limits(&limits, &mut findings);
        assert_eq!(fact.max_connection_minutes, Some(480));
        assert_eq!(fact.max_idle_minutes, Some(15));
        assert_eq!(fact.max_disconnection_minutes, None);
        assert_eq!(fact.source, Some(Source::Policy));
        assert_eq!(findings[0].code, "ED-WIN-015");
        assert!(findings[0].message.contains("ativa 480 min"));
    }

    #[test]
    fn zero_means_no_limit() {
        let limits = SessionLimits {
            max_connection: local(0),
            max_idle: none(),
            max_disconnection: none(),
        };
        let mut findings = Vec::new();
        let fact = evaluate_limits(&limits, &mut findings);
        assert_eq!(fact, SessionLimitsFact::default());
        assert!(findings.is_empty());
    }
}
