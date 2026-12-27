//! Interpretação independente de plataforma: valores lidos do Windows viram fatos e achados `ED-*`.
//! Os leitores de registro/rede ficam em `crate::win`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;

use serde::Serialize;

use crate::certstore;
use crate::device_policy::{self, Redirection, RedirectionFact, SessionLimits, SessionLimitsFact};
use crate::firewall::{self, Profile, Rule};
use crate::remote_access::{self, RemoteAccess, RemoteAccessFact};

pub const SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_RDP_PORT: u16 = 3389;

/// `Ok(None)` = valor ausente; `Err` = não foi possível ler (ex.: acesso negado).
pub type Reading<T> = Result<Option<T>, String>;

/// Configuração que pode ser imposta por GPO; a política prevalece sobre o valor local.
#[derive(Debug, Clone)]
pub struct Setting<T> {
    pub local: Reading<T>,
    pub policy: Reading<T>,
}

impl<T: Clone> Setting<T> {
    pub fn effective(&self) -> Reading<(T, Source)> {
        match &self.policy {
            Ok(Some(value)) => Ok(Some((value.clone(), Source::Policy))),
            Ok(None) => self
                .local
                .clone()
                .map(|value| value.map(|value| (value, Source::Local))),
            Err(err) => Err(err.clone()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Local,
    Policy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CertStore {
    RemoteDesktop,
    Personal,
}

impl CertStore {
    fn label(self) -> &'static str {
        match self {
            CertStore::RemoteDesktop => "repositório \"Remote Desktop\" (autogerado pelo Windows)",
            CertStore::Personal => "repositório \"Pessoal\" da máquina",
        }
    }
}

#[derive(Debug, Clone)]
pub struct StoredCertificate {
    pub store: CertStore,
    /// Nome da subchave no registro: SHA-1 do certificado em hexadecimal.
    pub thumbprint: String,
    pub blob: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Listener {
    pub address: IpAddr,
    pub pid: u32,
    /// Só o nome do executável: o caminho completo pode conter o nome do perfil do usuário.
    pub image: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FirewallSnapshot {
    pub domain: Setting<u32>,
    pub private: Setting<u32>,
    pub public: Setting<u32>,
    /// Regras cruas dos repositórios local e de GPO.
    pub rules: Result<Vec<String>, String>,
}

impl FirewallSnapshot {
    fn enabled(&self, profile: Profile) -> &Setting<u32> {
        match profile {
            Profile::Domain => &self.domain,
            Profile::Private => &self.private,
            Profile::Public => &self.public,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub edition: Reading<String>,
    pub build: Reading<String>,
    pub display_version: Reading<String>,
    pub deny_connections: Setting<u32>,
    pub user_authentication: Setting<u32>,
    pub security_layer: Setting<u32>,
    pub port: Reading<u32>,
    pub listeners: Result<Vec<Listener>, String>,
    pub termservice_pid: Reading<u32>,
    /// `SSLCertificateSHA1Hash` de `WinStations\RDP-Tcp`, quando um certificado foi configurado.
    pub configured_certificate: Reading<Vec<u8>>,
    pub stored_certificates: Result<Vec<StoredCertificate>, String>,
    pub firewall: FirewallSnapshot,
    pub remote_access: RemoteAccess,
    pub redirections: Vec<(Redirection, Setting<u32>)>,
    pub session_limits: SessionLimits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Warning => "AVISO",
            Severity::Error => "ERRO",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub code: &'static str,
    pub severity: Severity,
    pub message: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertificateFact {
    pub store: CertStore,
    /// Certificado apontado por `SSLCertificateSHA1Hash`.
    pub configured: bool,
    pub sha1: String,
    /// Impressão usada para fixação no cliente; `None` se o blob não pôde ser lido.
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FirewallProfileFact {
    pub profile: Profile,
    pub enabled: Option<bool>,
    pub rdp_port_open: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Facts {
    pub edition: Option<String>,
    pub build: Option<String>,
    pub display_version: Option<String>,
    pub rdp_enabled: Option<bool>,
    pub rdp_enabled_source: Option<Source>,
    pub nla_required: Option<bool>,
    pub security_layer: Option<u32>,
    pub port: Option<u16>,
    pub listeners: Vec<Listener>,
    pub termservice_pid: Option<u32>,
    pub certificates: Vec<CertificateFact>,
    pub firewall: Vec<FirewallProfileFact>,
    pub remote_access: Option<RemoteAccessFact>,
    pub redirections: Vec<RedirectionFact>,
    pub session_limits: SessionLimitsFact,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub facts: Facts,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn has_errors(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.severity == Severity::Error)
    }
}

/// Porta efetiva do RDP: `PortNumber` ausente significa a porta padrão.
pub fn configured_port(reading: &Reading<u32>) -> Result<u16, String> {
    match reading {
        Ok(None) => Ok(DEFAULT_RDP_PORT),
        Ok(Some(raw)) => u16::try_from(*raw)
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| format!("PortNumber fora do intervalo válido ({raw})")),
        Err(err) => Err(err.clone()),
    }
}

pub fn evaluate(snapshot: &Snapshot) -> Report {
    let mut facts = Facts::default();
    let mut findings = Vec::new();

    check_edition(snapshot, &mut facts, &mut findings);
    let rdp_enabled = check_rdp_enabled(snapshot, &mut facts, &mut findings);
    check_transport_security(snapshot, &mut facts, &mut findings);

    let port = match configured_port(&snapshot.port) {
        Ok(port) => {
            facts.port = Some(port);
            Some(port)
        }
        Err(err) => {
            findings.push(unverified("a porta RDP configurada", &err));
            None
        }
    };
    if let Some(port) = port {
        check_listeners(snapshot, port, rdp_enabled, &mut facts, &mut findings);
    }
    check_certificates(snapshot, &mut facts, &mut findings);
    check_firewall(snapshot, port, rdp_enabled, &mut facts, &mut findings);
    facts.remote_access = Some(remote_access::evaluate(
        &snapshot.remote_access,
        &mut findings,
    ));
    facts.redirections =
        device_policy::evaluate_redirections(&snapshot.redirections, &mut findings);
    facts.session_limits = device_policy::evaluate_limits(&snapshot.session_limits, &mut findings);

    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.code.cmp(b.code)));
    Report {
        schema_version: SCHEMA_VERSION,
        facts,
        findings,
    }
}

pub(crate) fn unverified(what: &str, reason: &str) -> Finding {
    Finding {
        code: "ED-WIN-008",
        severity: Severity::Info,
        message: format!("Não foi possível verificar {what}: {reason}."),
        remediation: "Execute o diagnóstico em um terminal de administrador para ler todas as \
                      chaves; o agente nunca altera essas configurações."
            .to_owned(),
    }
}

fn is_home_edition(edition: &str) -> bool {
    edition
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("core"))
}

fn check_edition(snapshot: &Snapshot, facts: &mut Facts, findings: &mut Vec<Finding>) {
    facts.build = snapshot.build.clone().ok().flatten();
    facts.display_version = snapshot.display_version.clone().ok().flatten();
    match &snapshot.edition {
        Ok(Some(edition)) => {
            facts.edition = Some(edition.clone());
            if is_home_edition(edition) {
                findings.push(Finding {
                    code: "ED-WIN-001",
                    severity: Severity::Error,
                    message: format!(
                        "A edição {edition} (Windows Home) não é suportada como host RDP nativo."
                    ),
                    remediation: "Use Windows Pro, Enterprise, Education ou Server como host; a \
                                  edição Home pode ser usada apenas como cliente."
                        .to_owned(),
                });
            }
        }
        Ok(None) => findings.push(unverified("a edição do Windows", "EditionID ausente")),
        Err(err) => findings.push(unverified("a edição do Windows", err)),
    }
}

fn check_rdp_enabled(
    snapshot: &Snapshot,
    facts: &mut Facts,
    findings: &mut Vec<Finding>,
) -> Option<bool> {
    let (deny, source) = match snapshot.deny_connections.effective() {
        Ok(Some((deny, source))) => (deny, Some(source)),
        // Sem o valor, o Windows recusa conexões.
        Ok(None) => (1, None),
        Err(err) => {
            findings.push(unverified(
                "se a Área de Trabalho Remota está habilitada",
                &err,
            ));
            return None;
        }
    };
    let enabled = deny == 0;
    facts.rdp_enabled = Some(enabled);
    facts.rdp_enabled_source = source;
    if !enabled {
        let remediation = if source == Some(Source::Policy) {
            "A configuração vem de GPO: ajuste a política \"Permitir que usuários se conectem \
             remotamente usando os Serviços de Área de Trabalho Remota\". O agente não altera essa \
             configuração."
        } else {
            "Habilite em Configurações > Sistema > Área de Trabalho Remota (exige administrador). \
             O agente não altera essa configuração."
        };
        findings.push(Finding {
            code: "ED-WIN-002",
            severity: Severity::Error,
            message: "A Área de Trabalho Remota está desabilitada (fDenyTSConnections); o host \
                      recusa conexões RDP."
                .to_owned(),
            remediation: remediation.to_owned(),
        });
    }
    Some(enabled)
}

fn check_transport_security(snapshot: &Snapshot, facts: &mut Facts, findings: &mut Vec<Finding>) {
    let nla_remediation = |source: Option<Source>| {
        if source == Some(Source::Policy) {
            "A configuração vem de GPO: habilite \"Exigir autenticação de usuário para conexões \
             remotas usando Autenticação no Nível da Rede\"."
        } else {
            "Em Configurações > Sistema > Área de Trabalho Remota, marque \"Exigir que os \
             dispositivos usem a Autenticação no Nível da Rede (NLA)\"."
        }
        .to_owned()
    };
    match snapshot.user_authentication.effective() {
        Ok(Some((1, _))) => facts.nla_required = Some(true),
        Ok(Some((value, source))) => {
            facts.nla_required = Some(false);
            findings.push(Finding {
                code: "ED-WIN-003",
                severity: Severity::Warning,
                message: format!(
                    "O NLA não é exigido (UserAuthentication={value}); a tela de logon fica \
                     exposta antes da autenticação."
                ),
                remediation: nla_remediation(Some(source)),
            });
        }
        Ok(None) => findings.push(Finding {
            code: "ED-WIN-003",
            severity: Severity::Warning,
            message: "Não há confirmação de que o NLA é exigido (UserAuthentication ausente)."
                .to_owned(),
            remediation: nla_remediation(None),
        }),
        Err(err) => findings.push(unverified("se o NLA é exigido", &err)),
    }

    match snapshot.security_layer.effective() {
        Ok(Some((layer, source))) => {
            facts.security_layer = Some(layer);
            if layer == 0 {
                let remediation = if source == Source::Policy {
                    "A configuração vem de GPO: em \"Exigir o uso de camada de segurança \
                     específica para conexões remotas (RDP)\", escolha SSL ou Negociar."
                } else {
                    "Defina SecurityLayer como 2 (TLS) em WinStations\\RDP-Tcp ou use a GPO \
                     correspondente; sem TLS, o NLA não pode ser aplicado."
                };
                findings.push(Finding {
                    code: "ED-WIN-004",
                    severity: Severity::Warning,
                    message: "A camada de segurança RDP nativa está em uso (SecurityLayer=0): a \
                              conexão não usa TLS."
                        .to_owned(),
                    remediation: remediation.to_owned(),
                });
            }
        }
        Ok(None) => {}
        Err(err) => findings.push(unverified("a camada de segurança RDP", &err)),
    }
}

fn describe_owner(listener: &Listener) -> String {
    let image = listener.image.as_deref().unwrap_or("processo desconhecido");
    format!("{image} (PID {})", listener.pid)
}

fn check_listeners(
    snapshot: &Snapshot,
    port: u16,
    rdp_enabled: Option<bool>,
    facts: &mut Facts,
    findings: &mut Vec<Finding>,
) {
    let listeners = match &snapshot.listeners {
        Ok(listeners) => listeners,
        Err(err) => {
            findings.push(unverified(&format!("quem escuta na porta {port}/TCP"), err));
            return;
        }
    };
    facts.listeners = listeners.clone();
    let termservice_pid = match &snapshot.termservice_pid {
        Ok(pid) => {
            facts.termservice_pid = *pid;
            Some(*pid)
        }
        Err(err) => {
            findings.push(unverified("o processo do serviço TermService", err));
            None
        }
    };

    if listeners.is_empty() {
        if rdp_enabled == Some(true) {
            findings.push(Finding {
                code: "ED-WIN-006",
                severity: Severity::Error,
                message: format!(
                    "A Área de Trabalho Remota está habilitada, mas nenhum processo escuta na \
                     porta {port}/TCP."
                ),
                remediation: "Verifique se o serviço \"Serviços de Área de Trabalho Remota\" \
                              (TermService) está em execução e reinicie-o após alterar a porta. \
                              O agente não inicia nem altera o serviço."
                    .to_owned(),
            });
        }
        return;
    }

    let Some(termservice_pid) = termservice_pid else {
        return;
    };
    let mut foreign: BTreeMap<u32, String> = BTreeMap::new();
    for listener in listeners {
        if Some(listener.pid) != termservice_pid {
            foreign
                .entry(listener.pid)
                .or_insert_with(|| describe_owner(listener));
        }
    }
    if !foreign.is_empty() {
        let owners: Vec<String> = foreign.into_values().collect();
        findings.push(Finding {
            code: "ED-PORT-001",
            severity: Severity::Error,
            message: format!(
                "A porta {port}/TCP está ocupada por outro serviço: {}.",
                owners.join(", ")
            ),
            remediation: "Libere a porta encerrando ou reconfigurando o processo dono, ou configure \
                          o RDP em outra porta/IP. O agente não altera o serviço nativo nem o outro \
                          processo."
                .to_owned(),
        });
    }
}

fn certificate_fact(certificate: &StoredCertificate, configured: bool) -> CertificateFact {
    CertificateFact {
        store: certificate.store,
        configured,
        sha1: certificate.thumbprint.to_ascii_lowercase(),
        sha256: certstore::der_from_blob(&certificate.blob).map(certstore::sha256_hex),
    }
}

fn self_signed_notice() -> Finding {
    Finding {
        code: "ED-CERT-002",
        severity: Severity::Info,
        message: "O RDP usa o certificado autoassinado gerado pelo Windows; clientes não \
                  confiarão na cadeia automaticamente."
            .to_owned(),
        remediation: "Fixe no cliente a impressão SHA-256 deste certificado, conferida fora de \
                      banda, ou configure um certificado emitido pela CA corporativa."
            .to_owned(),
    }
}

fn check_certificates(snapshot: &Snapshot, facts: &mut Facts, findings: &mut Vec<Finding>) {
    let configured = match &snapshot.configured_certificate {
        Ok(hash) => hash.as_deref().map(certstore::hex_lower),
        Err(err) => {
            findings.push(unverified("o certificado RDP configurado", err));
            return;
        }
    };
    let stored = match &snapshot.stored_certificates {
        Ok(stored) => stored,
        Err(err) => {
            findings.push(unverified("os certificados RDP da máquina", err));
            return;
        }
    };

    match configured {
        Some(thumbprint) => {
            let Some(certificate) = stored
                .iter()
                .find(|certificate| certificate.thumbprint.eq_ignore_ascii_case(&thumbprint))
            else {
                findings.push(Finding {
                    code: "ED-WIN-007",
                    severity: Severity::Warning,
                    message: format!(
                        "O certificado configurado em SSLCertificateSHA1Hash ({}) não foi \
                         encontrado nos repositórios \"Remote Desktop\" e \"Pessoal\" da máquina.",
                        certstore::colon_hex(&thumbprint)
                    ),
                    remediation: "Reinstale o certificado no repositório da máquina ou corrija a \
                                  configuração; até lá, o serviço pode apresentar outro \
                                  certificado e os clientes recusarão a impressão fixada."
                        .to_owned(),
                });
                return;
            };
            facts.certificates.push(certificate_fact(certificate, true));
            if certificate.store == CertStore::RemoteDesktop {
                findings.push(self_signed_notice());
            }
        }
        None => {
            let generated: Vec<&StoredCertificate> = stored
                .iter()
                .filter(|certificate| certificate.store == CertStore::RemoteDesktop)
                .collect();
            for certificate in &generated {
                facts
                    .certificates
                    .push(certificate_fact(certificate, false));
            }
            if !generated.is_empty() {
                findings.push(self_signed_notice());
            }
        }
    }
}

fn check_firewall(
    snapshot: &Snapshot,
    port: Option<u16>,
    rdp_enabled: Option<bool>,
    facts: &mut Facts,
    findings: &mut Vec<Finding>,
) {
    let rules: Option<Vec<Rule>> = match &snapshot.firewall.rules {
        Ok(raw) => Some(raw.iter().filter_map(|rule| Rule::parse(rule)).collect()),
        Err(err) => {
            findings.push(unverified("as regras do Firewall do Windows", err));
            None
        }
    };

    let mut unreadable_profiles = Vec::new();
    for profile in Profile::ALL {
        let enabled = match snapshot.firewall.enabled(profile).effective() {
            Ok(value) => value.map(|(value, _)| value != 0),
            Err(_) => {
                unreadable_profiles.push(profile.label());
                None
            }
        };
        let rdp_port_open = match (&rules, port) {
            // Perfil sem valor legível: o padrão do Windows é firewall ativo.
            (Some(rules), Some(port)) => Some(firewall::port_open(
                enabled.unwrap_or(true),
                rules,
                profile,
                port,
            )),
            _ => None,
        };
        facts.firewall.push(FirewallProfileFact {
            profile,
            enabled,
            rdp_port_open,
        });
    }
    if !unreadable_profiles.is_empty() {
        findings.push(unverified(
            "o estado do Firewall do Windows",
            &format!("perfis {} ilegíveis", unreadable_profiles.join(", ")),
        ));
    }

    let (Some(port), Some(true)) = (port, rdp_enabled) else {
        return;
    };
    if facts
        .firewall
        .iter()
        .all(|fact| fact.rdp_port_open == Some(false))
    {
        findings.push(Finding {
            code: "ED-WIN-005",
            severity: Severity::Warning,
            message: format!(
                "Nenhuma regra ativa do Firewall do Windows libera a porta {port}/TCP; conexões \
                 RDP de entrada serão bloqueadas."
            ),
            remediation: "Habilite a regra \"Área de Trabalho Remota - Modo de Usuário \
                          (TCP-Entrada)\" somente nos perfis Domínio e Privado. O instalador do \
                          EveryDesk não altera o firewall."
                .to_owned(),
        });
    }
    if let Some(public) = facts
        .firewall
        .iter()
        .find(|fact| fact.profile == Profile::Public && fact.rdp_port_open == Some(true))
    {
        let message = if public.enabled == Some(false) {
            format!(
                "O Firewall do Windows está desativado no perfil Público: a porta {port}/TCP fica \
                 acessível em redes não confiáveis."
            )
        } else {
            format!(
                "A porta RDP {port}/TCP está liberada no perfil Público (redes não confiáveis)."
            )
        };
        findings.push(Finding {
            code: "ED-PORT-002",
            severity: Severity::Warning,
            message,
            remediation: "Restrinja a regra aos perfis Domínio e Privado e use VPN ou RD Gateway \
                          para acesso externo; nunca exponha a porta RDP à Internet."
                .to_owned(),
        });
    }
}

fn yes_no(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "sim",
        Some(false) => "não",
        None => "indeterminado",
    }
}

fn row(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(out, "  {label:<26} {value}");
}

pub fn render_text(report: &Report) -> String {
    let facts = &report.facts;
    let mut out = String::from("EveryDesk — diagnóstico do host Windows\n\nSistema\n");

    let mut edition = facts
        .edition
        .clone()
        .unwrap_or_else(|| "indeterminada".to_owned());
    if let Some(build) = &facts.build {
        let _ = write!(edition, " (build {build}");
        if let Some(version) = &facts.display_version {
            let _ = write!(edition, ", {version}");
        }
        edition.push(')');
    }
    row(&mut out, "Edição", &edition);

    out.push_str("\nÁrea de Trabalho Remota\n");
    let mut enabled = yes_no(facts.rdp_enabled).to_owned();
    if facts.rdp_enabled_source == Some(Source::Policy) {
        enabled.push_str(" (definido por GPO)");
    }
    row(&mut out, "Habilitada", &enabled);
    row(&mut out, "NLA exigido", yes_no(facts.nla_required));
    if let Some(layer) = facts.security_layer {
        let label = match layer {
            0 => "RDP nativa (sem TLS)".to_owned(),
            1 => "negociar".to_owned(),
            2 => "TLS".to_owned(),
            other => format!("valor {other}"),
        };
        row(&mut out, "Camada de segurança", &label);
    }
    let port = facts
        .port
        .map_or_else(|| "indeterminada".to_owned(), |port| format!("{port}/TCP"));
    row(&mut out, "Porta", &port);
    if facts.listeners.is_empty() {
        row(&mut out, "Em escuta", "nenhum processo");
    }
    for listener in &facts.listeners {
        let mut owner = format!("{} — {}", listener.address, describe_owner(listener));
        if facts.termservice_pid == Some(listener.pid) {
            owner.push_str(", TermService");
        }
        row(&mut out, "Em escuta", &owner);
    }

    out.push_str("\nCertificado RDP\n");
    if facts.certificates.is_empty() {
        row(&mut out, "Certificado", "nenhum encontrado");
    }
    for certificate in &facts.certificates {
        let mut origin = certificate.store.label().to_owned();
        if certificate.configured {
            origin.push_str(", configurado");
        }
        row(&mut out, "Origem", &origin);
        row(&mut out, "SHA-1", &certstore::colon_hex(&certificate.sha1));
        let sha256 = certificate
            .sha256
            .as_deref()
            .map_or_else(|| "ilegível".to_owned(), certstore::colon_hex);
        row(&mut out, "SHA-256", &sha256);
    }

    out.push_str("\nFirewall do Windows\n");
    for fact in &facts.firewall {
        let state = match fact.enabled {
            Some(true) => "ativo",
            Some(false) => "desativado",
            None => "estado indeterminado",
        };
        let port_state = match fact.rdp_port_open {
            Some(true) => "porta RDP liberada",
            Some(false) => "porta RDP bloqueada",
            None => "porta RDP indeterminada",
        };
        row(
            &mut out,
            fact.profile.label(),
            &format!("{state}, {port_state}"),
        );
    }
    if let Some(access) = &facts.remote_access {
        remote_access::render(access, &mut out);
    }
    device_policy::render(&facts.redirections, &facts.session_limits, &mut out);

    out.push('\n');
    if report.findings.is_empty() {
        out.push_str("Nenhum problema encontrado.\n");
        return out;
    }
    out.push_str("Achados\n");
    for finding in &report.findings {
        let _ = writeln!(
            out,
            "  [{}] {} — {}\n      Como resolver: {}",
            finding.severity.label(),
            finding.code,
            finding.message,
            finding.remediation
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const RDP_RULE: &str = r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Domain|Profile=Private|LPort=3389|App=%SystemRoot%\system32\svchost.exe|Svc=termservice|Name=@FirewallAPI.dll,-28775|";

    fn local(value: u32) -> Setting<u32> {
        Setting {
            local: Ok(Some(value)),
            policy: Ok(None),
        }
    }

    fn cert_blob(der: &[u8]) -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&32u32.to_le_bytes());
        blob.extend_from_slice(&1u32.to_le_bytes());
        blob.extend_from_slice(&u32::try_from(der.len()).unwrap().to_le_bytes());
        blob.extend_from_slice(der);
        blob
    }

    fn healthy() -> Snapshot {
        Snapshot {
            edition: Ok(Some("Professional".to_owned())),
            build: Ok(Some("22631".to_owned())),
            display_version: Ok(Some("23H2".to_owned())),
            deny_connections: local(0),
            user_authentication: local(1),
            security_layer: local(2),
            port: Ok(Some(3389)),
            listeners: Ok(vec![Listener {
                address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                pid: 1200,
                image: Some("svchost.exe".to_owned()),
            }]),
            termservice_pid: Ok(Some(1200)),
            configured_certificate: Ok(None),
            stored_certificates: Ok(Vec::new()),
            firewall: FirewallSnapshot {
                domain: local(1),
                private: local(1),
                public: local(1),
                rules: Ok(vec![RDP_RULE.to_owned()]),
            },
            remote_access: RemoteAccess {
                rdu_member_count: Ok(1),
                logon_right: Ok(vec![
                    crate::remote_access::SID_ADMINISTRATORS.to_owned(),
                    crate::remote_access::SID_REMOTE_DESKTOP_USERS.to_owned(),
                ]),
                deny_right: Ok(Vec::new()),
                target: None,
            },
            redirections: Redirection::ALL
                .iter()
                .map(|redirection| (*redirection, unset()))
                .collect(),
            session_limits: SessionLimits {
                max_connection: unset(),
                max_idle: unset(),
                max_disconnection: unset(),
            },
        }
    }

    fn unset() -> Setting<u32> {
        Setting {
            local: Ok(None),
            policy: Ok(None),
        }
    }

    fn codes(report: &Report) -> Vec<&'static str> {
        report.findings.iter().map(|finding| finding.code).collect()
    }

    #[test]
    fn healthy_host_has_no_findings() {
        let report = evaluate(&healthy());
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert_eq!(report.facts.rdp_enabled, Some(true));
        assert_eq!(report.facts.nla_required, Some(true));
        assert_eq!(report.facts.port, Some(3389));
        let public = report
            .facts
            .firewall
            .iter()
            .find(|fact| fact.profile == Profile::Public)
            .unwrap();
        assert_eq!(public.rdp_port_open, Some(false));
    }

    #[test]
    fn home_edition_is_rejected() {
        let mut snapshot = healthy();
        snapshot.edition = Ok(Some("CoreSingleLanguage".to_owned()));
        let report = evaluate(&snapshot);
        assert_eq!(codes(&report), ["ED-WIN-001"]);
        assert!(report.has_errors());

        snapshot.edition = Ok(Some("ServerStandard".to_owned()));
        assert!(evaluate(&snapshot).findings.is_empty());
    }

    #[test]
    fn disabled_rdp_mentions_gpo_when_enforced_by_policy() {
        let mut snapshot = healthy();
        snapshot.deny_connections = Setting {
            local: Ok(Some(0)),
            policy: Ok(Some(1)),
        };
        let report = evaluate(&snapshot);
        assert_eq!(codes(&report), ["ED-WIN-002"]);
        assert!(report.findings[0].remediation.contains("GPO"));
        assert_eq!(report.facts.rdp_enabled_source, Some(Source::Policy));
    }

    #[test]
    fn missing_deny_value_means_disabled() {
        let mut snapshot = healthy();
        snapshot.deny_connections = Setting {
            local: Ok(None),
            policy: Ok(None),
        };
        assert_eq!(codes(&evaluate(&snapshot)), ["ED-WIN-002"]);
    }

    #[test]
    fn policy_overrides_local_nla() {
        let mut snapshot = healthy();
        snapshot.user_authentication = Setting {
            local: Ok(Some(1)),
            policy: Ok(Some(0)),
        };
        let report = evaluate(&snapshot);
        assert_eq!(codes(&report), ["ED-WIN-003"]);
        assert_eq!(report.facts.nla_required, Some(false));
    }

    #[test]
    fn legacy_security_layer_is_flagged() {
        let mut snapshot = healthy();
        snapshot.security_layer = local(0);
        assert_eq!(codes(&evaluate(&snapshot)), ["ED-WIN-004"]);
    }

    #[test]
    fn foreign_listener_is_port_conflict() {
        let mut snapshot = healthy();
        snapshot.termservice_pid = Ok(None);
        snapshot.listeners = Ok(vec![Listener {
            address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            pid: 4321,
            image: Some("outro-rdp.exe".to_owned()),
        }]);
        let report = evaluate(&snapshot);
        assert_eq!(codes(&report), ["ED-PORT-001"]);
        assert!(
            report.findings[0]
                .message
                .contains("outro-rdp.exe (PID 4321)")
        );
    }

    #[test]
    fn enabled_rdp_without_listener() {
        let mut snapshot = healthy();
        snapshot.listeners = Ok(Vec::new());
        assert_eq!(codes(&evaluate(&snapshot)), ["ED-WIN-006"]);

        snapshot.deny_connections = local(1);
        assert_eq!(codes(&evaluate(&snapshot)), ["ED-WIN-002"]);
    }

    #[test]
    fn custom_port_is_followed_by_firewall_check() {
        let mut snapshot = healthy();
        snapshot.port = Ok(Some(3390));
        let report = evaluate(&snapshot);
        assert_eq!(report.facts.port, Some(3390));
        assert_eq!(codes(&report), ["ED-WIN-005"]);
    }

    #[test]
    fn invalid_port_is_unverified() {
        let mut snapshot = healthy();
        snapshot.port = Ok(Some(70_000));
        let report = evaluate(&snapshot);
        assert_eq!(report.facts.port, None);
        assert!(codes(&report).contains(&"ED-WIN-008"));
    }

    #[test]
    fn public_exposure_is_flagged() {
        let mut snapshot = healthy();
        snapshot.firewall.rules = Ok(vec![
            RDP_RULE.replace("Profile=Domain|Profile=Private|", ""),
        ]);
        let report = evaluate(&snapshot);
        assert_eq!(codes(&report), ["ED-PORT-002"]);

        let mut snapshot = healthy();
        snapshot.firewall.public = Setting {
            local: Ok(Some(1)),
            policy: Ok(Some(0)),
        };
        let report = evaluate(&snapshot);
        assert_eq!(codes(&report), ["ED-PORT-002"]);
        assert!(report.findings[0].message.contains("desativado"));
    }

    #[test]
    fn unreadable_values_become_info_findings() {
        let mut snapshot = healthy();
        snapshot.firewall.rules = Err("Acesso negado. (0x80070005)".to_owned());
        snapshot.edition = Err("Acesso negado. (0x80070005)".to_owned());
        let report = evaluate(&snapshot);
        assert_eq!(codes(&report), ["ED-WIN-008", "ED-WIN-008"]);
        assert!(!report.has_errors());
        assert!(
            report
                .facts
                .firewall
                .iter()
                .all(|fact| fact.rdp_port_open.is_none())
        );
    }

    #[test]
    fn generated_certificate_is_reported_with_sha256() {
        let der = [0x30, 0x03, 0x02, 0x01, 0x05];
        let mut snapshot = healthy();
        snapshot.stored_certificates = Ok(vec![StoredCertificate {
            store: CertStore::RemoteDesktop,
            thumbprint: "AABBCCDDEEFF00112233445566778899AABBCCDD".to_owned(),
            blob: cert_blob(&der),
        }]);
        let report = evaluate(&snapshot);
        assert_eq!(codes(&report), ["ED-CERT-002"]);
        let certificate = &report.facts.certificates[0];
        assert!(!certificate.configured);
        assert_eq!(certificate.sha1, "aabbccddeeff00112233445566778899aabbccdd");
        assert_eq!(
            certificate.sha256.as_deref(),
            Some(certstore::sha256_hex(&der).as_str())
        );
    }

    #[test]
    fn configured_certificate_is_matched_or_flagged() {
        let thumbprint = [0x11u8; 20];
        let mut snapshot = healthy();
        snapshot.configured_certificate = Ok(Some(thumbprint.to_vec()));
        snapshot.stored_certificates = Ok(vec![StoredCertificate {
            store: CertStore::Personal,
            thumbprint: "1111111111111111111111111111111111111111".to_owned(),
            blob: cert_blob(&[0x30, 0x00]),
        }]);
        let report = evaluate(&snapshot);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert!(report.facts.certificates[0].configured);

        snapshot.stored_certificates = Ok(Vec::new());
        assert_eq!(codes(&evaluate(&snapshot)), ["ED-WIN-007"]);
    }

    #[test]
    fn findings_are_sorted_by_severity() {
        let mut snapshot = healthy();
        snapshot.user_authentication = local(0);
        snapshot.edition = Ok(Some("Core".to_owned()));
        snapshot.build = Err("Acesso negado".to_owned());
        snapshot.firewall.rules = Err("Acesso negado".to_owned());
        let report = evaluate(&snapshot);
        assert_eq!(codes(&report), ["ED-WIN-001", "ED-WIN-003", "ED-WIN-008"]);
    }

    #[test]
    fn json_report_has_stable_shape() {
        let mut snapshot = healthy();
        snapshot.user_authentication = local(0);
        let json = serde_json::to_value(evaluate(&snapshot)).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["facts"]["rdp_enabled"], true);
        assert_eq!(json["facts"]["listeners"][0]["address"], "0.0.0.0");
        assert_eq!(json["facts"]["firewall"][2]["profile"], "public");
        assert_eq!(json["findings"][0]["code"], "ED-WIN-003");
        assert_eq!(json["findings"][0]["severity"], "warning");
    }

    #[test]
    fn text_report_is_in_portuguese() {
        let mut snapshot = healthy();
        snapshot.edition = Ok(Some("Core".to_owned()));
        let text = render_text(&evaluate(&snapshot));
        assert!(text.contains("Edição"));
        assert!(text.contains("svchost.exe (PID 1200), TermService"));
        assert!(text.contains("[ERRO] ED-WIN-001"));
        assert!(text.contains("Como resolver:"));

        let text = render_text(&evaluate(&healthy()));
        assert!(text.contains("Nenhum problema encontrado."));
    }
}
