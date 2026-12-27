//! Quem pode entrar por RDP (T-141): membros de Remote Desktop Users e os direitos de logon pelos
//! Serviços de Área de Trabalho Remota. Grupos são comparados por SID, nunca pelo nome, que muda
//! com o idioma do Windows; nomes de conta não entram no relatório (minimização).

use std::fmt::Write as _;

use serde::Serialize;

use crate::diagnosis::{Finding, Severity, unverified};

pub const SID_REMOTE_DESKTOP_USERS: &str = "S-1-5-32-555";
pub const SID_ADMINISTRATORS: &str = "S-1-5-32-544";
const SID_EVERYONE: &str = "S-1-1-0";
const SID_USERS: &str = "S-1-5-32-545";
const SID_AUTHENTICATED_USERS: &str = "S-1-5-11";
/// Toda conta autenticada carrega estes SIDs, embora não apareçam entre os grupos locais.
const IMPLICIT_SIDS: [&str; 2] = [SID_EVERYONE, SID_AUTHENTICATED_USERS];
/// Negar um destes por política tira o RDP de praticamente todos os usuários.
const BROAD_SIDS: [&str; 4] = [
    SID_EVERYONE,
    SID_USERS,
    SID_AUTHENTICATED_USERS,
    SID_REMOTE_DESKTOP_USERS,
];

pub const LOGON_RIGHT: &str = "SeRemoteInteractiveLogonRight";
pub const DENY_LOGON_RIGHT: &str = "SeDenyRemoteInteractiveLogonRight";

/// Conta informada pelo administrador (`--user`): só o SID e os grupos efetivos são lidos.
#[derive(Debug, Clone)]
pub struct TargetAccount {
    pub sid: Result<String, String>,
    /// Grupos locais efetivos, inclusive por grupos de domínio aninhados, como SIDs.
    pub local_group_sids: Result<Vec<String>, String>,
}

#[derive(Debug, Clone)]
pub struct RemoteAccess {
    pub rdu_member_count: Result<usize, String>,
    /// Titulares de `SeRemoteInteractiveLogonRight`; ler exige administrador.
    pub logon_right: Result<Vec<String>, String>,
    /// Titulares de `SeDenyRemoteInteractiveLogonRight`.
    pub deny_right: Result<Vec<String>, String>,
    pub target: Option<TargetAccount>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RemoteAccessFact {
    pub rdu_member_count: Option<usize>,
    pub rdu_has_logon_right: Option<bool>,
    pub administrators_have_logon_right: Option<bool>,
    /// Algum grupo amplo (Todos, Usuários, Usuários autenticados ou RDU) negado por política.
    pub broad_deny: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<TargetFact>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TargetFact {
    pub member_of_remote_desktop_users: Option<bool>,
    pub member_of_administrators: Option<bool>,
    pub has_logon_right: Option<bool>,
    pub denied_by_policy: Option<bool>,
    pub can_logon: Option<bool>,
}

fn contains(sids: &[String], wanted: &str) -> bool {
    sids.iter().any(|sid| sid.eq_ignore_ascii_case(wanted))
}

fn label(sid: &str) -> &'static str {
    match sid {
        SID_EVERYONE => "Todos",
        SID_USERS => "Usuários",
        SID_AUTHENTICATED_USERS => "Usuários autenticados",
        SID_REMOTE_DESKTOP_USERS => "Remote Desktop Users",
        _ => "outro grupo",
    }
}

const POLICY_REMEDIATION: &str = "É política local ou de domínio (GPO): o EveryDesk não altera \
                                  direitos de usuário. Peça o ajuste ao administrador do domínio.";

pub fn evaluate(access: &RemoteAccess, findings: &mut Vec<Finding>) -> RemoteAccessFact {
    let mut fact = RemoteAccessFact::default();
    match &access.rdu_member_count {
        Ok(count) => {
            fact.rdu_member_count = Some(*count);
            if *count == 0 {
                findings.push(Finding {
                    code: "ED-WIN-009",
                    severity: Severity::Info,
                    message: "O grupo Remote Desktop Users não tem membros: só administradores \
                              entram por RDP."
                        .to_owned(),
                    remediation: "Inclua no grupo as contas (ou um grupo do domínio) que precisam \
                                  de acesso remoto. O agente não altera grupos."
                        .to_owned(),
                });
            }
        }
        Err(err) => findings.push(unverified("os membros do grupo Remote Desktop Users", err)),
    }

    let allowed = match &access.logon_right {
        Ok(sids) => Some(sids.as_slice()),
        Err(err) => {
            findings.push(unverified("quem tem o direito de logon por RDP", err));
            None
        }
    };
    let denied = match &access.deny_right {
        Ok(sids) => Some(sids.as_slice()),
        Err(err) => {
            findings.push(unverified("quem tem o logon por RDP negado", err));
            None
        }
    };

    if let Some(allowed) = allowed {
        let rdu = contains(allowed, SID_REMOTE_DESKTOP_USERS);
        fact.rdu_has_logon_right = Some(rdu);
        fact.administrators_have_logon_right = Some(contains(allowed, SID_ADMINISTRATORS));
        if !rdu && fact.rdu_member_count.is_some_and(|count| count > 0) {
            findings.push(Finding {
                code: "ED-WIN-012",
                severity: Severity::Warning,
                message: "O grupo Remote Desktop Users não tem o direito \"Permitir logon pelos \
                          Serviços de Área de Trabalho Remota\"; seus membros não conseguem entrar."
                    .to_owned(),
                remediation: POLICY_REMEDIATION.to_owned(),
            });
        }
    }
    if let Some(denied) = denied {
        let broad: Vec<&str> = BROAD_SIDS
            .into_iter()
            .filter(|sid| contains(denied, sid))
            .collect();
        fact.broad_deny = Some(!broad.is_empty());
        if !broad.is_empty() {
            let names: Vec<&str> = broad.iter().map(|sid| label(sid)).collect();
            findings.push(Finding {
                code: "ED-WIN-011",
                severity: Severity::Error,
                message: format!(
                    "A política nega o logon pelos Serviços de Área de Trabalho Remota a: {}.",
                    names.join(", ")
                ),
                remediation: POLICY_REMEDIATION.to_owned(),
            });
        }
    }

    if let Some(target) = &access.target {
        fact.target = Some(evaluate_target(target, allowed, denied, findings));
    }
    fact
}

fn evaluate_target(
    target: &TargetAccount,
    allowed: Option<&[String]>,
    denied: Option<&[String]>,
    findings: &mut Vec<Finding>,
) -> TargetFact {
    let (sid, groups) = match (&target.sid, &target.local_group_sids) {
        (Ok(sid), Ok(groups)) => (sid, groups),
        (Err(err), _) | (_, Err(err)) => {
            findings.push(unverified("a conta informada", err));
            return TargetFact::default();
        }
    };
    let mut principals: Vec<&str> = vec![sid.as_str()];
    principals.extend(groups.iter().map(String::as_str));
    principals.extend(IMPLICIT_SIDS);

    let in_rdu = contains(groups, SID_REMOTE_DESKTOP_USERS);
    let in_admins = contains(groups, SID_ADMINISTRATORS);
    let has_right = allowed.map(|sids| principals.iter().any(|p| contains(sids, p)));
    let is_denied = denied.map(|sids| principals.iter().any(|p| contains(sids, p)));

    // A ACL padrão do listener RDP-Tcp só libera esses dois grupos, além do direito de usuário.
    if !in_rdu && !in_admins {
        findings.push(Finding {
            code: "ED-WIN-010",
            severity: Severity::Error,
            message:
                "A conta informada não pertence a Remote Desktop Users nem a Administradores; \
                      o Windows recusa o logon por RDP."
                    .to_owned(),
            remediation:
                "Inclua a conta, ou um grupo do domínio que a contenha, em Remote Desktop \
                          Users. O agente não altera grupos."
                    .to_owned(),
        });
    }
    if is_denied == Some(true) {
        findings.push(Finding {
            code: "ED-WIN-011",
            severity: Severity::Error,
            message: "A política nega o logon pelos Serviços de Área de Trabalho Remota à conta \
                      informada ou a um grupo dela."
                .to_owned(),
            remediation: POLICY_REMEDIATION.to_owned(),
        });
    } else if has_right == Some(false) {
        findings.push(Finding {
            code: "ED-WIN-012",
            severity: Severity::Error,
            message: "Nenhum grupo da conta informada tem o direito \"Permitir logon pelos \
                      Serviços de Área de Trabalho Remota\"."
                .to_owned(),
            remediation: POLICY_REMEDIATION.to_owned(),
        });
    }
    let can_logon = match (has_right, is_denied) {
        (Some(right), Some(denied)) => Some(right && !denied && (in_rdu || in_admins)),
        _ => None,
    };
    TargetFact {
        member_of_remote_desktop_users: Some(in_rdu),
        member_of_administrators: Some(in_admins),
        has_logon_right: has_right,
        denied_by_policy: is_denied,
        can_logon,
    }
}

fn yes_no(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "sim",
        Some(false) => "não",
        None => "indeterminado",
    }
}

pub fn render(fact: &RemoteAccessFact, out: &mut String) {
    let row = |out: &mut String, label: &str, value: &str| {
        let _ = writeln!(out, "  {label:<26} {value}");
    };
    out.push_str("\nQuem pode entrar por RDP\n");
    let members = fact
        .rdu_member_count
        .map_or_else(|| "indeterminado".to_owned(), |count| count.to_string());
    row(out, "Membros de RDU", &members);
    row(
        out,
        "RDU com direito de logon",
        yes_no(fact.rdu_has_logon_right),
    );
    row(
        out,
        "Admins com direito de logon",
        yes_no(fact.administrators_have_logon_right),
    );
    row(out, "Negação ampla por política", yes_no(fact.broad_deny));
    if let Some(target) = &fact.target {
        row(out, "Conta informada pode entrar", yes_no(target.can_logon));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sids(list: &[&str]) -> Result<Vec<String>, String> {
        Ok(list.iter().map(|s| (*s).to_owned()).collect())
    }

    fn default_access() -> RemoteAccess {
        RemoteAccess {
            rdu_member_count: Ok(2),
            logon_right: sids(&[SID_ADMINISTRATORS, SID_REMOTE_DESKTOP_USERS]),
            deny_right: sids(&[]),
            target: None,
        }
    }

    fn target(groups: &[&str]) -> TargetAccount {
        TargetAccount {
            sid: Ok("S-1-5-21-1-2-3-1104".to_owned()),
            local_group_sids: sids(groups),
        }
    }

    fn codes(findings: &[Finding]) -> Vec<&'static str> {
        findings.iter().map(|f| f.code).collect()
    }

    #[test]
    fn default_windows_configuration_is_clean() {
        let mut findings = Vec::new();
        let mut access = default_access();
        access.target = Some(target(&[SID_USERS, SID_REMOTE_DESKTOP_USERS]));
        let fact = evaluate(&access, &mut findings);
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(fact.target.unwrap().can_logon, Some(true));
    }

    #[test]
    fn empty_rdu_group_is_informational() {
        let mut findings = Vec::new();
        let mut access = default_access();
        access.rdu_member_count = Ok(0);
        evaluate(&access, &mut findings);
        assert_eq!(codes(&findings), ["ED-WIN-009"]);
        assert_eq!(findings[0].severity, Severity::Info);
    }

    #[test]
    fn user_outside_rdu_and_admins_is_refused() {
        let mut findings = Vec::new();
        let mut access = default_access();
        access.target = Some(target(&[SID_USERS]));
        let fact = evaluate(&access, &mut findings);
        assert!(codes(&findings).contains(&"ED-WIN-010"));
        let target = fact.target.unwrap();
        assert_eq!(target.can_logon, Some(false));
        assert_eq!(target.has_logon_right, Some(false));
    }

    #[test]
    fn policy_denial_beats_membership() {
        let mut findings = Vec::new();
        let mut access = default_access();
        access.deny_right = sids(&["S-1-5-21-1-2-3-1104"]);
        access.target = Some(target(&[SID_REMOTE_DESKTOP_USERS]));
        let fact = evaluate(&access, &mut findings);
        assert_eq!(codes(&findings), ["ED-WIN-011"]);
        assert_eq!(fact.broad_deny, Some(false));
        assert_eq!(fact.target.unwrap().denied_by_policy, Some(true));
    }

    #[test]
    fn broad_denial_is_named_without_accounts() {
        let mut findings = Vec::new();
        let mut access = default_access();
        access.deny_right = sids(&[SID_EVERYONE]);
        evaluate(&access, &mut findings);
        assert_eq!(codes(&findings), ["ED-WIN-011"]);
        assert!(findings[0].message.contains("Todos"));
    }

    #[test]
    fn rdu_without_logon_right_is_flagged() {
        let mut findings = Vec::new();
        let mut access = default_access();
        access.logon_right = sids(&[SID_ADMINISTRATORS]);
        evaluate(&access, &mut findings);
        assert_eq!(codes(&findings), ["ED-WIN-012"]);
    }

    #[test]
    fn unreadable_rights_need_administrator() {
        let mut findings = Vec::new();
        let mut access = default_access();
        access.logon_right = Err("acesso negado".to_owned());
        access.deny_right = Err("acesso negado".to_owned());
        access.target = Some(target(&[SID_REMOTE_DESKTOP_USERS]));
        let fact = evaluate(&access, &mut findings);
        assert_eq!(codes(&findings), ["ED-WIN-008", "ED-WIN-008"]);
        assert_eq!(fact.target.unwrap().can_logon, None);
    }

    #[test]
    fn sid_comparison_ignores_case() {
        let mut findings = Vec::new();
        let mut access = default_access();
        access.logon_right = sids(&["s-1-5-32-555", "s-1-5-32-544"]);
        let fact = evaluate(&access, &mut findings);
        assert_eq!(fact.rdu_has_logon_right, Some(true));
    }
}
