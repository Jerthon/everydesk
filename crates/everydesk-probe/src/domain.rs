//! Ingresso e estado de domínio AD via realmd/SSSD (T-408).
//!
//! Só leitura aqui: `realm list`/`realm discover` funcionam sem privilégio. O ingresso roda o próprio
//! `realm join` no terminal do administrador, que digita a senha do AD direto para o realmd.

use serde::{Deserialize, Serialize};

use crate::exec::CommandRunner;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Realm {
    pub name: String,
    pub realm_name: Option<String>,
    pub configured: Option<String>,
    pub server_software: Option<String>,
    pub client_software: Option<String>,
    pub login_formats: Vec<String>,
    pub login_policy: Option<String>,
    pub permitted_groups: Vec<String>,
}

impl Realm {
    /// `configured: no` aparece no `realm discover` de domínio ainda não ingressado.
    pub fn is_joined(&self) -> bool {
        self.configured
            .as_deref()
            .is_some_and(|c| !c.is_empty() && c != "no")
    }
}

/// Formato do realmd: nome do realm sem indentação, propriedades `chave: valor` indentadas.
pub fn parse_realms(text: &str) -> Vec<Realm> {
    let mut out: Vec<Realm> = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(char::is_whitespace) {
            out.push(Realm {
                name: line.trim().to_owned(),
                ..Realm::default()
            });
            continue;
        }
        let (Some(realm), Some((key, value))) = (out.last_mut(), line.trim().split_once(':'))
        else {
            continue;
        };
        let value = value.trim().to_owned();
        match key.trim() {
            "realm-name" => realm.realm_name = Some(value),
            "configured" => realm.configured = Some(value),
            "server-software" => realm.server_software = Some(value),
            "client-software" => realm.client_software = Some(value),
            "login-formats" => realm.login_formats.push(value),
            "login-policy" => realm.login_policy = Some(value),
            "permitted-groups" => realm
                .permitted_groups
                .extend(value.split(',').map(|g| g.trim().to_owned())),
            _ => {}
        }
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainStatus {
    pub realmd_available: bool,
    pub realms: Vec<Realm>,
    pub sssd_active: bool,
    pub problems: Vec<String>,
}

pub async fn status(runner: &dyn CommandRunner) -> DomainStatus {
    let mut st = DomainStatus::default();
    match runner.run("realm", &["list"], None).await {
        Ok(out) if out.success() => {
            st.realmd_available = true;
            st.realms = parse_realms(&out.stdout);
        }
        _ => {}
    }
    st.sssd_active = runner
        .run("systemctl", &["is-active", "--quiet", "sssd"], None)
        .await
        .is_ok_and(|o| o.success());
    for realm in st.realms.iter().filter(|r| r.is_joined()) {
        if realm.client_software.as_deref() != Some("sssd") {
            st.problems.push(format!(
                "{}: cliente {:?} — o EveryDesk só homologa SSSD",
                realm.name, realm.client_software
            ));
        }
        if !st.sssd_active {
            st.problems.push(format!(
                "{}: sssd parado — contas do domínio não autenticam e o acesso falha fechado",
                realm.name
            ));
        }
        if realm.login_policy.as_deref() == Some("allow-any-login") {
            st.problems.push(format!(
                "{}: qualquer conta do domínio pode entrar; restrinja com `realm permit -g <grupo>`",
                realm.name
            ));
        }
    }
    st
}

/// Domínio informado pelo administrador vira argumento do realm: só caracteres de nome DNS.
pub fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && !domain.starts_with(['-', '.'])
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

/// Conta de domínio aparece como `user@dominio` ou `DOMINIO\user` (formatos do SSSD).
pub fn is_domain_account(name: &str) -> bool {
    name.contains('@') || name.contains('\\')
}

pub async fn discover(runner: &dyn CommandRunner, domain: &str) -> Result<Vec<Realm>, String> {
    if !valid_domain(domain) {
        return Err(format!("domínio inválido: {domain}"));
    }
    let out = runner
        .run("realm", &["discover", domain], None)
        .await
        .map_err(|e| e.to_string())?;
    if out.success() {
        Ok(parse_realms(&out.stdout))
    } else {
        Err(format!("realm discover falhou: {}", out.stderr.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::FakeRunner;

    const LIST: &str = "corp.example.com
  type: kerberos
  realm-name: CORP.EXAMPLE.COM
  domain-name: corp.example.com
  configured: kerberos-member
  server-software: active-directory
  client-software: sssd
  required-package: sssd
  login-formats: %U@corp.example.com
  login-policy: allow-permitted-logins
  permitted-groups: acesso-remoto, ti
";

    #[test]
    fn parses_realm_list() {
        let realms = parse_realms(LIST);
        assert_eq!(realms.len(), 1);
        let r = &realms[0];
        assert!(r.is_joined());
        assert_eq!(r.realm_name.as_deref(), Some("CORP.EXAMPLE.COM"));
        assert_eq!(r.login_formats, vec!["%U@corp.example.com"]);
        assert_eq!(r.permitted_groups, vec!["acesso-remoto", "ti"]);
    }

    #[tokio::test]
    async fn stopped_sssd_and_open_policy_are_problems() {
        let runner = FakeRunner::new();
        runner.respond(
            "realm list",
            0,
            &LIST.replace("allow-permitted-logins", "allow-any-login"),
        );
        runner.respond("systemctl is-active --quiet sssd", 3, "");
        let st = status(&runner).await;
        assert!(st.realmd_available && !st.sssd_active);
        assert_eq!(st.problems.len(), 2, "{:?}", st.problems);
    }

    #[tokio::test]
    async fn discover_rejects_option_like_domains() {
        let runner = FakeRunner::new();
        assert!(discover(&runner, "--install=/").await.is_err());
        assert!(discover(&runner, "corp.example.com; rm").await.is_err());
        assert!(runner.calls().is_empty());
    }

    #[test]
    fn domain_accounts_are_recognized() {
        assert!(is_domain_account("maria@corp.example.com"));
        assert!(is_domain_account("CORP\\maria"));
        assert!(!is_domain_account("maria"));
    }
}
