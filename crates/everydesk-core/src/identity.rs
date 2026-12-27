use std::fmt;

use serde::{Deserialize, Serialize};

/// Formatos de identidade aceitos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKind {
    Local,
    LocalExplicit,
    HostQualified,
    DownLevel,
    Upn,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    #[error("identidade vazia")]
    Empty,
    #[error("identidade longa demais (máximo {max} caracteres)")]
    TooLong { max: usize },
    #[error("caractere de controle não permitido")]
    ControlCharacter,
    #[error("parte vazia na identidade")]
    EmptyPart,
    #[error("formato ambíguo: use DOMINIO\\usuario ou usuario@dominio, não os dois")]
    Ambiguous,
    #[error("mais de um separador '{0}'")]
    RepeatedSeparator(char),
    #[error("domínio informado no campo separado e também no usuário")]
    DomainConflict,
}

const MAX_LEN: usize = 512;

/// Identidade de conta como digitada; o formato original é reenviado sem normalização.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "IdentityRepr", into = "IdentityRepr")]
pub struct Identity {
    kind: IdentityKind,
    user: String,
    domain: Option<String>,
    entered: String,
}

impl Identity {
    pub fn parse(input: &str) -> Result<Self, IdentityError> {
        Self::parse_with_host(input, None)
    }

    /// `host_name` permite distinguir `HOST\usuario` (conta local) de `DOMINIO\usuario`.
    pub fn parse_with_host(input: &str, host_name: Option<&str>) -> Result<Self, IdentityError> {
        let entered = validate_text(input)?;
        let has_backslash = entered.contains('\\');
        let has_at = entered.contains('@');
        if has_backslash && has_at {
            return Err(IdentityError::Ambiguous);
        }
        if has_backslash {
            let (domain, user) = split_once_strict(&entered, '\\')?;
            let kind = if domain == "." {
                IdentityKind::LocalExplicit
            } else if host_name.is_some_and(|h| h.eq_ignore_ascii_case(domain)) {
                IdentityKind::HostQualified
            } else {
                IdentityKind::DownLevel
            };
            return Ok(Self {
                kind,
                user: user.to_owned(),
                domain: Some(domain.to_owned()),
                entered,
            });
        }
        if has_at {
            split_once_strict(&entered, '@')?;
            return Ok(Self {
                kind: IdentityKind::Upn,
                user: entered.clone(),
                domain: None,
                entered,
            });
        }
        Ok(Self {
            kind: IdentityKind::Local,
            user: entered.clone(),
            domain: None,
            entered,
        })
    }

    /// Campos separados de domínio e usuário: o campo de domínio tem precedência.
    pub fn from_fields(domain: Option<&str>, user: &str) -> Result<Self, IdentityError> {
        let domain = domain.map(str::trim).filter(|d| !d.is_empty());
        let Some(domain) = domain else {
            return Self::parse(user);
        };
        let user_text = validate_text(user)?;
        if user_text.contains('\\') || user_text.contains('@') {
            return Err(IdentityError::DomainConflict);
        }
        let domain_text = validate_text(domain)?;
        Self::parse(&format!("{domain_text}\\{user_text}"))
    }

    pub fn kind(&self) -> IdentityKind {
        self.kind
    }

    /// Nome do usuário sem domínio; para UPN é o UPN completo, que é o que o servidor espera.
    pub fn user(&self) -> &str {
        &self.user
    }

    pub fn domain(&self) -> Option<&str> {
        self.domain.as_deref()
    }

    pub fn as_entered(&self) -> &str {
        &self.entered
    }

    /// Par (domínio, usuário) no formato que clientes RDP enviam ao servidor.
    pub fn rdp_fields(&self) -> (Option<&str>, &str) {
        (self.domain.as_deref(), &self.user)
    }

    /// Nome para consulta NSS (`getpwnam`). Nunca reduz `DOMINIO\usuario` ao nome curto,
    /// porque um usuário local homônimo seria resolvido para o UID errado.
    pub fn nss_lookup_name(&self) -> &str {
        match self.kind {
            IdentityKind::LocalExplicit | IdentityKind::HostQualified => &self.user,
            _ => &self.entered,
        }
    }
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.entered)
    }
}

fn validate_text(input: &str) -> Result<String, IdentityError> {
    // Espaços nas pontas nunca fazem parte de nomes de conta RDP; espaços internos sim.
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(IdentityError::Empty);
    }
    if trimmed.chars().count() > MAX_LEN {
        return Err(IdentityError::TooLong { max: MAX_LEN });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(IdentityError::ControlCharacter);
    }
    Ok(trimmed.to_owned())
}

fn split_once_strict(text: &str, sep: char) -> Result<(&str, &str), IdentityError> {
    let (left, right) = text.split_once(sep).ok_or(IdentityError::EmptyPart)?;
    if right.contains(sep) {
        return Err(IdentityError::RepeatedSeparator(sep));
    }
    if left.trim().is_empty() || right.trim().is_empty() {
        return Err(IdentityError::EmptyPart);
    }
    Ok((left, right))
}

#[derive(Serialize, Deserialize)]
struct IdentityRepr {
    entered: String,
    kind: IdentityKind,
}

impl From<Identity> for IdentityRepr {
    fn from(value: Identity) -> Self {
        Self {
            entered: value.entered,
            kind: value.kind,
        }
    }
}

impl TryFrom<IdentityRepr> for Identity {
    type Error = IdentityError;

    fn try_from(repr: IdentityRepr) -> Result<Self, Self::Error> {
        let mut identity = Identity::parse(&repr.entered)?;
        // `HostQualified` depende do nome do host no momento do cadastro; preserva a decisão gravada.
        if repr.kind == IdentityKind::HostQualified && identity.kind == IdentityKind::DownLevel {
            identity.kind = IdentityKind::HostQualified;
        }
        Ok(identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_spec_table() {
        let cases = [
            ("maria", IdentityKind::Local, None, "maria"),
            (".\\maria", IdentityKind::LocalExplicit, Some("."), "maria"),
            (
                "CORP\\maria",
                IdentityKind::DownLevel,
                Some("CORP"),
                "maria",
            ),
            (
                "maria@empresa.example",
                IdentityKind::Upn,
                None,
                "maria@empresa.example",
            ),
        ];
        for (input, kind, domain, user) in cases {
            let id = Identity::parse(input).unwrap();
            assert_eq!(id.kind(), kind, "{input}");
            assert_eq!(id.domain(), domain, "{input}");
            assert_eq!(id.user(), user, "{input}");
            assert_eq!(id.as_entered(), input);
        }
    }

    #[test]
    fn host_qualified_needs_host_context() {
        let id = Identity::parse_with_host("PC01\\joao", Some("pc01")).unwrap();
        assert_eq!(id.kind(), IdentityKind::HostQualified);
        assert_eq!(id.nss_lookup_name(), "joao");
    }

    #[test]
    fn preserves_original_case_and_trims_edges() {
        let id = Identity::parse("  Corp\\Maria.Silva ").unwrap();
        assert_eq!(id.as_entered(), "Corp\\Maria.Silva");
        assert_eq!(id.rdp_fields(), (Some("Corp"), "Maria.Silva"));
    }

    #[test]
    fn rejects_invalid_forms() {
        assert_eq!(Identity::parse("   "), Err(IdentityError::Empty));
        assert_eq!(Identity::parse("CORP\\"), Err(IdentityError::EmptyPart));
        assert_eq!(Identity::parse("@realm"), Err(IdentityError::EmptyPart));
        assert_eq!(
            Identity::parse("A\\B\\c"),
            Err(IdentityError::RepeatedSeparator('\\'))
        );
        assert_eq!(
            Identity::parse("CORP\\maria@x"),
            Err(IdentityError::Ambiguous)
        );
        assert_eq!(
            Identity::parse("ma\u{0}ria"),
            Err(IdentityError::ControlCharacter)
        );
    }

    #[test]
    fn domain_field_takes_precedence() {
        let id = Identity::from_fields(Some("CORP"), "maria").unwrap();
        assert_eq!(id.as_entered(), "CORP\\maria");
        assert_eq!(
            Identity::from_fields(Some("CORP"), "OUTRO\\maria"),
            Err(IdentityError::DomainConflict)
        );
        let id = Identity::from_fields(Some("  "), "maria@empresa.example").unwrap();
        assert_eq!(id.kind(), IdentityKind::Upn);
    }

    #[test]
    fn domain_identity_never_falls_back_to_short_name() {
        let id = Identity::parse("CORP\\maria").unwrap();
        assert_eq!(id.nss_lookup_name(), "CORP\\maria");
    }

    #[test]
    fn serde_round_trip_keeps_host_qualified() {
        let id = Identity::parse_with_host("PC01\\joao", Some("PC01")).unwrap();
        let json = serde_json::to_string(&id).unwrap();
        let back: Identity = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);
    }
}
