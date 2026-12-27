use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Versão numérica pontuada; componentes ausentes valem zero na comparação.
#[derive(Debug, Clone)]
pub struct Version(Vec<u64>);

impl Version {
    /// Aceita versões reais de pacotes ("1:6.7.4-1.fc44", "7.1.8-200.fc44"): só a parte
    /// numérica inicial participa da comparação, que é o que a matriz precisa.
    pub fn parse_lenient(input: &str) -> Option<Self> {
        let text = input.trim();
        let text = match text.split_once(':') {
            Some((epoch, rest))
                if !epoch.is_empty() && epoch.chars().all(|c| c.is_ascii_digit()) =>
            {
                rest
            }
            _ => text,
        };
        let numeric: String = text
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let parts = numeric
            .split('.')
            .filter(|p| !p.is_empty())
            .map(|p| p.parse::<u64>().ok())
            .collect::<Option<Vec<_>>>()?;
        if parts.is_empty() {
            None
        } else {
            Some(Self(parts))
        }
    }

    pub fn components(&self) -> &[u64] {
        &self.0
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let len = self.0.len().max(other.0.len());
        for i in 0..len {
            let a = self.0.get(i).copied().unwrap_or(0);
            let b = other.0.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                Ordering::Equal => continue,
                unequal => return unequal,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Version {}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self.0.iter().map(u64::to_string).collect();
        f.write_str(&parts.join("."))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Eq,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("requisito de versão inválido: {0}")]
pub struct VersionReqError(String);

/// Conjunção de comparadores, ex.: `">=6.8.2, <6.9"`. Vazio ou `*` aceita qualquer versão.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionReq {
    raw: String,
    comparators: Vec<(Op, Version)>,
}

impl VersionReq {
    pub fn any() -> Self {
        Self {
            raw: "*".to_owned(),
            comparators: Vec::new(),
        }
    }

    pub fn is_any(&self) -> bool {
        self.comparators.is_empty()
    }

    pub fn matches(&self, version: &Version) -> bool {
        self.comparators.iter().all(|(op, bound)| match op {
            Op::Eq => version == bound,
            Op::Gt => version > bound,
            Op::Ge => version >= bound,
            Op::Lt => version < bound,
            Op::Le => version <= bound,
        })
    }

    /// Versão desconhecida só casa com requisito irrestrito.
    pub fn matches_str(&self, version: Option<&str>) -> bool {
        if self.is_any() {
            return true;
        }
        version
            .and_then(Version::parse_lenient)
            .is_some_and(|v| self.matches(&v))
    }
}

impl Default for VersionReq {
    fn default() -> Self {
        Self::any()
    }
}

impl FromStr for VersionReq {
    type Err = VersionReqError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let raw = s.trim();
        if raw.is_empty() || raw == "*" {
            return Ok(Self::any());
        }
        let mut comparators = Vec::new();
        for part in raw.split(',') {
            let part = part.trim();
            let (op, rest) = [
                (">=", Op::Ge),
                ("<=", Op::Le),
                ("==", Op::Eq),
                (">", Op::Gt),
                ("<", Op::Lt),
                ("=", Op::Eq),
            ]
            .iter()
            .find_map(|(prefix, op)| part.strip_prefix(prefix).map(|rest| (*op, rest)))
            .unwrap_or((Op::Eq, part));
            let rest = rest.trim();
            let version = Version::parse_lenient(rest)
                .filter(|v| v.to_string().len() == rest.len())
                .ok_or_else(|| VersionReqError(s.to_owned()))?;
            comparators.push((op, version));
        }
        Ok(Self {
            raw: raw.to_owned(),
            comparators,
        })
    }
}

impl fmt::Display for VersionReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl Serialize for VersionReq {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for VersionReq {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// Alternativas de nome separadas por `|`, comparação sem distinção de caixa; `*` aceita qualquer nome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamePattern {
    raw: String,
    alternatives: Vec<String>,
}

impl NamePattern {
    pub fn any() -> Self {
        Self {
            raw: "*".to_owned(),
            alternatives: Vec::new(),
        }
    }

    pub fn is_any(&self) -> bool {
        self.alternatives.is_empty()
    }

    pub fn matches(&self, name: &str) -> bool {
        self.is_any()
            || self
                .alternatives
                .iter()
                .any(|alt| alt.eq_ignore_ascii_case(name.trim()))
    }
}

impl Default for NamePattern {
    fn default() -> Self {
        Self::any()
    }
}

impl From<&str> for NamePattern {
    fn from(raw: &str) -> Self {
        let raw = raw.trim();
        if raw.is_empty() || raw == "*" {
            return Self::any();
        }
        Self {
            raw: raw.to_owned(),
            alternatives: raw
                .split('|')
                .map(str::trim)
                .filter(|a| !a.is_empty())
                .map(str::to_owned)
                .collect(),
        }
    }
}

impl fmt::Display for NamePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl Serialize for NamePattern {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for NamePattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(NamePattern::from(raw.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse_lenient(s).unwrap()
    }

    #[test]
    fn parses_package_versions() {
        assert_eq!(v("1:6.7.4-1.fc44").components(), &[6, 7, 4]);
        assert_eq!(v("7.1.8-200.fc44").components(), &[7, 1, 8]);
        assert_eq!(v("50.2").components(), &[50, 2]);
        assert!(Version::parse_lenient("abc").is_none());
    }

    #[test]
    fn missing_components_are_zero() {
        assert_eq!(v("6.8"), v("6.8.0"));
        assert!(v("6.8.1") > v("6.8"));
    }

    #[test]
    fn range_requirements() {
        let req: VersionReq = ">=6.8.2, <6.9".parse().unwrap();
        assert!(req.matches(&v("6.8.2")));
        assert!(req.matches(&v("6.8.10")));
        assert!(!req.matches(&v("6.7.4")));
        assert!(!req.matches(&v("6.9.0")));
        assert!(!req.matches_str(None));
        assert!(VersionReq::any().matches_str(None));
    }

    #[test]
    fn rejects_garbage_requirements() {
        assert!(">=6.x".parse::<VersionReq>().is_err());
        assert!(">=".parse::<VersionReq>().is_err());
    }

    #[test]
    fn name_patterns() {
        let p = NamePattern::from("plasmalogin|sddm");
        assert!(p.matches("SDDM"));
        assert!(!p.matches("gdm"));
        assert!(NamePattern::from("*").matches("qualquer"));
    }
}
