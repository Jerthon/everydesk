//! Manifesto de atualização: JSON assinado com minisign em arquivo `.minisig` separado.

use std::collections::HashSet;
use std::fmt;

use semver::Version;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{ReleaseKeys, UpdateError};

pub const MANIFEST_SCHEMA: u32 = 1;
pub const MANIFEST_LIMIT: u64 = 256 * 1024;
pub const SIGNATURE_LIMIT: u64 = 8 * 1024;
/// Teto de sanidade: um MSI do produto tem dezenas de MB; acima disso o manifesto está errado.
pub const MAX_ARTIFACT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    /// Ex.: `everydesk-agent-win`, `everydesk-client-win`, `everydesk-agent-linux`.
    pub product: String,
    pub channel: String,
    pub version: Version,
    #[serde(with = "time::serde::rfc3339")]
    pub published_at: OffsetDateTime,
    /// Validade curta força a republicação periódica: impede que um espelho congele o cliente numa
    /// versão antiga servindo para sempre um manifesto antigo, porém legítimo.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    /// Versões abaixo desta deixam de ser suportadas: a atualização vira obrigatória.
    #[serde(default)]
    pub min_version: Option<Version>,
    #[serde(default)]
    pub rollback: Option<RollbackDirective>,
    #[serde(default)]
    pub artifacts: Vec<Artifact>,
}

/// Única forma de oferecer uma versão anterior: a equipe de release assina de quais versões o rollback
/// parte. Sem isto, versão menor que a instalada é recusada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackDirective {
    pub from: Vec<Version>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    /// Ex.: `windows-x86_64`.
    pub platform: String,
    pub kind: ArtifactKind,
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArtifactKind {
    Msi,
    Pkg,
    Rpm,
    Deb,
}

impl ArtifactKind {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Msi => "msi",
            Self::Pkg => "pkg",
            Self::Rpm => "rpm",
            Self::Deb => "deb",
        }
    }
}

impl fmt::Display for ArtifactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.extension())
    }
}

/// O que o cliente espera do manifesto; tudo o que não confere é recusado antes de qualquer download.
#[derive(Debug, Clone, Copy)]
pub struct Expectation<'a> {
    pub product: &'a str,
    pub channel: &'a str,
    pub current: &'a Version,
    pub now: OffsetDateTime,
    /// `published_at` do último manifesto aceito: impede replay de manifesto antigo, ainda que assinado.
    pub last_published_at: Option<OffsetDateTime>,
}

impl<'a> Expectation<'a> {
    /// Consulta avulsa (ex.: `everydeskctl update check`), sem histórico de manifestos aceitos.
    pub fn now(product: &'a str, channel: &'a str, current: &'a Version) -> Self {
        Self {
            product,
            channel,
            current,
            now: OffsetDateTime::now_utc(),
            last_published_at: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    UpToDate,
    Update { version: Version, mandatory: bool },
    Rollback { version: Version, reason: String },
}

impl Manifest {
    /// Assinatura antes de interpretar o conteúdo: JSON não verificado nunca chega ao parser.
    pub fn parse_verified(
        data: &[u8],
        signature: &str,
        keys: &ReleaseKeys,
    ) -> Result<Self, UpdateError> {
        keys.verify(data, signature)?;
        let manifest: Manifest =
            serde_json::from_slice(data).map_err(|e| UpdateError::Malformed(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), UpdateError> {
        let invalid = |msg: String| Err(UpdateError::Invalid(msg));
        if self.schema != MANIFEST_SCHEMA {
            return invalid(format!("schema {} não suportado", self.schema));
        }
        if !is_slug(&self.product) || !is_slug(&self.channel) {
            return invalid("produto ou canal fora do formato [a-z0-9-]".to_owned());
        }
        if let Some(expires) = self.expires_at
            && expires <= self.published_at
        {
            return invalid("expires_at não é posterior a published_at".to_owned());
        }
        if let Some(min) = &self.min_version
            && min > &self.version
        {
            return invalid("min_version maior que a versão publicada".to_owned());
        }
        if let Some(rollback) = &self.rollback {
            if rollback.from.is_empty() || rollback.reason.trim().is_empty() {
                return invalid("diretiva de rollback sem origem ou sem motivo".to_owned());
            }
            if rollback.from.iter().any(|v| v <= &self.version) {
                return invalid(
                    "rollback precisa partir de versões maiores que a publicada".to_owned(),
                );
            }
        }
        let mut seen = HashSet::new();
        for artifact in &self.artifacts {
            if !is_slug(&artifact.platform) {
                return invalid(format!("plataforma inválida: {}", artifact.platform));
            }
            if !seen.insert((artifact.platform.as_str(), artifact.kind)) {
                return invalid(format!(
                    "artefato duplicado para {} ({})",
                    artifact.platform, artifact.kind
                ));
            }
            if artifact.sha256.len() != 64
                || !artifact
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return invalid("sha256 deve ter 64 dígitos hexadecimais minúsculos".to_owned());
            }
            if artifact.size == 0 || artifact.size > MAX_ARTIFACT_BYTES {
                return invalid(format!("tamanho fora do limite: {}", artifact.size));
            }
            crate::validate_url(&artifact.url)?;
        }
        Ok(())
    }

    pub fn artifact_for(&self, platform: &str, kind: ArtifactKind) -> Option<&Artifact> {
        self.artifacts
            .iter()
            .find(|a| a.platform == platform && a.kind == kind)
    }

    pub fn evaluate(&self, expect: &Expectation<'_>) -> Result<Decision, UpdateError> {
        if self.product != expect.product || self.channel != expect.channel {
            return Err(UpdateError::WrongTarget(format!(
                "{}/{} (esperado {}/{})",
                self.product, self.channel, expect.product, expect.channel
            )));
        }
        if let Some(expires) = self.expires_at
            && expires <= expect.now
        {
            return Err(UpdateError::Expired(
                expires
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_default(),
            ));
        }
        if let Some(last) = expect.last_published_at
            && self.published_at < last
        {
            return Err(UpdateError::Stale);
        }
        match self.version.cmp(expect.current) {
            std::cmp::Ordering::Equal => Ok(Decision::UpToDate),
            std::cmp::Ordering::Greater => Ok(Decision::Update {
                version: self.version.clone(),
                mandatory: self
                    .min_version
                    .as_ref()
                    .is_some_and(|min| expect.current < min),
            }),
            std::cmp::Ordering::Less => match &self.rollback {
                Some(rollback) if rollback.from.contains(expect.current) => {
                    Ok(Decision::Rollback {
                        version: self.version.clone(),
                        reason: rollback.reason.clone(),
                    })
                }
                _ => Err(UpdateError::Downgrade {
                    current: expect.current.to_string(),
                    offered: self.version.to_string(),
                }),
            },
        }
    }
}

/// Baixa `url` e `url.minisig` com limites de tamanho e devolve o manifesto já verificado.
#[cfg(feature = "net")]
pub async fn fetch_verified(
    client: &reqwest::Client,
    url: &str,
    keys: &ReleaseKeys,
) -> Result<Manifest, UpdateError> {
    let data = crate::fetch::fetch_limited(client, url, MANIFEST_LIMIT).await?;
    let signature =
        crate::fetch::fetch_limited(client, &format!("{url}.minisig"), SIGNATURE_LIMIT).await?;
    let signature = String::from_utf8(signature).map_err(|_| UpdateError::InvalidSignature)?;
    Manifest::parse_verified(&data, &signature, keys)
}

fn is_slug(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) struct Signer {
        pub pair: minisign::KeyPair,
    }

    impl Signer {
        pub fn new() -> Self {
            Self {
                pair: minisign::KeyPair::generate_unencrypted_keypair().unwrap(),
            }
        }

        pub fn keys(&self) -> ReleaseKeys {
            let mut keys = ReleaseKeys::new();
            keys.add_public_key_file(&self.pair.pk.to_box().unwrap().into_string())
                .unwrap();
            keys
        }

        pub fn sign(&self, data: &[u8], comment: Option<&str>) -> String {
            minisign::sign(Some(&self.pair.pk), &self.pair.sk, data, comment, None)
                .unwrap()
                .into_string()
        }
    }

    pub(crate) fn manifest(version: &str) -> Manifest {
        Manifest {
            schema: MANIFEST_SCHEMA,
            product: "everydesk-agent-win".into(),
            channel: "stable".into(),
            version: Version::parse(version).unwrap(),
            published_at: time::macros::datetime!(2026-11-20 12:00 UTC),
            expires_at: Some(time::macros::datetime!(2026-12-20 12:00 UTC)),
            min_version: None,
            rollback: None,
            artifacts: vec![Artifact {
                platform: "windows-x86_64".into(),
                kind: ArtifactKind::Msi,
                url: format!("https://updates.example/stable/EveryDesk-{version}.msi"),
                sha256: "ab".repeat(32),
                size: 1024,
            }],
        }
    }

    fn expect<'a>(current: &'a Version) -> Expectation<'a> {
        Expectation {
            product: "everydesk-agent-win",
            channel: "stable",
            current,
            now: time::macros::datetime!(2026-11-23 12:00 UTC),
            last_published_at: None,
        }
    }

    #[test]
    fn verified_round_trip() {
        let signer = Signer::new();
        let data = serde_json::to_vec(&manifest("1.2.0")).unwrap();
        let sig = signer.sign(&data, None);
        let parsed = Manifest::parse_verified(&data, &sig, &signer.keys()).unwrap();
        assert_eq!(parsed.version, Version::new(1, 2, 0));
        let mut tampered = data.clone();
        let pos = tampered.iter().position(|b| *b == b'2').unwrap();
        tampered[pos] = b'9';
        assert!(matches!(
            Manifest::parse_verified(&tampered, &sig, &signer.keys()),
            Err(UpdateError::InvalidSignature)
        ));
        let other = Signer::new();
        assert!(matches!(
            Manifest::parse_verified(&data, &sig, &other.keys()),
            Err(UpdateError::InvalidSignature)
        ));
    }

    #[test]
    fn decisions() {
        let m = manifest("1.2.0");
        let current = Version::new(1, 1, 0);
        assert_eq!(
            m.evaluate(&expect(&current)).unwrap(),
            Decision::Update {
                version: Version::new(1, 2, 0),
                mandatory: false
            }
        );
        let same = Version::new(1, 2, 0);
        assert_eq!(m.evaluate(&expect(&same)).unwrap(), Decision::UpToDate);
        let newer = Version::new(1, 3, 0);
        assert!(matches!(
            m.evaluate(&expect(&newer)),
            Err(UpdateError::Downgrade { .. })
        ));

        let mut mandatory = manifest("1.2.0");
        mandatory.min_version = Some(Version::new(1, 1, 5));
        assert!(matches!(
            mandatory.evaluate(&expect(&current)).unwrap(),
            Decision::Update {
                mandatory: true,
                ..
            }
        ));
    }

    #[test]
    fn signed_rollback_only_from_listed_versions() {
        let mut m = manifest("1.2.0");
        m.rollback = Some(RollbackDirective {
            from: vec![Version::new(1, 3, 0)],
            reason: "regressão no instalador".into(),
        });
        m.validate().unwrap();
        let from = Version::new(1, 3, 0);
        assert!(matches!(
            m.evaluate(&expect(&from)).unwrap(),
            Decision::Rollback { .. }
        ));
        let other = Version::new(1, 3, 1);
        assert!(matches!(
            m.evaluate(&expect(&other)),
            Err(UpdateError::Downgrade { .. })
        ));
        m.rollback = Some(RollbackDirective {
            from: vec![Version::new(1, 1, 0)],
            reason: "x".into(),
        });
        assert!(m.validate().is_err());
    }

    #[test]
    fn freeze_and_replay_protection() {
        let m = manifest("1.2.0");
        let current = Version::new(1, 1, 0);
        let mut late = expect(&current);
        late.now = time::macros::datetime!(2027-01-01 00:00 UTC);
        assert!(matches!(m.evaluate(&late), Err(UpdateError::Expired(_))));
        let mut replay = expect(&current);
        replay.last_published_at = Some(time::macros::datetime!(2026-11-21 00:00 UTC));
        assert!(matches!(m.evaluate(&replay), Err(UpdateError::Stale)));
        let mut wrong = manifest("1.2.0");
        wrong.channel = "beta".into();
        assert!(matches!(
            wrong.evaluate(&expect(&current)),
            Err(UpdateError::WrongTarget(_))
        ));
    }

    #[test]
    fn validation_rejects_bad_artifacts() {
        let mut m = manifest("1.2.0");
        m.artifacts[0].sha256 = "AB".repeat(32);
        assert!(m.validate().is_err());
        let mut m = manifest("1.2.0");
        m.artifacts[0].url = "http://updates.example/x.msi".into();
        assert!(m.validate().is_err());
        let mut m = manifest("1.2.0");
        m.artifacts.push(m.artifacts[0].clone());
        assert!(m.validate().is_err());
        let mut m = manifest("1.2.0");
        m.artifacts[0].size = 0;
        assert!(m.validate().is_err());
        let mut m = manifest("1.2.0");
        m.product = "Produto com espaço".into();
        assert!(m.validate().is_err());
        let unknown = br#"{"schema":1,"product":"p","channel":"c","version":"1.0.0","published_at":"2026-11-20T00:00:00Z","extra":true}"#;
        assert!(serde_json::from_slice::<Manifest>(unknown).is_err());
    }
}
