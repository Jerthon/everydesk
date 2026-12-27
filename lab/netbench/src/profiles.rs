//! Leitura do `netem/profiles.conf`, o mesmo arquivo que o `netem-profile.sh` aplica: uma fonte só
//! para a bancada manual e a automatizada.

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetProfile {
    pub name: String,
    /// 0 = sem limite de banda.
    pub rate_kbit: u32,
    pub rtt_ms: u32,
    pub jitter_ms: u32,
    pub loss_pct: f32,
}

pub fn parse(text: &str) -> anyhow::Result<Vec<NetProfile>> {
    let mut profiles = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [name, rate, rtt, jitter, loss] = fields[..] else {
            bail!(
                "linha {}: esperado 5 campos, achei {}",
                index + 1,
                fields.len()
            );
        };
        // Mesmo critério do script: o nome vira argumento de comando executado como root no namespace.
        let valid_name = name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c));
        if !valid_name {
            bail!("linha {}: nome de perfil inválido", index + 1);
        }
        let number = |value: &str, what: &str| -> anyhow::Result<u32> {
            value
                .parse()
                .with_context(|| format!("linha {}: {what} inválido", index + 1))
        };
        let loss_pct: f32 = loss
            .parse()
            .with_context(|| format!("linha {}: perda inválida", index + 1))?;
        if !(0.0..=100.0).contains(&loss_pct) {
            bail!("linha {}: perda fora de 0..=100", index + 1);
        }
        profiles.push(NetProfile {
            name: name.to_owned(),
            rate_kbit: number(rate, "taxa")?,
            rtt_ms: number(rtt, "RTT")?,
            jitter_ms: number(jitter, "jitter")?,
            loss_pct,
        });
    }
    Ok(profiles)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_real_profiles_file() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../netem/profiles.conf"
        ))
        .unwrap();
        let profiles = parse(&text).unwrap();
        let names: Vec<&str> = profiles.iter().map(|p| p.name.as_str()).collect();
        for expected in [
            "banda-0.5m",
            "rtt-200",
            "perda-5",
            "jitter-50",
            "lan",
            "pior-caso",
        ] {
            assert!(names.contains(&expected), "{expected} ausente");
        }
        let worst = profiles.iter().find(|p| p.name == "pior-caso").unwrap();
        assert_eq!(
            (worst.rate_kbit, worst.rtt_ms, worst.jitter_ms),
            (500, 200, 50)
        );
        assert!((worst.loss_pct - 5.0).abs() < f32::EPSILON);
    }

    #[test]
    fn rejects_malformed_lines() {
        assert!(parse("x 1 2 3").is_err());
        assert!(parse("Nome 1 2 3 4").is_err());
        assert!(parse("ok 1 2 3 101").is_err());
        assert!(parse("ok um 2 3 4").is_err());
        assert_eq!(parse("# só comentário\n\n").unwrap(), Vec::new());
    }
}
