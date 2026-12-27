//! Relatório comparativo: JSON completo e CSV com a variação de cada perfil contra a referência.

use std::fmt::Write as _;

use serde::Serialize;

use crate::probe::ProbeResult;

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub generated_at: String,
    /// Perfil usado como referência nas colunas comparativas (`lan` quando medido).
    pub baseline: Option<String>,
    pub results: Vec<ProbeResult>,
}

impl Report {
    pub fn new(generated_at: String, results: Vec<ProbeResult>) -> Self {
        let name = |result: &ProbeResult| result.profile.as_ref().map(|p| p.name.clone());
        let baseline = results
            .iter()
            .find(|r| r.connected && name(r).as_deref() == Some("lan"))
            .or_else(|| results.iter().find(|r| r.connected))
            .and_then(name);
        Self {
            generated_at,
            baseline,
            results,
        }
    }

    fn baseline_result(&self) -> Option<&ProbeResult> {
        let wanted = self.baseline.as_deref()?;
        self.results
            .iter()
            .find(|r| r.profile.as_ref().is_some_and(|p| p.name == wanted))
    }

    pub fn to_csv(&self) -> String {
        let mut out = String::from(
            "perfil,taxa_kbit,rtt_ms,jitter_ms,perda_pct,conectou,conexao_ms,fps,fps_vs_ref_pct,\
             quadro_p50_ms,quadro_p95_ms,input_p50_ms,input_p95_ms,input_p95_vs_ref_ms,\
             inputs_enviados,inputs_perdidos,travamentos,maior_lacuna_ms,kbps_entrada,kbps_saida,\
             erro\n",
        );
        let base = self.baseline_result();
        let number = |value: Option<f64>| value.map(|v| format!("{v:.1}")).unwrap_or_default();
        for result in &self.results {
            let (name, rate, rtt, jitter, loss) = match &result.profile {
                Some(p) => (
                    p.name.clone(),
                    p.rate_kbit.to_string(),
                    p.rtt_ms.to_string(),
                    p.jitter_ms.to_string(),
                    format!("{}", p.loss_pct),
                ),
                None => (
                    "sem-netem".to_owned(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                ),
            };
            let fps_vs = base
                .filter(|b| b.fps > 0.0 && result.connected)
                .map(|b| (result.fps / b.fps - 1.0) * 100.0);
            let input_vs = match (
                result.input_latency_ms.p95,
                base.and_then(|b| b.input_latency_ms.p95),
            ) {
                (Some(own), Some(reference)) => Some(own - reference),
                _ => None,
            };
            let fields = [
                name,
                rate,
                rtt,
                jitter,
                loss,
                result.connected.to_string(),
                number(result.connect_ms),
                format!("{:.1}", result.fps),
                number(fps_vs),
                number(result.frame_latency_ms.p50),
                number(result.frame_latency_ms.p95),
                number(result.input_latency_ms.p50),
                number(result.input_latency_ms.p95),
                number(input_vs),
                result.inputs_sent.to_string(),
                result.inputs_lost.to_string(),
                result.stalls.to_string(),
                format!("{:.0}", result.max_gap_ms),
                format!("{:.0}", result.kbps_in),
                format!("{:.0}", result.kbps_out),
                result.error.clone().unwrap_or_default(),
            ];
            let line: Vec<String> = fields.iter().map(|field| csv_field(field)).collect();
            let _ = writeln!(out, "{}", line.join(","));
        }
        out
    }
}

/// Mensagens de erro podem ter vírgula ou aspas: o campo vai entre aspas com aspas dobradas.
fn csv_field(value: &str) -> String {
    if value.contains([',', '"', '\n']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::Stats;
    use crate::profiles::NetProfile;

    fn result(name: &str, fps: f64, input_p95: f64) -> ProbeResult {
        ProbeResult {
            profile: Some(NetProfile {
                name: name.to_owned(),
                rate_kbit: 1000,
                rtt_ms: 20,
                jitter_ms: 0,
                loss_pct: 0.5,
            }),
            connected: true,
            fps,
            input_latency_ms: Stats {
                samples: 10,
                p50: Some(input_p95 / 2.0),
                p95: Some(input_p95),
                max: Some(input_p95),
            },
            ..ProbeResult::default()
        }
    }

    #[test]
    fn compares_against_lan_baseline() {
        let report = Report::new(
            "2026-11-23T00:00:00Z".to_owned(),
            vec![result("movel-4g", 15.0, 260.0), result("lan", 30.0, 40.0)],
        );
        assert_eq!(report.baseline.as_deref(), Some("lan"));
        let csv = report.to_csv();
        let line = csv.lines().find(|l| l.starts_with("movel-4g")).unwrap();
        let fields: Vec<&str> = line.split(',').collect();
        assert_eq!(fields[8], "-50.0", "fps 50% abaixo da referência");
        assert_eq!(fields[13], "220.0", "input p95 220 ms acima da referência");
    }

    #[test]
    fn errors_are_quoted() {
        let mut failed = result("pior-caso", 0.0, 0.0);
        failed.connected = false;
        failed.error = Some("tempo esgotado, \"etapa\" TLS".to_owned());
        let report = Report::new("t".to_owned(), vec![failed]);
        assert_eq!(report.baseline, None);
        let csv = report.to_csv();
        assert!(csv.contains("\"tempo esgotado, \"\"etapa\"\" TLS\""));
    }
}
