//! Exporter Prometheus local do agente (T-209). Desligado por padrão, só em loopback, e
//! alimentado pelos eventos de auditoria já redigidos: os rótulos são códigos `ED-*`, estados e ids de
//! endpoint, nunca usuário, sessão ou IP.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Instant;

use everydesk_audit::AuditEvent;
use everydesk_core::reason::ReasonCode;
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};

/// Fail-closed causado por invariante quebrado (os demais vêm de timeout ou estado desconhecido).
const INVARIANT_CODES: &[ReasonCode] = &[
    ReasonCode::PrivCurtainFailed,
    ReasonCode::PrivPhysicalOutputActive,
    ReasonCode::PrivPhysicalAudioActive,
    ReasonCode::PrivHostCaptureActive,
    ReasonCode::PrivLockLayerMissing,
    ReasonCode::PrivVirtualOutputMismatch,
    ReasonCode::PrivObservationStale,
];

pub fn install(listen: SocketAddr) -> anyhow::Result<()> {
    anyhow::ensure!(
        listen.ip().is_loopback(),
        "metrics_listen precisa ser loopback (recebido {listen})"
    );
    PrometheusBuilder::new()
        .with_http_listener(listen)
        .set_buckets_for_metric(
            Matcher::Full("everydesk_handoff_duration_ms".into()),
            &[250.0, 500.0, 1000.0, 2000.0, 3000.0, 5000.0, 10000.0],
        )?
        .set_buckets_for_metric(
            Matcher::Full("everydesk_revocation_propagation_ms".into()),
            &[100.0, 250.0, 500.0, 1000.0, 2000.0, 5000.0],
        )?
        .install()?;
    Ok(())
}

#[derive(Default)]
pub struct MetricsTap {
    /// Início do handoff por sessão; a chave nunca sai deste processo.
    handoffs: Mutex<HashMap<String, Instant>>,
    privacy: Mutex<HashMap<String, String>>,
}

fn field<'a>(e: &'a AuditEvent, key: &str) -> Option<&'a str> {
    e.fields.get(key).and_then(|v| v.as_str())
}

impl MetricsTap {
    pub fn observe(&self, e: &AuditEvent) {
        if e.component != "broker" {
            return;
        }
        let code = e.code.map(|c| c.code()).unwrap_or("none");
        match e.event.as_str() {
            "handoff_started" | "reconnect_started" => {
                if let (Some(session), Ok(mut map)) = (&e.session, self.handoffs.lock()) {
                    map.insert(session.clone(), Instant::now());
                }
            }
            "handoff_verified" => {
                let started = e
                    .session
                    .as_ref()
                    .and_then(|s| self.handoffs.lock().ok()?.remove(s));
                if let Some(t0) = started {
                    metrics::histogram!("everydesk_handoff_duration_ms")
                        .record(t0.elapsed().as_secs_f64() * 1000.0);
                }
            }
            "fail_closed_entered" => {
                metrics::counter!("everydesk_failclosed_total", "reason" => code).increment(1);
                if e.code.is_some_and(|c| INVARIANT_CODES.contains(&c)) {
                    metrics::counter!("everydesk_invariant_violations_total", "id" => code)
                        .increment(1);
                }
            }
            "remote_denied" => {
                metrics::counter!("everydesk_connections_denied_total", "code" => code)
                    .increment(1);
            }
            _ => {}
        }
        // Gauge em formato de enum: o estado atual do endpoint vale 1 e o anterior volta a 0.
        if let (Some(endpoint), Some(state)) = (field(e, "endpoint"), field(e, "privacy"))
            && let Ok(mut last) = self.privacy.lock()
        {
            if let Some(prev) = last.insert(endpoint.to_owned(), state.to_owned())
                && prev != state
            {
                metrics::gauge!("everydesk_privacy_state", "endpoint" => endpoint.to_owned(), "state" => prev)
                    .set(0.0);
            }
            metrics::gauge!("everydesk_privacy_state", "endpoint" => endpoint.to_owned(), "state" => state.to_owned())
                .set(1.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use everydesk_audit::Severity;
    use metrics_exporter_prometheus::PrometheusBuilder;

    use super::*;

    fn broker(event: &str) -> AuditEvent {
        AuditEvent::new("broker", event, Severity::Warning)
            .session("2".to_owned())
            .field("endpoint", "privado")
            .field("privacy", "PRIVATE_ACTIVE")
            .uid(1000)
            .field("remote", "203.0.113.9:5000")
    }

    #[test]
    fn exported_text_has_codes_but_no_identifiers() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let tap = MetricsTap::default();
        metrics::with_local_recorder(&recorder, || {
            tap.observe(&broker("handoff_started"));
            tap.observe(&broker("handoff_verified"));
            tap.observe(&broker("fail_closed_entered").code(ReasonCode::PrivPhysicalOutputActive));
            tap.observe(&broker("remote_denied").code(ReasonCode::PolDenied));
        });
        let text = handle.render();
        assert!(
            text.contains("everydesk_failclosed_total{reason=\"ED-PRIV-003\"} 1"),
            "{text}"
        );
        assert!(text.contains("everydesk_invariant_violations_total{id=\"ED-PRIV-003\"} 1"));
        assert!(text.contains("everydesk_connections_denied_total{code=\"ED-POL-001\"} 1"));
        assert!(text.contains("everydesk_handoff_duration_ms"));
        assert!(text.contains("state=\"PRIVATE_ACTIVE\""));
        // Só nomes e rótulos: a duração medida pode conter "1000" entre as casas decimais.
        let series: Vec<&str> = text
            .lines()
            .map(|line| line.rsplit_once(' ').map_or(line, |(series, _)| series))
            .collect();
        for secret in ["203.0.113.9", "1000", "session"] {
            assert!(
                series.iter().all(|s| !s.contains(secret)),
                "{secret} vazou: {text}"
            );
        }
    }

    #[test]
    fn non_loopback_listener_is_refused() {
        assert!(install("0.0.0.0:9469".parse().unwrap()).is_err());
    }
}
