use std::collections::VecDeque;

use everydesk_rdp::EngineMetrics;
use serde::Serialize;

/// Origem provável da limitação no painel de diagnóstico.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitingFactor {
    None,
    Network,
    Server,
    LocalDecode,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Diagnosis {
    pub factor: LimitingFactor,
    pub reason: String,
}

/// Meta de 30 fps: orçamento de ~33 ms por quadro.
const TARGET_FPS: f32 = 30.0;
const FRAME_BUDGET_MS: f32 = 1000.0 / TARGET_FPS;
/// Decodificar acima de 60% do orçamento já não deixa folga para upload e composição.
const DECODE_LIMIT_MS: f32 = FRAME_BUDGET_MS * 0.6;
const LOSS_LIMIT_PCT: f32 = 2.0;
/// Meta de input-to-photon na LAN.
const RTT_LIMIT_MS: f32 = 150.0;
/// RTT subindo bem acima do mínimo observado indica fila crescendo no caminho.
const QUEUEING_MS: f32 = 100.0;
const LOW_FPS: f32 = 15.0;
/// Abaixo disso a tela está praticamente parada e poucos quadros são normais.
const ACTIVITY_KBPS: f32 = 300.0;
const WINDOW: usize = 5;

/// Heurística com janela curta (medianas de ~5 s) para não oscilar a cada amostra; o algoritmo
/// adaptativo com histerese completa é da T-307 (M3).
#[derive(Debug, Default)]
pub struct Diagnostics {
    window: VecDeque<EngineMetrics>,
}

impl Diagnostics {
    pub fn push(&mut self, metrics: EngineMetrics) -> Diagnosis {
        if self.window.len() == WINDOW {
            self.window.pop_front();
        }
        self.window.push_back(metrics);
        diagnose(self.window.make_contiguous())
    }
}

pub fn diagnose(window: &[EngineMetrics]) -> Diagnosis {
    let fps = median(window.iter().map(|m| m.fps));
    let decode = median(window.iter().map(|m| m.decode_ms_avg));
    let bitrate = median(window.iter().map(|m| m.bitrate_kbps));
    let loss = median(window.iter().filter_map(|m| m.packet_loss_pct));
    let rtts: Vec<f32> = window.iter().filter_map(|m| m.rtt_ms).collect();
    let rtt = median(rtts.iter().copied());
    let rtt_floor = rtts.iter().copied().reduce(f32::min);

    let diagnosis = |factor, reason: String| Diagnosis { factor, reason };
    if let Some(decode) = decode.filter(|d| *d > DECODE_LIMIT_MS) {
        return diagnosis(
            LimitingFactor::LocalDecode,
            format!("decodificação local de {decode:.1} ms por quadro"),
        );
    }
    if let Some(loss) = loss.filter(|l| *l >= LOSS_LIMIT_PCT) {
        return diagnosis(LimitingFactor::Network, format!("perda de {loss:.1}%"));
    }
    if let Some(rtt) = rtt {
        if rtt >= RTT_LIMIT_MS {
            return diagnosis(LimitingFactor::Network, format!("RTT de {rtt:.0} ms"));
        }
        if rtt_floor.is_some_and(|floor| rtt - floor >= QUEUEING_MS) {
            return diagnosis(
                LimitingFactor::Network,
                format!("RTT subiu para {rtt:.0} ms: fila na rede"),
            );
        }
    }
    match (fps, bitrate) {
        (Some(fps), Some(kbps)) if fps < LOW_FPS && kbps >= ACTIVITY_KBPS => diagnosis(
            LimitingFactor::Server,
            format!("{fps:.0} fps com rede e decodificação folgadas: limite no servidor"),
        ),
        _ => diagnosis(LimitingFactor::None, "sem limitação aparente".to_owned()),
    }
}

fn median(values: impl Iterator<Item = f32>) -> Option<f32> {
    let mut values: Vec<f32> = values.filter(|v| v.is_finite()).collect();
    if values.is_empty() {
        return None;
    }
    values.sort_by(f32::total_cmp);
    Some(values[values.len() / 2])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(fps: f32, rtt: f32, loss: f32, decode: f32, kbps: f32) -> EngineMetrics {
        EngineMetrics {
            fps,
            rtt_ms: Some(rtt),
            packet_loss_pct: Some(loss),
            decode_ms_avg: decode,
            bitrate_kbps: kbps,
            ..EngineMetrics::default()
        }
    }

    fn factor(samples: &[EngineMetrics]) -> LimitingFactor {
        diagnose(samples).factor
    }

    #[test]
    fn healthy_session_has_no_limit() {
        assert_eq!(
            factor(&[sample(30.0, 8.0, 0.0, 4.0, 4000.0)]),
            LimitingFactor::None
        );
    }

    #[test]
    fn static_screen_is_not_blamed_on_server() {
        assert_eq!(
            factor(&[sample(2.0, 8.0, 0.0, 1.0, 40.0)]),
            LimitingFactor::None
        );
    }

    #[test]
    fn slow_decoder_points_to_local_decode() {
        assert_eq!(
            factor(&[sample(12.0, 300.0, 5.0, 45.0, 9000.0)]),
            LimitingFactor::LocalDecode
        );
    }

    #[test]
    fn loss_or_high_rtt_points_to_network() {
        assert_eq!(
            factor(&[sample(20.0, 20.0, 4.0, 3.0, 2000.0)]),
            LimitingFactor::Network
        );
        assert_eq!(
            factor(&[sample(20.0, 220.0, 0.0, 3.0, 2000.0)]),
            LimitingFactor::Network
        );
    }

    #[test]
    fn growing_rtt_points_to_queueing() {
        let samples = [
            sample(25.0, 10.0, 0.0, 3.0, 3000.0),
            sample(25.0, 125.0, 0.0, 3.0, 3000.0),
            sample(25.0, 130.0, 0.0, 3.0, 3000.0),
        ];
        assert_eq!(factor(&samples), LimitingFactor::Network);
    }

    #[test]
    fn few_frames_with_headroom_points_to_server() {
        assert_eq!(
            factor(&[sample(8.0, 10.0, 0.0, 3.0, 2500.0)]),
            LimitingFactor::Server
        );
    }

    #[test]
    fn window_smooths_single_spikes() {
        let mut diagnostics = Diagnostics::default();
        for _ in 0..4 {
            diagnostics.push(sample(30.0, 8.0, 0.0, 4.0, 4000.0));
        }
        let d = diagnostics.push(sample(30.0, 400.0, 0.0, 4.0, 4000.0));
        assert_eq!(d.factor, LimitingFactor::None);
    }
}
