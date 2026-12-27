//! Qualidade adaptativa no cliente (T-307). O codificador é do servidor; o cliente
//! só controla o que pede: fila de quadros, codecs e efeitos visuais (esses dois só valem numa
//! próxima conexão). A resolução fica fora: segue a janela (ver `QualityState` no motor FreeRDP).
//! A decisão usa atraso de fila (RTT acima do mínimo recente), perda e jitter, com histerese para
//! não oscilar.

use std::collections::VecDeque;
use std::time::Duration;

use everydesk_core::profile::ClientKnobs;
use serde::{Deserialize, Serialize};

/// Uma amostra por intervalo de medição (500–1000 ms).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct NetSample {
    pub interval: Duration,
    pub rtt_ms: Option<f32>,
    /// Bytes recebidos no intervalo.
    pub bytes_received: u64,
    /// Retransmissões sobre segmentos enviados no intervalo, em %; proxy de perda no TCP.
    pub loss_pct: Option<f32>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct NetEstimate {
    /// RTT suavizado, para exibição e diagnóstico.
    pub rtt_ms: Option<f32>,
    /// Última amostra de RTT: a decisão usa o valor instantâneo, porque a média atrasaria a
    /// percepção de que a fila esvaziou e a qualidade continuaria caindo depois da melhora.
    pub rtt_last_ms: Option<f32>,
    /// Menor RTT da janela recente: aproxima o atraso de propagação sem fila.
    pub rtt_min_ms: Option<f32>,
    pub jitter_ms: Option<f32>,
    pub throughput_kbps: f32,
    pub loss_pct: Option<f32>,
}

impl NetEstimate {
    /// Atraso que a fila acrescenta ao caminho; cresce antes da perda quando o enlace satura.
    pub fn queue_delay_ms(&self) -> Option<f32> {
        Some((self.rtt_last_ms? - self.rtt_min_ms?).max(0.0))
    }
}

const RTT_WINDOW: usize = 30;

#[derive(Debug, Clone, Default)]
pub struct Estimator {
    srtt: Option<f32>,
    jitter: Option<f32>,
    last_rtt: Option<f32>,
    recent_rtts: VecDeque<f32>,
    throughput: Option<f32>,
    loss: Option<f32>,
}

impl Estimator {
    pub fn push(&mut self, sample: &NetSample) -> NetEstimate {
        if let Some(rtt) = sample.rtt_ms.filter(|r| r.is_finite() && *r >= 0.0) {
            self.srtt = Some(ewma(self.srtt, rtt, 0.3));
            if let Some(last) = self.last_rtt {
                // RFC 3550 §6.4.1, com peso maior porque a amostra já é de ~1 s.
                self.jitter = Some(ewma(self.jitter, (rtt - last).abs(), 0.25));
            }
            self.last_rtt = Some(rtt);
            self.recent_rtts.push_back(rtt);
            if self.recent_rtts.len() > RTT_WINDOW {
                self.recent_rtts.pop_front();
            }
        }
        let secs = sample.interval.as_secs_f32();
        if secs > 0.0 {
            let kbps = sample.bytes_received as f32 * 8.0 / 1000.0 / secs;
            self.throughput = Some(ewma(self.throughput, kbps, 0.3));
        }
        if let Some(loss) = sample.loss_pct.filter(|l| l.is_finite()) {
            self.loss = Some(ewma(self.loss, loss.clamp(0.0, 100.0), 0.3));
        }
        NetEstimate {
            rtt_ms: self.srtt,
            rtt_last_ms: self.last_rtt,
            rtt_min_ms: self.recent_rtts.iter().copied().reduce(f32::min),
            jitter_ms: self.jitter,
            throughput_kbps: self.throughput.unwrap_or(0.0),
            loss_pct: self.loss,
        }
    }
}

fn ewma(current: Option<f32>, sample: f32, alpha: f32) -> f32 {
    match current {
        Some(value) => value + alpha * (sample - value),
        None => sample,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityLevel {
    Minimal,
    Reduced,
    Balanced,
    Full,
}

impl QualityLevel {
    const fn lower(self) -> Self {
        match self {
            Self::Full => Self::Balanced,
            Self::Balanced => Self::Reduced,
            Self::Reduced | Self::Minimal => Self::Minimal,
        }
    }

    const fn higher(self) -> Self {
        match self {
            Self::Minimal => Self::Reduced,
            Self::Reduced => Self::Balanced,
            Self::Balanced | Self::Full => Self::Full,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityDecision {
    pub level: QualityLevel,
    pub frame_queue_depth: u8,
    /// Para a próxima conexão: AVC420 custa menos banda que AVC444.
    pub prefer_avc420: bool,
    /// Para a próxima conexão: sem papel de parede e animações.
    pub disable_visual_effects: bool,
}

/// Ticks seguidos de congestionamento antes de reduzir: reagir rápido evita fila crescente.
const DOWN_AFTER: u32 = 2;
/// Ticks seguidos saudáveis antes de subir: devagar, para não oscilar.
const UP_AFTER: u32 = 10;
/// Ticks mínimos entre mudanças, para o efeito da anterior aparecer na medição.
const MIN_DWELL: u32 = 3;

#[derive(Debug, Clone)]
pub struct Controller {
    level: QualityLevel,
    queue_cap: u8,
    congested_ticks: u32,
    healthy_ticks: u32,
    since_change: u32,
}

impl Controller {
    pub fn new(knobs: &ClientKnobs) -> Self {
        Self {
            level: QualityLevel::Full,
            queue_cap: knobs.frame_queue_depth.unwrap_or(3).clamp(1, 8),
            congested_ticks: 0,
            healthy_ticks: 0,
            since_change: MIN_DWELL,
        }
    }

    pub fn level(&self) -> QualityLevel {
        self.level
    }

    pub fn current(&self) -> QualityDecision {
        let level = self.level;
        QualityDecision {
            level,
            frame_queue_depth: match level {
                QualityLevel::Full => self.queue_cap,
                QualityLevel::Balanced => self.queue_cap.min(2),
                QualityLevel::Reduced | QualityLevel::Minimal => 1,
            },
            prefer_avc420: level <= QualityLevel::Reduced,
            disable_visual_effects: level <= QualityLevel::Balanced,
        }
    }

    /// Devolve a nova decisão só quando o nível muda.
    pub fn observe(&mut self, estimate: &NetEstimate) -> Option<QualityDecision> {
        self.since_change = self.since_change.saturating_add(1);
        match classify(estimate) {
            Signal::Congested => {
                self.congested_ticks += 1;
                self.healthy_ticks = 0;
            }
            Signal::Healthy => {
                self.healthy_ticks += 1;
                self.congested_ticks = 0;
            }
            Signal::Neutral => {
                self.healthy_ticks = 0;
                self.congested_ticks = 0;
            }
        }
        if self.since_change < MIN_DWELL {
            return None;
        }
        let next = if self.congested_ticks >= DOWN_AFTER {
            self.level.lower()
        } else if self.healthy_ticks >= UP_AFTER {
            self.level.higher()
        } else {
            return None;
        };
        if next == self.level {
            return None;
        }
        self.level = next;
        self.since_change = 0;
        self.congested_ticks = 0;
        self.healthy_ticks = 0;
        Some(self.current())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signal {
    Congested,
    Healthy,
    Neutral,
}

fn classify(estimate: &NetEstimate) -> Signal {
    let loss = estimate.loss_pct.unwrap_or(0.0);
    let (Some(queue), Some(base)) = (estimate.queue_delay_ms(), estimate.rtt_min_ms) else {
        // Sem RTT, só a perda informa; ausência de dado não justifica subir a qualidade.
        return if loss > 2.0 {
            Signal::Congested
        } else {
            Signal::Neutral
        };
    };
    let jitter = estimate.jitter_ms.unwrap_or(0.0);
    let healthy_queue = (0.2 * base).max(10.0);
    // Jitter sozinho não é congestionamento: a queda brusca do RTT quando a fila esvazia também
    // gera variação alta, e isso é melhora.
    let unstable = jitter > (0.5 * base).max(40.0) && queue >= healthy_queue;
    if queue > (0.5 * base).max(30.0) || loss > 2.0 || unstable {
        Signal::Congested
    } else if queue < healthy_queue && loss < 0.5 {
        Signal::Healthy
    } else {
        Signal::Neutral
    }
}

#[cfg(test)]
mod tests {
    use everydesk_core::profile::NetworkProfile;

    use super::*;

    fn sample(rtt: f32, loss: f32) -> NetSample {
        NetSample {
            interval: Duration::from_secs(1),
            rtt_ms: Some(rtt),
            bytes_received: 500_000,
            loss_pct: Some(loss),
        }
    }

    fn run(controller: &mut Controller, estimator: &mut Estimator, samples: &[NetSample]) {
        for s in samples {
            let estimate = estimator.push(s);
            controller.observe(&estimate);
        }
    }

    #[test]
    fn estimator_tracks_throughput_jitter_and_baseline() {
        let mut est = Estimator::default();
        let first = est.push(&sample(20.0, 0.0));
        assert_eq!(first.rtt_ms, Some(20.0));
        assert_eq!(first.jitter_ms, None);
        assert!((first.throughput_kbps - 4000.0).abs() < 0.1);
        let second = est.push(&sample(40.0, 0.0));
        assert_eq!(second.rtt_min_ms, Some(20.0));
        assert!(second.jitter_ms.unwrap() > 0.0);
        assert!(second.queue_delay_ms().unwrap() > 0.0);
    }

    #[test]
    fn stable_network_keeps_full_quality() {
        let mut c = Controller::new(&NetworkProfile::Auto.knobs());
        let mut e = Estimator::default();
        run(&mut c, &mut e, &[sample(15.0, 0.0); 30]);
        assert_eq!(c.level(), QualityLevel::Full);
    }

    #[test]
    fn growing_queue_steps_down_fast_and_recovers_slowly() {
        let mut c = Controller::new(&NetworkProfile::Auto.knobs());
        let mut e = Estimator::default();
        run(&mut c, &mut e, &[sample(20.0, 0.0); 5]);
        // Enlace saturado: RTT sobe muito acima do mínimo recente.
        run(&mut c, &mut e, &[sample(250.0, 0.0); 6]);
        assert!(c.level() < QualityLevel::Full, "deveria ter reduzido");
        let reduced = c.level();
        run(&mut c, &mut e, &[sample(20.0, 0.0); 5]);
        assert_eq!(c.level(), reduced, "subida exige período saudável longo");
        run(&mut c, &mut e, &[sample(20.0, 0.0); 40]);
        assert_eq!(c.level(), QualityLevel::Full);
    }

    #[test]
    fn persistent_loss_converges_to_minimal_without_oscillation() {
        let mut c = Controller::new(&NetworkProfile::Auto.knobs());
        let mut e = Estimator::default();
        let mut levels = Vec::new();
        for _ in 0..40 {
            let estimate = e.push(&sample(60.0, 3.0));
            c.observe(&estimate);
            levels.push(c.level());
        }
        assert_eq!(c.level(), QualityLevel::Minimal);
        assert!(
            levels.windows(2).all(|w| w[1] <= w[0]),
            "nunca sobe sob perda"
        );
        assert_eq!(c.current().frame_queue_depth, 1);
        assert!(c.current().prefer_avc420);
    }

    #[test]
    fn data_saver_keeps_one_frame_in_flight() {
        let c = Controller::new(&NetworkProfile::DataSaver.knobs());
        assert_eq!(c.current().frame_queue_depth, 1);
    }

    #[test]
    fn missing_rtt_never_raises_quality() {
        let mut c = Controller::new(&NetworkProfile::Auto.knobs());
        let mut e = Estimator::default();
        let no_rtt = NetSample {
            interval: Duration::from_secs(1),
            rtt_ms: None,
            bytes_received: 1000,
            loss_pct: None,
        };
        run(&mut c, &mut e, &[sample(20.0, 0.0); 3]);
        run(&mut c, &mut e, &[sample(300.0, 0.0); 8]);
        let low = c.level();
        run(&mut c, &mut e, &[no_rtt; 30]);
        assert!(c.level() <= low);
    }
}
