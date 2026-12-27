use std::time::Duration;

/// Reconexão automática: backoff exponencial curto com jitter,
/// dentro de um orçamento de 15 s; esgotado, a reconexão passa a ser manual.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReconnectPolicy {
    pub budget: Duration,
    pub first_delay: Duration,
    /// Teto baixo de propósito: com esperas longas, uma queda de 10 s estouraria a meta de 15 s.
    pub max_delay: Duration,
    /// Fração de variação aleatória; evita que muitos clientes voltem no mesmo instante.
    pub jitter: f64,
    pub attempt_timeout: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            budget: Duration::from_secs(15),
            first_delay: Duration::from_millis(250),
            max_delay: Duration::from_secs(2),
            jitter: 0.2,
            attempt_timeout: Duration::from_secs(5),
        }
    }
}

impl ReconnectPolicy {
    /// Espera antes da tentativa `attempt` (0 = primeira).
    pub fn delay(&self, attempt: u32, rng: &mut fastrand::Rng) -> Duration {
        let base = self
            .first_delay
            .saturating_mul(2u32.saturating_pow(attempt))
            .min(self.max_delay);
        let jitter = self.jitter.clamp(0.0, 1.0);
        base.mul_f64(1.0 + jitter * (rng.f64() * 2.0 - 1.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays_grow_then_cap_with_bounded_jitter() {
        let policy = ReconnectPolicy::default();
        let mut rng = fastrand::Rng::with_seed(7);
        for attempt in 0..12 {
            let nominal = Duration::from_millis(250)
                .saturating_mul(2u32.pow(attempt.min(10)))
                .min(Duration::from_secs(2));
            let delay = policy.delay(attempt, &mut rng);
            assert!(
                delay >= nominal.mul_f64(0.8) && delay <= nominal.mul_f64(1.2),
                "{attempt}: {delay:?}"
            );
        }
    }

    #[test]
    fn a_ten_second_outage_fits_the_budget() {
        // Com o pior jitter, ainda há tentativa logo depois de 10 s e antes de 15 s.
        let policy = ReconnectPolicy {
            jitter: 0.0,
            ..ReconnectPolicy::default()
        };
        let mut rng = fastrand::Rng::with_seed(1);
        let mut elapsed = Duration::ZERO;
        let mut attempts_after_outage = Vec::new();
        for attempt in 0.. {
            elapsed += policy.delay(attempt, &mut rng).mul_f64(1.2);
            if elapsed >= policy.budget {
                break;
            }
            if elapsed >= Duration::from_secs(10) {
                attempts_after_outage.push(elapsed);
            }
        }
        assert!(
            attempts_after_outage
                .first()
                .is_some_and(|t| *t <= Duration::from_secs(13))
        );
    }

    #[test]
    fn huge_attempt_numbers_do_not_overflow() {
        let policy = ReconnectPolicy::default();
        let mut rng = fastrand::Rng::with_seed(3);
        assert!(policy.delay(u32::MAX, &mut rng) <= Duration::from_millis(2400));
    }
}
