#![no_main]
//! Matriz de compatibilidade (TOML, ADR-021): nada derruba o parser nem o avaliador, e o que o parser
//! aceita sobrevive à ida e volta pela serialização (a matriz é republicada pelo canal e pelo CP).

use everydesk_core::capability::CapabilityStatus;
use everydesk_core::environment::EnvironmentFingerprint;
use everydesk_core::matrix::{BackendRuntime, Matrix, RuntimeFacts};
use everydesk_core::mode::{BackendId, CurtainMechanism};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (&str, &str)| {
    let (text, fingerprint) = input;
    let Ok(matrix) = Matrix::parse(text) else {
        return;
    };
    let fingerprint: EnvironmentFingerprint = serde_json::from_str(fingerprint).unwrap_or_default();
    // Todo backend com todos os modos declarados, para o avaliador percorrer as entradas que casam.
    let runtime = RuntimeFacts {
        backends: BackendId::ALL
            .into_iter()
            .map(|backend| BackendRuntime {
                backend,
                version: fingerprint
                    .backends
                    .iter()
                    .find(|b| b.backend == backend)
                    .map(|b| b.version.clone()),
                probe: Ok(()),
                curtain_mechanism: Some(CurtainMechanism::SeatSwitch),
                modes: backend
                    .modes_offered()
                    .iter()
                    .map(|mode| (*mode, CapabilityStatus::Supported))
                    .collect(),
                features: Default::default(),
                transport_nla: None,
            })
            .collect(),
    };
    let _ = matrix.evaluate(&fingerprint, &runtime);
    let again = toml::to_string(&matrix).expect("matriz aceita precisa serializar");
    Matrix::parse(&again).expect("ida e volta da matriz");
});
