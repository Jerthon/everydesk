#![no_main]
//! Perfil de conexão do cliente (JSON/TOML importado pelo usuário ou vindo do CP).

use everydesk_core::profile::{ConnectionProfile, is_valid_host};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let _ = is_valid_host(text);
    let parsed = [
        serde_json::from_str::<ConnectionProfile>(text).ok(),
        toml::from_str::<ConnectionProfile>(text).ok(),
    ];
    for profile in parsed.into_iter().flatten() {
        if profile.validate().is_ok() {
            let json = serde_json::to_string(&profile).expect("perfil serializa");
            let back: ConnectionProfile =
                serde_json::from_str(&json).expect("ida e volta do perfil");
            assert_eq!(back, profile);
        }
    }
});
