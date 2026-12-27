#![no_main]
//! Política (TOML local e JSON vindo do CP): documento aceito continua válido e volta
//! idêntico da serialização — o agente reverifica a política em cache a cada boot.

use everydesk_core::policy::PolicyDocument;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    for doc in [
        PolicyDocument::from_toml(text),
        PolicyDocument::from_json(text),
    ]
    .into_iter()
    .flatten()
    {
        doc.validate()
            .expect("documento aceito precisa continuar válido");
        let json = serde_json::to_string(&doc).expect("política serializa");
        let back = PolicyDocument::from_json(&json).expect("ida e volta da política");
        assert_eq!(back, doc);
        let _ = doc.share_max_secs();
    }
});
