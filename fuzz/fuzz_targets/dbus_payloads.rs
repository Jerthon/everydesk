#![no_main]
//! Payloads JSON dos métodos D-Bus (`ProvisionEndpoint`, `SetUnattendedAccess`) e os arquivos TOML
//! do state_dir que os persistem. Chegam de qualquer processo local antes do polkit decidir.

use std::net::IpAddr;

use arbitrary::Arbitrary;
use everydesk_core::endpoint::{EndpointSet, EndpointSpec, capability_check};
use everydesk_core::environment::EnvironmentFingerprint;
use everydesk_core::matrix::{Matrix, RuntimeFacts};
use everydesk_core::unattended::{AccessRequest, MinuteOfDay, UnattendedConfig, Weekday};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    payload: &'a str,
    uid: u32,
    gids: Vec<u32>,
    source: Option<[u8; 16]>,
    ipv4: bool,
    day: u8,
    hour: u8,
    minute: u8,
}

fuzz_target!(|input: Input<'_>| {
    let caps = Matrix {
        schema_version: Matrix::SCHEMA_VERSION,
        entries: Vec::new(),
    }
    .evaluate(&EnvironmentFingerprint::default(), &RuntimeFacts::default());
    if let Ok(spec) = serde_json::from_str::<EndpointSpec>(input.payload) {
        let _ = EndpointSet::default().validate_new(&spec, &caps);
        let _ = capability_check(&spec, &caps);
    }
    if let Ok(set) = toml::from_str::<EndpointSet>(input.payload) {
        let _ = set.revalidate(&caps);
    }
    let configs = [
        serde_json::from_str::<UnattendedConfig>(input.payload).ok(),
        toml::from_str::<UnattendedConfig>(input.payload).ok(),
    ];
    for config in configs.into_iter().flatten() {
        let _ = config.validate();
        let (Some(weekday), Some(minute)) = (
            Weekday::from_iso(input.day % 9),
            MinuteOfDay::new(input.hour % 26, input.minute % 62),
        ) else {
            continue;
        };
        let source = input.source.map(|b| {
            if input.ipv4 {
                IpAddr::from([b[0], b[1], b[2], b[3]])
            } else {
                IpAddr::from(b)
            }
        });
        let _ = config.authorize(&AccessRequest {
            uid: input.uid,
            gids: &input.gids,
            source,
            weekday,
            minute,
        });
    }
});
