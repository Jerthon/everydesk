#![no_main]
//! Corpos JSON da API do Control Plane e as validações de texto aplicadas antes do banco.

use arbitrary::Arbitrary;
use everydesk_cp::api::{admin, agents, check_text, devices, policies, sessions};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    kind: u8,
    body: &'a [u8],
    text: &'a str,
    max_chars: u8,
}

fuzz_target!(|input: Input<'_>| {
    let body = input.body;
    match input.kind % 8 {
        0 => drop(serde_json::from_slice::<devices::EnrollRequest>(body)),
        1 => drop(serde_json::from_slice::<agents::HeartbeatRequest>(body)),
        2 => drop(serde_json::from_slice::<agents::EventBatch>(body)),
        3 => drop(serde_json::from_slice::<sessions::AuthorizeRequest>(body)),
        4 => drop(serde_json::from_slice::<admin::CreateEnrollmentToken>(body)),
        5 => drop(serde_json::from_slice::<admin::AssignPolicy>(body)),
        6 => drop(serde_json::from_slice::<admin::CreateGrant>(body)),
        _ => drop(serde_json::from_slice::<policies::PutPolicy>(body)),
    }
    let _ = devices::check_hostname(input.text);
    let _ = devices::check_version(input.text);
    let _ = check_text("campo", input.text, usize::from(input.max_chars));
});
