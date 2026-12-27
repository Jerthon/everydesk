#![no_main]
//! Requisição assinada EDv1 (ADR-025): cabeçalhos chegam de qualquer cliente antes da autenticação,
//! então o parser e a checagem de relógio não podem entrar em pânico com nenhum valor.

use arbitrary::Arbitrary;
use everydesk_cp::device_auth::{
    HEADER_DEVICE, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP, SignedHeaders,
    canonical_message, check_timestamp,
};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    device: &'a str,
    timestamp: &'a str,
    nonce: &'a str,
    signature: &'a str,
    now: i64,
    method: &'a str,
    path: &'a str,
    body: &'a [u8],
}

fuzz_target!(|input: Input<'_>| {
    let mut headers = http::HeaderMap::new();
    for (name, value) in [
        (HEADER_DEVICE, input.device),
        (HEADER_TIMESTAMP, input.timestamp),
        (HEADER_NONCE, input.nonce),
        (HEADER_SIGNATURE, input.signature),
    ] {
        if let Ok(value) = http::HeaderValue::from_str(value) {
            headers.insert(name, value);
        }
    }
    if let Ok(signed) = SignedHeaders::parse(&headers) {
        let _ = check_timestamp(signed.timestamp, input.now);
        let message = canonical_message(
            input.method,
            input.path,
            signed.timestamp,
            &signed.nonce_hex(),
            input.body,
        );
        assert!(message.starts_with("EDv1\n"));
    }
    let _ = check_timestamp(input.now.wrapping_neg(), input.now);
});
