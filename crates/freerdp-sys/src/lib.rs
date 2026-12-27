//! Bindings brutos do FreeRDP 3 (ADR-002; séries 3.33 e 3.34), gerados pelo bindgen a partir dos
//! headers do sistema. Toda a API aqui é `unsafe` por natureza (C puro); o uso seguro fica no módulo
//! `freerdp` do `everydesk-rdp`, que é o único consumidor.
// O workspace nega unsafe_code; FFI gerado não existe sem ele, e o escopo é só este crate.
#![allow(unsafe_code)]
#![allow(
    non_upper_case_globals,
    non_camel_case_types,
    non_snake_case,
    dead_code,
    missing_debug_implementations,
    clippy::all,
    clippy::pedantic,
    unnecessary_transmutes
)]

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

/// Série dos headers do build, como `3.34`: o layout das structs destes bindings só vale com ela.
pub const FREERDP_SERIES: &str = env!("FREERDP_SERIES");
