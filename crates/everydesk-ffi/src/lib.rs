//! Superfície estável para a UI Flutter (T-112). `api` é o contrato em Rust; `capi`
//! expõe esse contrato ao Dart por uma ABI C mínima com JSON (ADR-006) e entrega os buffers da
//! textura aos runners nativos. Eventos saem por fila (`ed_poll_events`), lida num isolate dedicado.

#[cfg(target_os = "android")]
mod android;
pub mod api;
mod broker;
pub mod capi;
mod convert;
mod cp;
mod history;
mod keymap;
mod ssh;
mod state;
mod texture;
#[cfg(target_os = "linux")]
mod tray;
