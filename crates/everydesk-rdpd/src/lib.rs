//! Partes do `everydesk-rdpd` que não dependem do portal, do agente nem da configuração. O servidor é o
//! binário (`main.rs`); os alvos de fuzzing (`fuzz/`, T-195) exercitam estas com entrada qualquer.

pub mod gfx;
pub mod input;
pub mod limit;
pub mod text;
