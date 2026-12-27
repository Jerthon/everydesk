#![no_main]
//! Parser SSE do stream do CP no agente. O arquivo do agente é incluído direto (é só `std`), para o
//! alvo exercitar o código de produção. Propriedade: os eventos não dependem de como o TCP fatiou o
//! stream.

#[path = "../../crates/everydesk-agentd/src/sse.rs"]
#[allow(dead_code)]
mod sse;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    stream: &'a str,
    cuts: Vec<u16>,
}

fuzz_target!(|input: Input<'_>| {
    let whole = sse::SseParser::default().push(input.stream);
    let mut cuts: Vec<usize> = input
        .cuts
        .iter()
        .map(|c| usize::from(*c) % (input.stream.len() + 1))
        .filter(|c| input.stream.is_char_boundary(*c))
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    let mut parser = sse::SseParser::default();
    let mut events = Vec::new();
    let mut start = 0;
    for cut in cuts {
        events.extend(parser.push(&input.stream[start..cut]));
        start = cut;
    }
    events.extend(parser.push(&input.stream[start..]));
    assert_eq!(whole, events);
});
