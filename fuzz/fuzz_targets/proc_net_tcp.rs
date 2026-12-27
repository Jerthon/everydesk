#![no_main]
//! Parser de `/proc/net/tcp` usado pela sonda de portas e pelo vigia de transporte.

use arbitrary::Arbitrary;
use everydesk_probe::net::{established_on, listeners_on, parse_proc_net_tcp};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    content: &'a str,
    port: u16,
}

fuzz_target!(|input: Input<'_>| {
    let entries = parse_proc_net_tcp(input.content);
    for entry in listeners_on(&entries, input.port) {
        assert_eq!(entry.local.port(), input.port);
    }
    let _ = established_on(&entries, input.port);
});
