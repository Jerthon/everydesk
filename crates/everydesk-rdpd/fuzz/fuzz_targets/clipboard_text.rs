#![no_main]
//! Texto da área de transferência: o que o cliente manda (UTF-16LE qualquer, até ímpar) e o que vai para
//! ele. Nada passa do primeiro NUL, e a conversão para o Windows não deixa LF sem CR nem dobra CRLF.

use everydesk_rdpd::text::{crlf, decode_utf16, lf};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let from_client = decode_utf16(data);
    assert!(!from_client.contains('\0'));
    let session = lf(&from_client);
    let windows = crlf(&session);
    assert!(
        windows
            .match_indices('\n')
            .all(|(i, _)| windows.as_bytes().get(i.wrapping_sub(1)) == Some(&b'\r')),
        "{windows:?}"
    );
    assert_eq!(crlf(&windows), windows);
    assert_eq!(lf(&windows), lf(&session));
    if let Ok(text) = std::str::from_utf8(data) {
        let windows = crlf(text);
        assert_eq!(crlf(&windows), windows);
    }
});
