#![no_main]
//! Editor INI do `krdpserverrc` (adaptador KRdp). Com seção, chave e valor bem-formados, o que se
//! grava é o que se lê e gravar duas vezes não muda nada — senão o agente escreveria uma porta e o
//! KRdp leria outra.

use arbitrary::Arbitrary;
use everydesk_backend_krdp::user::{get_ini_value, set_ini_value};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    content: &'a str,
    section: &'a str,
    key: &'a str,
    value: &'a str,
}

fn single_line(s: &str) -> bool {
    !s.contains(['\n', '\r'])
}

fuzz_target!(|input: Input<'_>| {
    let out = set_ini_value(input.content, input.section, input.key, input.value);
    let _ = get_ini_value(input.content, input.section, input.key);
    let well_formed = single_line(input.section)
        && single_line(input.key)
        && single_line(input.value)
        && !input.key.is_empty()
        && !input.key.contains('=')
        && input.key.trim() == input.key
        && input.value.trim() == input.value
        // "[a" + "=" + "b]" viraria cabeçalho de seção.
        && !(input.key.starts_with('[') && input.value.ends_with(']'));
    if well_formed {
        assert_eq!(
            get_ini_value(&out, input.section, input.key).as_deref(),
            Some(input.value)
        );
        // `lines()` trata "\r\n" como fim de linha: um `\r` solto no original vira linha vazia na
        // regravação. Inofensivo (o KConfig só usa `\n`), então a idempotência é exigida sem `\r`.
        if !input.content.contains('\r') {
            assert_eq!(
                set_ini_value(&out, input.section, input.key, input.value),
                out
            );
        }
    }
});
