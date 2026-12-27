#![no_main]
//! Identidades digitadas pelo usuário (`DOMÍNIO\usuário`, UPN, local). O perfil grava `as_entered`;
//! relida, a identidade tem de ser a mesma, senão a sessão alvo mudaria entre conexões.

use arbitrary::Arbitrary;
use everydesk_core::identity::Identity;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    text: &'a str,
    host: Option<&'a str>,
    domain: Option<&'a str>,
    user: &'a str,
}

fuzz_target!(|input: Input<'_>| {
    if let Ok(id) = Identity::parse(input.text) {
        let again = Identity::parse(id.as_entered()).expect("as_entered volta a ser aceito");
        assert_eq!(again, id);
    }
    let parsed = [
        Identity::parse_with_host(input.text, input.host),
        Identity::from_fields(input.domain, input.user),
    ];
    for id in parsed.into_iter().flatten() {
        let _ = (id.kind(), id.user(), id.domain(), id.rdp_fields());
        let _ = id.nss_lookup_name();
    }
});
