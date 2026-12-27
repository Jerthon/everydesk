#![no_main]
//! Assinatura e série da matriz (canal). Assinatura arbitrária nunca derruba a verificação;
//! assinada pela chave do harness, a série lida tem de ser exatamente a do comentário confiável.

use std::sync::LazyLock;

use arbitrary::Arbitrary;
use everydesk_core::matrix::TrustedKeys;
use everydesk_update::keys::serial_from_comment;
use everydesk_update::matrix_channel::verify_pair;
use libfuzzer_sys::fuzz_target;

static PAIR: LazyLock<minisign::KeyPair> = LazyLock::new(|| {
    minisign::KeyPair::generate_unencrypted_keypair().expect("par de chaves do harness")
});

static KEYS: LazyLock<TrustedKeys> = LazyLock::new(|| {
    let mut keys = TrustedKeys::new();
    let public = PAIR
        .pk
        .to_box()
        .expect("caixa da chave pública")
        .into_string();
    keys.add_public_key_file(&public).expect("chave do harness");
    keys
});

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    matrix: &'a [u8],
    comment: &'a str,
    raw_signature: &'a str,
}

fuzz_target!(|input: Input<'_>| {
    let _ = KEYS.verify(input.matrix, input.raw_signature);
    let _ = verify_pair(input.matrix, input.raw_signature, &KEYS);
    let serial = serial_from_comment(input.comment);
    // O formato do minisign é por linhas: comentário com quebra de linha não é assinável.
    if input.comment.contains(['\n', '\r']) {
        return;
    }
    let Ok(signature) = minisign::sign(
        Some(&PAIR.pk),
        &PAIR.sk,
        input.matrix,
        Some(input.comment),
        None,
    ) else {
        return;
    };
    if let Ok(verified) = verify_pair(input.matrix, &signature.into_string(), &KEYS) {
        assert_eq!(verified.serial, serial.unwrap_or(0));
    }
});
