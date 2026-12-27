#![no_main]
//! Manifesto de atualização. Invariante de segurança: versão menor que a instalada só é
//! oferecida com diretiva de rollback assinada que cite a versão instalada.

use std::sync::LazyLock;

use arbitrary::Arbitrary;
use everydesk_update::{Decision, Expectation, Manifest, ReleaseKeys};
use libfuzzer_sys::fuzz_target;

static PAIR: LazyLock<minisign::KeyPair> = LazyLock::new(|| {
    minisign::KeyPair::generate_unencrypted_keypair().expect("par de chaves do harness")
});

static KEYS: LazyLock<ReleaseKeys> = LazyLock::new(|| {
    let mut keys = ReleaseKeys::new();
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
    manifest: &'a [u8],
    raw_signature: &'a str,
    current: (u8, u8, u8),
}

fuzz_target!(|input: Input<'_>| {
    let _ = Manifest::parse_verified(input.manifest, input.raw_signature, &KEYS);
    let signature = minisign::sign(Some(&PAIR.pk), &PAIR.sk, input.manifest, None, None)
        .expect("assinatura do harness")
        .into_string();
    let Ok(manifest) = Manifest::parse_verified(input.manifest, &signature, &KEYS) else {
        return;
    };
    let (major, minor, patch) = input.current;
    let current = semver::Version::new(major.into(), minor.into(), patch.into());
    let expect = Expectation::now(&manifest.product, &manifest.channel, &current);
    match manifest.evaluate(&expect) {
        Ok(Decision::Update { version, .. }) => assert!(version > current),
        Ok(Decision::UpToDate) => assert_eq!(manifest.version, current),
        Ok(Decision::Rollback { version, .. }) => {
            assert!(version < current);
            assert!(
                manifest
                    .rollback
                    .as_ref()
                    .is_some_and(|r| r.from.contains(&current))
            );
        }
        Err(_) => {}
    }
    for artifact in &manifest.artifacts {
        assert!(
            manifest
                .artifact_for(&artifact.platform, artifact.kind)
                .is_some()
        );
    }
});
