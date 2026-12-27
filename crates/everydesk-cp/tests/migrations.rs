//! Migração publicada é imutável: o sqlx guarda o SHA-384 de cada uma no banco e recusa subir o CP se o
//! arquivo mudar, até por um comentário (aconteceu numa limpeza de texto, 01/12/2026). Mudança de esquema
//! entra como migração nova, acrescentada ao fim da lista.

use sha2::{Digest, Sha384};

const PUBLISHED: &[(&str, &str)] = &[
    (
        "20261122000001_init.down.sql",
        "b87a818c75528dabcaf48ea320d56ca5d4d983730793a1e74bbd1c319def0dad5631e09ed8dfa4ae683663ac3867ad9b",
    ),
    (
        "20261122000001_init.up.sql",
        "60fe07057b669539c63d740d9812824d53f2dc8de9064f0a8f7b63fcef78c0be9f83c99bdfabe91617e9ae4fd73dedb5",
    ),
    (
        "20261123000001_gateways_cert_pins.down.sql",
        "7b2500df157280f670dfa0adaae50dff0faa85d00000dfa0ed06cf152e0fa3102bf94158910ef5b3792bcb9f408d23b8",
    ),
    (
        "20261123000001_gateways_cert_pins.up.sql",
        "465c160d58e9dd313445938b87b35bc70705cf6de4f3aaed951ae813811659d8d0b618769e725d1a3713932d344d8c37",
    ),
    (
        "20261202000001_endpoint_system_login.down.sql",
        "d19834afc041c984801c5991cc3940ae0a200a65d4b103476047659b651cdfd2d0de0fc38921d501afc5b4fb0e020074",
    ),
    (
        "20261202000001_endpoint_system_login.up.sql",
        "732bdd5866f43202558a36cf7ede7f2c3df6607e39826ca7584be3ac2a3d03f2b7334e68faf71d94c439e6b0ecd2aee9",
    ),
    (
        "20261207000001_enrollment_no_expiry.down.sql",
        "bd5be7ad3ef63d2e825a3e6277605a8a4b7e5cd24d4ff18146fcfe440488bfd9bdb19c8da453f60b63bcdfe972c27e53",
    ),
    (
        "20261207000001_enrollment_no_expiry.up.sql",
        "0d97480cb00cce03117af93edd6842f85ca663aa0ee8e863c963f29a16ca7baa15bcbeff8c7aee3e3917af05b5e9e354",
    ),
    (
        "20261212000001_session_host_index.down.sql",
        "87028f752e76cc58bc1f4129eb66b6ff8e7e663c556a8ec7ece91b5f7527745e9e1eca12f241653231551e8bafd30e79",
    ),
    (
        "20261212000001_session_host_index.up.sql",
        "e0e467f92943e431856361476362f16b59761d995a80152abc20abf9eaf5e71de9b6416be295b26fee1150ed80ba8821",
    ),
];

#[test]
fn published_migrations_are_unchanged() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations");
    for (name, expected) in PUBLISHED {
        let bytes = std::fs::read(format!("{dir}/{name}")).unwrap();
        assert_eq!(
            hex::encode(Sha384::digest(&bytes)),
            *expected,
            "{name} mudou depois de publicada: bancos existentes recusariam o CP; crie uma migração nova"
        );
    }
}

#[test]
fn every_migration_is_listed() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations");
    let mut files: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".sql"))
        .collect();
    files.sort();
    let listed: Vec<&str> = PUBLISHED.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        files, listed,
        "migração nova: acrescente o nome e o SHA-384 (sha384sum) ao fim de PUBLISHED"
    );
}
