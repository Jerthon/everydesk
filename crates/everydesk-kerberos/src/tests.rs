#![allow(clippy::unwrap_used)]

use super::testing::{CLIENT, HOST, KeytabEntry, REALM, SESSION_KEY, TicketSpec, keytab};
use super::*;

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn service_keytab() -> Keytab {
    Keytab::parse(&keytab(&[KeytabEntry::service()])).unwrap()
}

#[test]
fn keytab_keeps_only_aes_keys_of_termsrv() {
    let other_key = [0x33; 16];
    let bytes = keytab(&[
        KeytabEntry::service(),
        // A conta da máquina, que o agente não guarda.
        KeytabEntry {
            components: &["host", HOST],
            ..KeytabEntry::service()
        },
        // RC4, que o picky-krb 0.12 não tem.
        KeytabEntry {
            etype: 23,
            key: &other_key,
            ..KeytabEntry::service()
        },
        KeytabEntry {
            etype: 17,
            key: &other_key,
            ..KeytabEntry::service()
        },
    ]);
    let keytab = Keytab::parse(&bytes).unwrap();
    assert_eq!(
        keytab.principals(),
        [
            format!("TERMSRV/{HOST}@{REALM} (kvno 2, etype 18)"),
            format!("TERMSRV/{HOST}@{REALM} (kvno 2, etype 17)"),
        ]
    );
    // A chave não aparece no log.
    assert!(!format!("{keytab:?}").contains("17, 17"));
}

#[test]
fn keytab_written_back_has_only_the_service_entries() {
    let service = KeytabEntry {
        kvno: 300,
        ..KeytabEntry::service()
    };
    let mixed = keytab(&[
        KeytabEntry {
            components: &["host", HOST],
            ..KeytabEntry::service()
        },
        service,
    ]);
    let written = Keytab::parse(&mixed).unwrap().to_bytes();
    assert_eq!(*written, keytab(&[service]));
    assert_eq!(
        Keytab::parse(&written).unwrap().principals(),
        [format!("TERMSRV/{HOST}@{REALM} (kvno 300, etype 18)")]
    );
}

#[test]
fn keytab_without_a_service_key_is_refused() {
    let machine = keytab(&[KeytabEntry {
        components: &["host", HOST],
        ..KeytabEntry::service()
    }]);
    assert_eq!(
        Keytab::parse(&machine).unwrap_err(),
        KeytabError::NoServiceKey
    );
    assert_eq!(
        Keytab::parse(&[0x05, 0x02]).unwrap_err(),
        KeytabError::NoServiceKey
    );
    assert_eq!(
        Keytab::parse(&[0x05, 0x01]).unwrap_err(),
        KeytabError::UnsupportedVersion
    );
    assert_eq!(
        Keytab::parse(&vec![0; MAX_KEYTAB_LEN + 1]).unwrap_err(),
        KeytabError::TooLarge
    );
    // Chave do tamanho errado para a cifra.
    let short = keytab(&[KeytabEntry {
        key: &[0x11; 16],
        ..KeytabEntry::service()
    }]);
    assert_eq!(Keytab::parse(&short).unwrap_err(), KeytabError::Malformed);
}

#[test]
fn keytab_cut_anywhere_is_an_error_not_a_panic() {
    let bytes = keytab(&[KeytabEntry::service()]);
    for len in 0..bytes.len() {
        assert!(Keytab::parse(&bytes[..len]).is_err(), "cortada em {len}");
    }
}

#[test]
fn keytab_skips_deleted_entries_and_reads_the_32_bit_kvno() {
    let mut bytes = keytab(&[KeytabEntry {
        kvno: 300,
        ..KeytabEntry::service()
    }]);
    // Espaço de uma entrada apagada antes da que vale.
    let hole = [(-4i32).to_be_bytes().as_slice(), &[0; 4]].concat();
    bytes.splice(2..2, hole);
    let keytab = Keytab::parse(&bytes).unwrap();
    assert_eq!(
        keytab.principals(),
        [format!("TERMSRV/{HOST}@{REALM} (kvno 300, etype 18)")]
    );
}

#[test]
fn verified_ticket_brings_the_client_and_the_session_key() {
    let now = now();
    let verified = verify(&service_keytab(), &TicketSpec::valid(now).token(now), now).unwrap();
    assert_eq!(verified.client, CLIENT);
    assert_eq!(verified.realm, REALM);
    let part: EncTicketPart = picky_asn1_der::from_bytes(&verified.enc_part).unwrap();
    assert_eq!(part.0.key.0.key_value.0.0, SESSION_KEY);
    // Nem a parte decifrada nem a chave da sessão aparecem no log.
    assert!(!format!("{verified:?}").contains("34"));
    // Com e sem o kvno no ticket.
    let without_kvno = TicketSpec {
        kvno: None,
        ..TicketSpec::valid(now)
    };
    verify(&service_keytab(), &without_kvno.token(now), now).unwrap();
    // O nome do host não tem caixa.
    let upper = HOST.to_ascii_uppercase();
    let upper_host = TicketSpec {
        service: ["TERMSRV", &upper],
        ..TicketSpec::valid(now)
    };
    verify(&service_keytab(), &upper_host.token(now), now).unwrap();
}

#[test]
fn ticket_that_does_not_belong_here_is_refused() {
    let now = now();
    let refused =
        |spec: TicketSpec<'_>| verify(&service_keytab(), &spec.token(now), now).unwrap_err();
    let other_key = [0x44; 32];

    assert!(matches!(
        refused(TicketSpec {
            service: ["HTTP", HOST],
            ..TicketSpec::valid(now)
        }),
        TicketError::WrongService(service) if service == format!("HTTP/{HOST}@{REALM}")
    ));
    assert!(matches!(
        refused(TicketSpec {
            service: ["TERMSRV", "outro"],
            service_key: &other_key,
            ..TicketSpec::valid(now)
        }),
        TicketError::NoKey { .. }
    ));
    // A mesma chave em TERMSRV de outro host: o ticket de lá não abre aqui.
    assert_eq!(
        refused(TicketSpec {
            service: ["TERMSRV", "outro.everydesk.test"],
            ..TicketSpec::valid(now)
        }),
        TicketError::NoKey {
            etype: 18,
            kvno: Some(2)
        }
    );
    assert_eq!(
        refused(TicketSpec {
            realm: "OUTRO.TEST",
            ..TicketSpec::valid(now)
        }),
        TicketError::NoKey {
            etype: 18,
            kvno: Some(2)
        }
    );
    assert_eq!(
        refused(TicketSpec {
            kvno: Some(3),
            ..TicketSpec::valid(now)
        }),
        TicketError::NoKey {
            etype: 18,
            kvno: Some(3)
        }
    );
    assert_eq!(
        refused(TicketSpec {
            invalid: true,
            ..TicketSpec::valid(now)
        }),
        TicketError::Invalid
    );
    assert_eq!(
        refused(TicketSpec {
            end: now - MAX_SKEW - Duration::seconds(5),
            ..TicketSpec::valid(now)
        }),
        TicketError::Expired
    );
    assert_eq!(
        refused(TicketSpec {
            start: now + MAX_SKEW + Duration::seconds(5),
            ..TicketSpec::valid(now)
        }),
        TicketError::NotYetValid
    );
    assert_eq!(
        refused(TicketSpec {
            client_realm: "OUTRO.TEST",
            ..TicketSpec::valid(now)
        }),
        TicketError::ForeignClient("OUTRO.TEST".to_owned())
    );
    // Dentro da tolerância do relógio, vale.
    let late = TicketSpec {
        end: now - MAX_SKEW + Duration::seconds(5),
        ..TicketSpec::valid(now)
    };
    verify(&service_keytab(), &late.token(now), now).unwrap();
}

#[test]
fn malformed_token_is_an_error_not_a_panic() {
    let now = now();
    let token = TicketSpec::valid(now).token(now);
    for len in 0..token.len() {
        assert!(
            verify(&service_keytab(), &token[..len], now).is_err(),
            "cortado em {len}"
        );
    }
    // AP-REP no lugar do AP-REQ.
    let mut reply = token.clone();
    let at = reply
        .windows(2)
        .position(|window| window == [0x01, 0x00])
        .unwrap();
    reply[at] = 0x02;
    assert_eq!(
        verify(&service_keytab(), &reply, now).unwrap_err(),
        TicketError::Malformed
    );
    // Byte trocado no ticket cifrado: a integridade do AES recusa.
    let message = KrbMessage::<ApReq>::decode_application_krb_message(&token)
        .unwrap()
        .0;
    let cipher = message.krb_msg.0.ticket.0.0.enc_part.0.cipher.0.0;
    let at = token
        .windows(cipher.len())
        .position(|window| window == cipher)
        .unwrap();
    let mut flipped = token;
    flipped[at + cipher.len() / 2] ^= 0x01;
    assert!(matches!(
        verify(&service_keytab(), &flipped, now).unwrap_err(),
        TicketError::NoKey { .. }
    ));
}

#[test]
fn client_is_the_account_with_or_without_the_realm() {
    let now = now();
    let verified = verify(&service_keytab(), &TicketSpec::valid(now).token(now), now).unwrap();
    for name in [
        "maria",
        "MARIA",
        "maria@everydesk.test",
        "Maria@EVERYDESK.TEST",
    ] {
        assert!(verified.is_account(name), "{name}");
    }
    for name in ["maria@outro.test", "mariana", "root", "maria@", ""] {
        assert!(!verified.is_account(name), "{name}");
    }
}

#[test]
fn integers_follow_twos_complement() {
    assert_eq!(integer(&IntegerAsn1::from(vec![0x12])), Some(18));
    assert_eq!(integer(&IntegerAsn1::from(vec![0x00, 0x80])), Some(128));
    assert_eq!(integer(&IntegerAsn1::from(vec![0xff])), Some(-1));
    assert_eq!(integer(&IntegerAsn1::from(vec![0x01; 9])), None);
}
