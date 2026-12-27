//! Keytab e AP-REQ montados como o `ktutil`, o KDC e o cliente os montam, para os testes da conferência
//! no agentd e no servidor próprio.

#![allow(clippy::unwrap_used, clippy::missing_panics_doc)]

use picky_asn1::bit_string::BitString;
use picky_asn1::date::GeneralizedTime;
use picky_asn1::restricted_string::IA5String;
use picky_asn1::wrapper::{
    Asn1SequenceOf, BitStringAsn1, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2,
    ExplicitContextTag3, ExplicitContextTag4, ExplicitContextTag5, ExplicitContextTag6,
    ExplicitContextTag7, GeneralizedTimeAsn1, IntegerAsn1, OctetStringAsn1, Optional,
};
use picky_krb::constants::gss_api::AP_REP_TOKEN_ID;
use picky_krb::constants::key_usages::{AP_REP_ENC, AP_REQ_AUTHENTICATOR, TICKET_REP};
use picky_krb::constants::types::{NT_PRINCIPAL, NT_SRV_INST};
use picky_krb::crypto::CipherSuite;
use picky_krb::data_types::{
    Authenticator, AuthenticatorInner, EncApRepPart, EncTicketPart, EncTicketPartInner,
    EncryptedData, EncryptionKey, KerberosStringAsn1, KerberosTime, PrincipalName, Ticket,
    TicketInner, TransitedEncoding,
};
use picky_krb::gss_api::{KrbMessage, NegTokenTarg1};
use picky_krb::messages::{ApRep, ApReq, ApReqInner};
use time::{Duration, OffsetDateTime};

pub const REALM: &str = "EVERYDESK.TEST";
pub const HOST: &str = "host.everydesk.test";
pub const CLIENT: &str = "maria";
pub const SERVICE_KEY: [u8; 32] = [0x11; 32];
pub const SESSION_KEY: [u8; 32] = [0x22; 32];
pub const AES256: u16 = 18;
/// KRB5 (1.2.840.113554.1.2.2), o mecanismo do envelope do GSS-API.
const KRB5_OID: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02,
];
/// O Kerberos com o OID da Microsoft (1.2.840.48018.1.2.2), o primeiro da lista do Windows.
const MS_KRB5_OID: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02,
];
const NTLM_OID: [u8; 12] = [
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
];
const SPNEGO_OID: [u8; 8] = [0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
const AP_REQ_TOKEN_ID: [u8; 2] = [0x01, 0x00];

#[derive(Debug, Clone, Copy)]
pub struct KeytabEntry<'a> {
    pub realm: &'a str,
    pub components: &'a [&'a str],
    pub kvno: u32,
    pub etype: u16,
    pub key: &'a [u8],
}

impl KeytabEntry<'static> {
    pub fn service() -> Self {
        Self {
            realm: REALM,
            components: &["TERMSRV", HOST],
            kvno: 2,
            etype: AES256,
            key: &SERVICE_KEY,
        }
    }
}

/// Keytab no formato 0x0502, com o kvno de 8 e o de 32 bits.
pub fn keytab(entries: &[KeytabEntry<'_>]) -> Vec<u8> {
    let mut keytab = vec![0x05, 0x02];
    for entry in entries {
        let mut record = Vec::new();
        record.extend(u16::try_from(entry.components.len()).unwrap().to_be_bytes());
        put_octets(&mut record, entry.realm.as_bytes());
        for component in entry.components {
            put_octets(&mut record, component.as_bytes());
        }
        record.extend(u32::from(NT_PRINCIPAL).to_be_bytes());
        record.extend(0u32.to_be_bytes());
        record.push(entry.kvno.to_be_bytes()[3]);
        record.extend(entry.etype.to_be_bytes());
        put_octets(&mut record, entry.key);
        record.extend(entry.kvno.to_be_bytes());
        keytab.extend(i32::try_from(record.len()).unwrap().to_be_bytes());
        keytab.extend(record);
    }
    keytab
}

fn put_octets(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend(u16::try_from(bytes.len()).unwrap().to_be_bytes());
    out.extend_from_slice(bytes);
}

/// O ticket, como o KDC o cifra com a chave do serviço, e o autenticador, como o cliente o cifra com a
/// chave da sessão.
#[derive(Debug, Clone)]
pub struct TicketSpec<'a> {
    pub realm: &'a str,
    pub service: [&'a str; 2],
    pub client: &'a str,
    pub client_realm: &'a str,
    pub service_key: &'a [u8],
    pub kvno: Option<u32>,
    pub session_key: &'a [u8],
    pub start: OffsetDateTime,
    pub end: OffsetDateTime,
    pub invalid: bool,
    /// AP-REP pedido (`mutual-required`), como pedem o mstsc e o cliente do IronRDP.
    pub mutual: bool,
}

impl TicketSpec<'static> {
    pub fn valid(now: OffsetDateTime) -> Self {
        Self {
            realm: REALM,
            service: ["TERMSRV", HOST],
            client: CLIENT,
            client_realm: REALM,
            service_key: &SERVICE_KEY,
            kvno: Some(2),
            session_key: &SESSION_KEY,
            start: now - Duration::minutes(1),
            end: now + Duration::hours(10),
            invalid: false,
            mutual: true,
        }
    }
}

impl TicketSpec<'_> {
    /// O token do GSS-API com o AP-REQ (RFC 4121, 4.1), com o autenticador da hora `now`.
    pub fn token(&self, now: OffsetDateTime) -> Vec<u8> {
        let aes256 = CipherSuite::Aes256CtsHmacSha196.cipher();
        let (session_suite, session_etype) = session_suite(self.session_key);
        let enc_part = EncTicketPart::from(EncTicketPartInner {
            flags: ExplicitContextTag0::from(flags(if self.invalid { 0x01 } else { 0 })),
            key: ExplicitContextTag1::from(EncryptionKey {
                key_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![session_etype])),
                key_value: ExplicitContextTag1::from(OctetStringAsn1::from(
                    self.session_key.to_vec(),
                )),
            }),
            crealm: ExplicitContextTag2::from(string(self.client_realm)),
            cname: ExplicitContextTag3::from(principal(NT_PRINCIPAL, &[self.client])),
            transited: ExplicitContextTag4::from(TransitedEncoding {
                tr_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![0])),
                contents: ExplicitContextTag1::from(OctetStringAsn1::from(Vec::new())),
            }),
            auth_time: ExplicitContextTag5::from(kerberos_time(self.start)),
            starttime: Optional::from(Some(ExplicitContextTag6::from(kerberos_time(self.start)))),
            endtime: ExplicitContextTag7::from(kerberos_time(self.end)),
            renew_till: Optional::from(None),
            caddr: Optional::from(None),
            authorization_data: Optional::from(None),
        });
        let ticket_cipher = aes256
            .encrypt(
                self.service_key,
                TICKET_REP,
                &picky_asn1_der::to_vec(&enc_part).unwrap(),
            )
            .unwrap();

        let authenticator = Authenticator::from(AuthenticatorInner {
            authenticator_vno: ExplicitContextTag0::from(IntegerAsn1::from(vec![5])),
            crealm: ExplicitContextTag1::from(string(self.client_realm)),
            cname: ExplicitContextTag2::from(principal(NT_PRINCIPAL, &[self.client])),
            cksum: Optional::from(None),
            cusec: ExplicitContextTag4::from(IntegerAsn1::from(vec![0])),
            ctime: ExplicitContextTag5::from(kerberos_time(now)),
            subkey: Optional::from(None),
            seq_number: Optional::from(None),
            authorization_data: Optional::from(None),
        });
        let authenticator_cipher = session_suite
            .cipher()
            .encrypt(
                self.session_key,
                AP_REQ_AUTHENTICATOR,
                &picky_asn1_der::to_vec(&authenticator).unwrap(),
            )
            .unwrap();

        let ap_req = ApReq::from(ApReqInner {
            pvno: ExplicitContextTag0::from(IntegerAsn1::from(vec![5])),
            msg_type: ExplicitContextTag1::from(IntegerAsn1::from(vec![0x0e])),
            ap_options: ExplicitContextTag2::from(flags(if self.mutual { 0x20 } else { 0 })),
            ticket: ExplicitContextTag3::from(Ticket::from(TicketInner {
                tkt_vno: ExplicitContextTag0::from(IntegerAsn1::from(vec![5])),
                realm: ExplicitContextTag1::from(string(self.realm)),
                sname: ExplicitContextTag2::from(principal(NT_SRV_INST, &self.service)),
                enc_part: ExplicitContextTag3::from(encrypted(18, ticket_cipher, self.kvno)),
            })),
            authenticator: ExplicitContextTag4::from(encrypted(
                session_etype,
                authenticator_cipher,
                None,
            )),
        });
        let mut content = KRB5_OID.to_vec();
        content.extend(AP_REQ_TOKEN_ID);
        content.extend(picky_asn1_der::to_vec(&ap_req).unwrap());
        der(0x60, &content)
    }
}

/// O NegTokenInit do SPNEGO como o Windows o manda com ticket: o Kerberos da Microsoft primeiro, o AP-REQ
/// no `mechToken` e o NTLM no fim da lista.
pub fn spnego_init(token: &[u8]) -> Vec<u8> {
    let mech_types = der(
        0xa0,
        &der(0x30, &[&MS_KRB5_OID[..], &KRB5_OID, &NTLM_OID].concat()),
    );
    let mech_token = der(0xa2, &der(0x04, token));
    der(
        0x60,
        &[
            &SPNEGO_OID[..],
            &der(0xa0, &der(0x30, &[mech_types, mech_token].concat())),
        ]
        .concat(),
    )
}

/// A subchave do AP-REP que o servidor devolve no NegTokenResp do SPNEGO, aberta com a chave da sessão,
/// como o cliente a abre.
pub fn ap_rep_subkey(spnego: &[u8], session_key: &[u8]) -> Option<Vec<u8>> {
    let response: NegTokenTarg1 = picky_asn1_der::from_bytes(spnego).ok()?;
    let token = response.0.response_token.0?.0.0;
    let message = KrbMessage::<ApRep>::decode_application_krb_message(&token)
        .ok()?
        .0;
    if message.krb5_token_id != AP_REP_TOKEN_ID {
        return None;
    }
    let cipher = &message.krb_msg.0.enc_part.0.cipher.0.0;
    let plain = session_suite(session_key)
        .0
        .cipher()
        .decrypt(session_key, AP_REP_ENC, cipher)
        .ok()?;
    let part: EncApRepPart = picky_asn1_der::from_bytes(&plain).ok()?;
    Some(part.0.subkey.0?.0.key_value.0.0)
}

fn flags(first: u8) -> BitStringAsn1 {
    BitStringAsn1::from(BitString::with_bytes(vec![first, 0, 0, 0]))
}

fn string(value: &str) -> KerberosStringAsn1 {
    KerberosStringAsn1::from(IA5String::from_string(value.to_owned()).unwrap())
}

fn principal(name_type: u8, names: &[&str]) -> PrincipalName {
    PrincipalName {
        name_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![name_type])),
        name_string: ExplicitContextTag1::from(Asn1SequenceOf::from(
            names.iter().map(|name| string(name)).collect::<Vec<_>>(),
        )),
    }
}

fn kerberos_time(value: OffsetDateTime) -> KerberosTime {
    GeneralizedTimeAsn1::from(GeneralizedTime::from(value))
}

/// A cifra da chave da sessão pelo tamanho dela: o KDC que só permite AES128 emite a de 16 bytes.
fn session_suite(key: &[u8]) -> (CipherSuite, u8) {
    if key.len() == 16 {
        (CipherSuite::Aes128CtsHmacSha196, 17)
    } else {
        (CipherSuite::Aes256CtsHmacSha196, 18)
    }
}

fn encrypted(etype: u8, cipher: Vec<u8>, kvno: Option<u32>) -> EncryptedData {
    EncryptedData {
        etype: ExplicitContextTag0::from(IntegerAsn1::from(vec![etype])),
        kvno: Optional::from(kvno.map(|kvno| {
            ExplicitContextTag1::from(IntegerAsn1::from_bytes_be_unsigned(
                kvno.to_be_bytes().to_vec(),
            ))
        })),
        cipher: ExplicitContextTag2::from(OctetStringAsn1::from(cipher)),
    }
}

/// Elemento DER com o tamanho na forma curta ou na longa.
pub fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut element = vec![tag];
    match u8::try_from(len) {
        Ok(short) if short < 0x80 => element.push(short),
        Ok(byte) => element.extend([0x81, byte]),
        Err(_) => element.extend(
            [0x82]
                .into_iter()
                .chain(u16::try_from(len).unwrap().to_be_bytes()),
        ),
    }
    element.extend_from_slice(content);
    element
}
