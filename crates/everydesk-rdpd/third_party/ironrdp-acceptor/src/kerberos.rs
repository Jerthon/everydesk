//! EveryDesk (T-191): o ticket Kerberos do cliente é decifrado fora do servidor, por quem tem a chave do
//! `TERMSRV` (o agentd), que confere que o cliente é o titular e devolve a parte cifrada do ticket. Com
//! ela o `sspi` confere o autenticador e termina o Kerberos; a chave do serviço nunca passa pelo processo
//! que fala com a rede.

use core::pin::Pin;

use ironrdp_connector::sspi::{Username, UsernameParts};
use picky_asn1_der::Asn1RawDer;
use picky_krb::constants::gss_api::{AP_REQ_TOKEN_ID, TGT_REQ_TOKEN_ID};
use picky_krb::constants::types::NT_PRINCIPAL;
use picky_krb::data_types::EncTicketPart;
use picky_krb::gss_api::{GssApiNegInit, KrbMessage};

/// `Ok(Some(parte))`: o ticket vale e é do titular, e `parte` é o `EncTicketPart` decifrado, em DER.
/// `Ok(None)`: recusado (ticket de outra conta, vencido, de outra chave). `Err`: não houve como conferir
/// (agente fora do ar, keytab ausente).
pub type TicketVerification<'a> = Pin<Box<dyn Future<Output = std::io::Result<Option<Vec<u8>>>> + Send + 'a>>;

pub trait KerberosVerifier: Send + Sync {
    /// `token` é o AP-REQ no envelope do GSS-API (RFC 4121), como o cliente o mandou.
    fn verify<'a>(&'a self, token: &'a [u8]) -> TicketVerification<'a>;
}

const MS_KRB5: &str = "1.2.840.48018.1.2.2";
const KRB5: &str = "1.2.840.113554.1.2.2";
const GSS_API_APPLICATION_0: u8 = 0x60;
const SEQUENCE: u8 = 0x30;

/// O AP-REQ que o Negotiate do `sspi` processa nesta mensagem: o `mechToken` do NegTokenInit, quando o
/// Kerberos que ele escolhe é o primeiro da lista do cliente, ou o `responseToken` de um NegTokenResp.
/// Fora da primeira posição, o `sspi` ignora o `mechToken` e o cliente manda o AP-REQ na resposta.
pub(crate) fn ap_req(spnego: &[u8]) -> Option<Vec<u8>> {
    let token = initial_mech_token(spnego).or_else(|| crate::ntlm::spnego_response_token(spnego))?;
    let message = KrbMessage::<Asn1RawDer>::decode_application_krb_message(&token).ok()?;
    (message.0.krb5_token_id == AP_REQ_TOKEN_ID).then_some(token)
}

/// O cliente começa o Kerberos pelo user-to-user (TGT-REQ), como os clientes do `sspi` fazem no CredSSP.
/// O servidor não tem TGT para devolver: nessa conexão, o Negotiate fica no NTLM da lista.
pub(crate) fn user_to_user(spnego: &[u8]) -> bool {
    initial_mech_token(spnego)
        .and_then(|token| KrbMessage::<Asn1RawDer>::decode_application_krb_message(&token).ok())
        .is_some_and(|message| message.0.krb5_token_id == TGT_REQ_TOKEN_ID)
}

fn initial_mech_token(spnego: &[u8]) -> Option<Vec<u8>> {
    // Como o `sspi` lê o NegTokenInit: o APPLICATION 0 do GSS-API vira SEQUENCE.
    let mut raw = picky_asn1_der::from_bytes::<Asn1RawDer>(spnego).ok()?.0;
    let first = raw.first_mut().filter(|tag| **tag == GSS_API_APPLICATION_0)?;
    *first = SEQUENCE;
    let init = picky_asn1_der::from_bytes::<GssApiNegInit>(&raw).ok()?.neg_token_init.0;
    let mechs: Vec<String> = init.mech_types.0?.0.0.iter().map(|mech| (&mech.0).into()).collect();
    // A preferência do `sspi`: o OID da Microsoft, quando está na lista.
    let chosen = if mechs.iter().any(|mech| mech == MS_KRB5) {
        MS_KRB5
    } else {
        KRB5
    };
    if mechs.first().map(String::as_str) != Some(chosen) {
        return None;
    }
    Some(init.mech_token.0?.0.0)
}

/// O cliente do ticket conferido, como o `sspi` o nomeia depois do autenticador (`conta@reino`, com o
/// reino em minúsculas). Só o principal simples (`NT-PRINCIPAL`), o único que o agentd aceita.
pub(crate) fn ticket_client(enc_part: &[u8]) -> Option<Username> {
    let part = picky_asn1_der::from_bytes::<EncTicketPart>(enc_part).ok()?.0;
    let cname = &part.cname.0;
    let [name] = cname.name_string.0.0.as_slice() else {
        return None;
    };
    if cname.name_type.0.0 != [NT_PRINCIPAL] {
        return None;
    }
    Username::new_upn(&name.0.to_string(), &part.crealm.0.0.to_string().to_ascii_lowercase()).ok()
}

/// O cliente é o titular: `conta` ou `conta@reino`, sem diferença de caixa, como o agentd confere. A conta
/// com domínio NetBIOS (`DOMINIO\conta`, do winbind) fica de fora: o ticket não traz esse nome.
pub(crate) fn is_owner(owner: &Username, client: &Username) -> bool {
    match owner.parts() {
        UsernameParts::DownLevelLogonName(name) if name.netbios_domain().is_none() => {
            name.account_name().eq_ignore_ascii_case(client.account_name())
        }
        UsernameParts::UserPrincipalName(_) => owner.eq_ignore_ascii_case(client),
        UsernameParts::DownLevelLogonName(_) => false,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ntlm::tests::der;

    pub(crate) const KRB5_OID: [u8; 11] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
    const MS_KRB5_OID: [u8; 11] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02];
    const NTLM_OID: [u8; 12] = [0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
    const SPNEGO_OID: [u8; 8] = [0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];

    /// Token do Kerberos no envelope do GSS-API com o identificador dado e um corpo qualquer em DER.
    fn krb_token(token_id: [u8; 2]) -> Vec<u8> {
        der(0x60, &[&KRB5_OID[..], &token_id, &der(0x6e, &der(0x30, &[]))].concat())
    }

    pub(crate) fn neg_token_init(mechs: &[&[u8]], mech_token: &[u8]) -> Vec<u8> {
        let mech_types = der(0xa0, &der(0x30, &mechs.concat()));
        let mech_token = der(0xa2, &der(0x04, mech_token));
        der(
            0x60,
            &[&SPNEGO_OID[..], &der(0xa0, &der(0x30, &[mech_types, mech_token].concat()))].concat(),
        )
    }

    pub(crate) fn neg_token_resp(response_token: &[u8]) -> Vec<u8> {
        der(0xa1, &der(0x30, &der(0xa2, &der(0x04, response_token))))
    }

    #[test]
    fn ap_req_comes_from_the_first_kerberos_or_the_response() {
        let token = krb_token(AP_REQ_TOKEN_ID);
        // O Windows: o OID da Microsoft primeiro, com o AP-REQ.
        assert_eq!(
            ap_req(&neg_token_init(&[&MS_KRB5_OID, &KRB5_OID, &NTLM_OID], &token)),
            Some(token.clone())
        );
        assert_eq!(
            ap_req(&neg_token_init(&[&KRB5_OID, &NTLM_OID], &token)),
            Some(token.clone())
        );
        // O `sspi` escolhe o OID da Microsoft e ignora o token do primeiro.
        assert_eq!(ap_req(&neg_token_init(&[&KRB5_OID, &MS_KRB5_OID], &token)), None);
        assert_eq!(ap_req(&neg_token_init(&[&NTLM_OID, &KRB5_OID], &token)), None);
        // Depois do `supportedMech`, o AP-REQ vem na resposta.
        assert_eq!(ap_req(&neg_token_resp(&token)), Some(token));
        // Outros tokens do Kerberos e mensagens NTLM não vão à conferência.
        let tgt_req = krb_token(TGT_REQ_TOKEN_ID);
        assert_eq!(ap_req(&neg_token_init(&[&KRB5_OID], &tgt_req)), None);
        assert_eq!(ap_req(&neg_token_resp(b"NTLMSSP\0\x03\0\0\0")), None);
        assert_eq!(ap_req(b"NTLMSSP\0\x01\0\0\0"), None);
    }

    /// A lista e o primeiro token dos clientes do `sspi` no CredSSP.
    #[test]
    fn user_to_user_is_the_tgt_req_of_the_first_kerberos() {
        let tgt_req = krb_token(TGT_REQ_TOKEN_ID);
        assert!(user_to_user(&neg_token_init(&[&MS_KRB5_OID, &KRB5_OID, &NTLM_OID], &tgt_req)));
        assert!(!user_to_user(&neg_token_init(&[&MS_KRB5_OID, &KRB5_OID, &NTLM_OID], &krb_token(AP_REQ_TOKEN_ID))));
        assert!(!user_to_user(&neg_token_init(&[&NTLM_OID, &KRB5_OID], &tgt_req)));
        assert!(!user_to_user(&neg_token_resp(&tgt_req)));
    }

    #[test]
    fn malformed_spnego_has_no_ap_req() {
        let token = neg_token_init(&[&KRB5_OID], &krb_token(AP_REQ_TOKEN_ID));
        for len in 0..token.len() {
            assert_eq!(ap_req(&token[..len]), None, "cortado em {len}");
        }
        assert_eq!(ap_req(&[0x60, 0x03, 0x02, 0x01, 0x00]), None);
    }

    /// `EncTicketPart` (RFC 4120, 5.3) com o cliente e a chave dados; o resto não é lido aqui.
    pub(crate) fn enc_ticket_part(name_type: u8, names: &[&str], realm: &str, session_key: &[u8]) -> Vec<u8> {
        let int = |value: u8| der(0x02, &[value]);
        let string = |text: &str| der(0x1b, text.as_bytes());
        let time = der(0x18, b"20261203120000Z");
        let names: Vec<u8> = names.iter().flat_map(|name| string(name)).collect();
        let fields = [
            der(0xa0, &der(0x03, &[0, 0, 0, 0, 0])),
            der(0xa1, &der(0x30, &[der(0xa0, &int(18)), der(0xa1, &der(0x04, session_key))].concat())),
            der(0xa2, &string(realm)),
            der(0xa3, &der(0x30, &[der(0xa0, &int(name_type)), der(0xa1, &der(0x30, &names))].concat())),
            der(0xa4, &der(0x30, &[der(0xa0, &int(1)), der(0xa1, &der(0x04, &[]))].concat())),
            der(0xa5, &time),
            der(0xa7, &time),
        ];
        der(0x63, &der(0x30, &fields.concat()))
    }

    #[test]
    fn ticket_client_is_named_as_the_sspi_names_it() {
        let client = ticket_client(&enc_ticket_part(NT_PRINCIPAL, &["maria"], "EVERYDESK.TEST", &[0x22; 32]));
        assert_eq!(client, Username::new_upn("maria", "everydesk.test").ok());
        // Principal com instância ou de outro tipo (NT-ENTERPRISE) não é conta de usuário que o agentd aceite.
        assert_eq!(ticket_client(&enc_ticket_part(NT_PRINCIPAL, &["maria", "admin"], "EVERYDESK.TEST", &[0; 32])), None);
        assert_eq!(ticket_client(&enc_ticket_part(10, &["maria@everydesk.test"], "EVERYDESK.TEST", &[0; 32])), None);
        assert_eq!(ticket_client(b"\x30\x00"), None);
    }

    #[test]
    fn owner_is_the_account_with_or_without_the_realm() {
        let client = Username::new_upn("Maria", "everydesk.test").expect("conta");
        for owner in ["maria", "MARIA", "maria@everydesk.test", "maria@EVERYDESK.TEST"] {
            let owner = Username::new(owner, None).expect("conta");
            assert!(is_owner(&owner, &client), "{owner:?}");
        }
        for owner in ["mariana", "maria@outro.test", "EVERYDESK\\maria", "root"] {
            let owner = Username::new(owner, None).expect("conta");
            assert!(!is_owner(&owner, &client), "{owner:?}");
        }
    }
}
