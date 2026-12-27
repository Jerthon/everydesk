//! EveryDesk (T-193): a resposta NTLMv2 do cliente é conferida fora do servidor, por quem tem o hash NT
//! (o agentd), que devolve só a SessionBaseKey. Com ela o `sspi` termina o NTLM; o hash nunca passa
//! pelo processo que fala com a rede. No Negotiate (T-191), as mensagens NTLM vão dentro do SPNEGO.

use core::fmt;
use core::pin::Pin;

use picky_krb::gss_api::NegTokenTarg1;

/// O que a conferência recebe: a conta e o domínio como o cliente os usou, o desafio que o servidor
/// mandou e a resposta NTLMv2 inteira (NTProofStr e blob).
#[derive(Clone, PartialEq, Eq)]
pub struct NtlmRequest {
    pub user: String,
    pub domain: String,
    pub server_challenge: [u8; 8],
    pub nt_response: Vec<u8>,
}

impl fmt::Debug for NtlmRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A resposta NTLMv2 com o desafio se quebra offline: fora do log.
        f.debug_struct("NtlmRequest")
            .field("user", &self.user)
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

/// `Ok(Some(chave))`: a resposta confere. `Ok(None)`: não confere, isto é, senha errada. `Err` de
/// [`LogonNotGranted`]: a conta não entra pelo NLA, qualquer que seja a senha. Outro `Err`: não houve como
/// conferir (agente fora do ar).
pub type NtlmVerification<'a> = Pin<Box<dyn Future<Output = std::io::Result<Option<[u8; 16]>>> + Send + 'a>>;

pub trait NtlmVerifier: Send + Sync {
    fn verify<'a>(&'a self, request: &'a NtlmRequest) -> NtlmVerification<'a>;
}

/// A conta do titular não entra pelo NLA, qualquer que seja a senha (a dele ainda não foi confirmada no
/// agente). O cliente recebe STATUS_LOGON_TYPE_NOT_GRANTED, como o Windows responde à conta sem direito de
/// logon remoto, e não a recusa da senha.
#[derive(Debug)]
pub struct LogonNotGranted;

impl LogonNotGranted {
    pub fn is(error: &std::io::Error) -> bool {
        error.get_ref().is_some_and(|inner| inner.is::<Self>())
    }
}

impl fmt::Display for LogonNotGranted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a conta não está liberada para o acesso remoto")
    }
}

impl core::error::Error for LogonNotGranted {}

impl From<LogonNotGranted> for std::io::Error {
    fn from(error: LogonNotGranted) -> Self {
        Self::other(error)
    }
}

const SIGNATURE: &[u8] = b"NTLMSSP\0";
const CHALLENGE: u32 = 2;
const AUTHENTICATE: u32 = 3;
const NEGOTIATE_UNICODE: u32 = 0x0000_0001;

/// Mensagem NTLM sem envelope. Fora disso, o cliente fala SPNEGO (T-191).
pub(crate) fn is_ntlm(token: &[u8]) -> bool {
    token.starts_with(SIGNATURE)
}

/// A mensagem de dentro de um NegTokenResp do SPNEGO (RFC 4178), por onde passam a CHALLENGE e a
/// AUTHENTICATE no Negotiate.
pub(crate) fn spnego_response_token(token: &[u8]) -> Option<Vec<u8>> {
    let response: NegTokenTarg1 = picky_asn1_der::from_bytes(token).ok()?;
    Some(response.0.response_token.0?.0.0)
}

/// O desafio do servidor na mensagem CHALLENGE (MS-NLMP 2.2.1.2), que o próprio servidor envia.
pub(crate) fn server_challenge(message: &[u8]) -> Option<[u8; 8]> {
    if message_type(message)? != CHALLENGE {
        return None;
    }
    message.get(24..32)?.try_into().ok()
}

/// Conta, domínio e resposta NTLMv2 da mensagem AUTHENTICATE do cliente (MS-NLMP 2.2.1.3). Só em UTF-16,
/// a única forma que o `sspi` aceita.
pub(crate) fn authenticate_fields(message: &[u8]) -> Option<(String, String, Vec<u8>)> {
    if message_type(message)? != AUTHENTICATE || u32_at(message, 60)? & NEGOTIATE_UNICODE == 0 {
        return None;
    }
    let nt_response = field(message, 20)?.to_vec();
    let domain = utf16(field(message, 28)?)?;
    let user = utf16(field(message, 36)?)?;
    Some((user, domain, nt_response))
}

fn message_type(message: &[u8]) -> Option<u32> {
    if message.get(..SIGNATURE.len())? != SIGNATURE {
        return None;
    }
    u32_at(message, 8)
}

/// Campo de tamanho variável: no cabeçalho, o tamanho (u16), o tamanho máximo (u16) e o deslocamento
/// (u32) a partir do início da mensagem.
fn field(message: &[u8], at: usize) -> Option<&[u8]> {
    let len = usize::from(u16::from_le_bytes(message.get(at..at + 2)?.try_into().ok()?));
    let offset = usize::try_from(u32_at(message, at + 4)?).ok()?;
    message.get(offset..offset.checked_add(len)?)
}

fn u32_at(message: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(message.get(at..at + 4)?.try_into().ok()?))
}

fn utf16(bytes: &[u8]) -> Option<String> {
    let (units, []) = bytes.as_chunks::<2>() else {
        return None;
    };
    let units: Vec<u16> = units.iter().copied().map(u16::from_le_bytes).collect();
    String::from_utf16(&units).ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// AUTHENTICATE com os campos variáveis no fim, na ordem do cabeçalho.
    fn authenticate(flags: u32, user: &[u8], domain: &[u8], nt_response: &[u8]) -> Vec<u8> {
        let mut message = SIGNATURE.to_vec();
        message.extend(AUTHENTICATE.to_le_bytes());
        let mut payload = Vec::new();
        let mut offset = 72;
        // LmChallengeResponse, NtChallengeResponse, DomainName, UserName, Workstation e a chave de sessão.
        for value in [&[][..], nt_response, domain, user, &[], &[]] {
            let len = u16::try_from(value.len()).expect("campo curto");
            message.extend(len.to_le_bytes());
            message.extend(len.to_le_bytes());
            message.extend(u32::try_from(offset).expect("deslocamento").to_le_bytes());
            offset += value.len();
            payload.extend_from_slice(value);
        }
        message.extend(flags.to_le_bytes());
        message.extend([0; 8]);
        message.extend(payload);
        message
    }

    fn utf16le(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn reads_the_authenticate_fields() {
        let message = authenticate(NEGOTIATE_UNICODE, &utf16le("joão"), &utf16le("CASA"), &[7; 50]);
        assert_eq!(
            authenticate_fields(&message),
            Some(("joão".to_owned(), "CASA".to_owned(), vec![7; 50]))
        );
    }

    #[test]
    fn malformed_messages_have_no_fields() {
        let good = authenticate(NEGOTIATE_UNICODE, &utf16le("ana"), &[], &[7; 50]);
        assert!(authenticate_fields(&good).is_some());

        // OEM no lugar de UTF-16, usuário com meia unidade e com surrogate sem par.
        assert_eq!(authenticate_fields(&authenticate(0, &utf16le("ana"), &[], &[7; 50])), None);
        assert_eq!(authenticate_fields(&authenticate(NEGOTIATE_UNICODE, b"ana", &[], &[7; 50])), None);
        let lone_surrogate = 0xd800u16.to_le_bytes();
        assert_eq!(authenticate_fields(&authenticate(NEGOTIATE_UNICODE, &lone_surrogate, &[], &[7; 50])), None);

        let mut signature = good.clone();
        signature[0] = b'X';
        assert_eq!(authenticate_fields(&signature), None);
        let mut kind = good.clone();
        kind[8] = 1;
        assert_eq!(authenticate_fields(&kind), None);
        // Campo que passa do fim da mensagem, inclusive pelo estouro do deslocamento.
        let mut beyond = good.clone();
        beyond[20..22].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(authenticate_fields(&beyond), None);
        let mut overflow = good.clone();
        overflow[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(authenticate_fields(&overflow), None);
        for len in 0..good.len() {
            let _ = authenticate_fields(&good[..len]);
        }
        assert_eq!(authenticate_fields(&good[..63]), None);
    }

    /// Elemento DER com o tamanho na forma curta ou na longa de um ou dois bytes.
    pub(crate) fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let len = content.len();
        let mut element = vec![tag];
        match u8::try_from(len) {
            Ok(short) if short < 0x80 => element.push(short),
            Ok(byte) => element.extend([0x81, byte]),
            Err(_) => element.extend([0x82].into_iter().chain(u16::try_from(len).expect("curto").to_be_bytes())),
        }
        element.extend_from_slice(content);
        element
    }

    #[test]
    fn opens_the_spnego_envelope() {
        let message = authenticate(NEGOTIATE_UNICODE, &utf16le("ana"), &[], &[7; 300]);
        assert!(is_ntlm(&message));
        // NegTokenResp: [1] SEQUENCE { [0] negResult, [2] responseToken OCTET STRING }.
        let envelope = |token: Option<&[u8]>| {
            let mut fields = der(0xa0, &der(0x0a, &[1]));
            if let Some(token) = token {
                fields.extend(der(0xa2, &der(0x04, token)));
            }
            der(0xa1, &der(0x30, &fields))
        };
        let wrapped = envelope(Some(&message));
        assert!(!is_ntlm(&wrapped));
        assert_eq!(spnego_response_token(&wrapped), Some(message.clone()));
        assert_eq!(spnego_response_token(&envelope(None)), None);
        let short = authenticate(NEGOTIATE_UNICODE, &utf16le("ana"), &[], &[7; 20]);
        assert_eq!(spnego_response_token(&envelope(Some(&short))), Some(short.clone()));
        // Sem o negState, como os clientes Windows mandam a AUTHENTICATE: o `picky-asn1-der` até a 0.5.7
        // deixava a tag e o tamanho do OCTET STRING dentro do token.
        for token in [&short, &message] {
            let bare = der(0xa1, &der(0x30, &der(0xa2, &der(0x04, token))));
            assert_eq!(spnego_response_token(&bare).as_ref(), Some(token));
        }
        assert_eq!(spnego_response_token(&message), None);
        for len in 0..wrapped.len() {
            assert_eq!(spnego_response_token(&wrapped[..len]), None);
        }
    }

    #[test]
    fn only_a_challenge_message_has_a_challenge() {
        let mut challenge = SIGNATURE.to_vec();
        challenge.extend(CHALLENGE.to_le_bytes());
        challenge.extend([0; 12]);
        challenge.extend([1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(server_challenge(&challenge), Some([1, 2, 3, 4, 5, 6, 7, 8]));
        assert_eq!(server_challenge(&challenge[..31]), None);
        let other = authenticate(NEGOTIATE_UNICODE, &utf16le("ana"), &[], &[7; 50]);
        assert_eq!(server_challenge(&other), None);
    }
}
