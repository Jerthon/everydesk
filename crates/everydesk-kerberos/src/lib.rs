//! Conferência do ticket Kerberos que o cliente apresenta ao `TERMSRV/<host>` (SPEC §6.18, T-191). A
//! chave do serviço fica com quem confere, o agentd (no modo de teste, o próprio servidor): o ticket é
//! decifrado aqui, e o servidor recebe só a parte cifrada dele, com a chave da sessão, o cliente e a
//! validade, para conferir o autenticador e seguir o CredSSP.

use picky_asn1::wrapper::{BitStringAsn1, IntegerAsn1};
use picky_krb::constants::gss_api::AP_REQ_TOKEN_ID;
use picky_krb::constants::key_usages::TICKET_REP;
use picky_krb::constants::types::NT_PRINCIPAL;
use picky_krb::crypto::{Cipher, CipherSuite};
use picky_krb::data_types::{EncTicketPart, KerberosTime};
use picky_krb::gss_api::KrbMessage;
use picky_krb::messages::ApReq;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

/// O único serviço aceito. Com a chave da conta da máquina, abririam os tickets de todos os serviços do
/// host, e por isso só entram da keytab as entradas desse serviço.
pub const SERVICE: &str = "TERMSRV";
/// Diferença de relógio tolerada, a mesma do servidor do `sspi` e do padrão do MIT e do AD.
pub const MAX_SKEW: Duration = Duration::minutes(5);
/// A keytab de uma conta de serviço tem poucas entradas; o teto protege a selagem, que passa por pipe.
pub const MAX_KEYTAB_LEN: usize = 16 * 1024;

const KEYTAB_VERSION: [u8; 2] = [0x05, 0x02];
const AES128_CTS_HMAC_SHA1_96: i64 = 17;
const AES256_CTS_HMAC_SHA1_96: i64 = 18;
/// TicketFlags (RFC 4120, 5.3): `invalid` é o bit 7, de ticket pós-datado ainda não validado.
const INVALID_FLAG: usize = 7;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeytabError {
    #[error("keytab maior que {} bytes", MAX_KEYTAB_LEN)]
    TooLarge,
    #[error("keytab em formato que não é o 0x0502 do MIT")]
    UnsupportedVersion,
    #[error("keytab cortada ou malformada")]
    Malformed,
    #[error("a keytab não tem chave AES de um principal TERMSRV/<host>")]
    NoServiceKey,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TicketError {
    #[error("token Kerberos malformado")]
    Malformed,
    #[error("ticket para outro serviço: {0}")]
    WrongService(String),
    #[error("nenhuma chave da keytab abre o ticket (etype {etype}, kvno {kvno:?})")]
    NoKey { etype: i64, kvno: Option<i64> },
    #[error("ticket marcado como inválido")]
    Invalid,
    #[error("ticket ainda não válido")]
    NotYetValid,
    #[error("ticket vencido")]
    Expired,
    #[error("cliente de outro reino: {0}")]
    ForeignClient(String),
    #[error("cliente com nome que não é de usuário")]
    UnsupportedClientName,
}

/// Entradas `TERMSRV/<host>` com chave AES de uma keytab do MIT, no formato 0x0502 (o do `ktutil`, do
/// `ktpass` e do `adcli`). O resto da keytab é descartado na leitura.
#[derive(Clone)]
pub struct Keytab {
    entries: Vec<Entry>,
}

#[derive(Clone)]
struct Entry {
    realm: String,
    host: String,
    kvno: u32,
    etype: i64,
    key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Keytab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.principals()).finish()
    }
}

impl Keytab {
    pub fn parse(bytes: &[u8]) -> Result<Self, KeytabError> {
        if bytes.len() > MAX_KEYTAB_LEN {
            return Err(KeytabError::TooLarge);
        }
        let mut reader = Reader(bytes);
        if reader.take(KEYTAB_VERSION.len())? != KEYTAB_VERSION {
            return Err(KeytabError::UnsupportedVersion);
        }
        let mut entries = Vec::new();
        while !reader.0.is_empty() {
            let size = reader.i32()?;
            let record = reader
                .take(usize::try_from(size.unsigned_abs()).map_err(|_| KeytabError::Malformed)?)?;
            // Tamanho negativo marca o espaço de uma entrada apagada.
            if size > 0
                && let Some(entry) = Entry::parse(record)?
            {
                entries.push(entry);
            }
        }
        if entries.is_empty() {
            return Err(KeytabError::NoServiceKey);
        }
        Ok(Self { entries })
    }

    /// `TERMSRV/<host>@<REINO> (kvno N, etype E)` de cada entrada, para o status; nunca a chave.
    pub fn principals(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|entry| {
                format!(
                    "{SERVICE}/{}@{} (kvno {}, etype {})",
                    entry.host, entry.realm, entry.kvno, entry.etype
                )
            })
            .collect()
    }

    /// De volta ao formato 0x0502, só com as entradas guardadas: o agente grava o que usa, sem a conta da
    /// máquina e os outros serviços da keytab que recebeu.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        // Capacidade de sobra: crescer o vetor deixaria cópias das chaves na memória liberada.
        let mut out = Zeroizing::new(Vec::with_capacity(2 * MAX_KEYTAB_LEN));
        out.extend(KEYTAB_VERSION);
        for entry in &self.entries {
            let start = out.len();
            out.extend([0; 4]);
            out.extend(2u16.to_be_bytes());
            for field in [
                entry.realm.as_bytes(),
                SERVICE.as_bytes(),
                entry.host.as_bytes(),
            ] {
                put_octets(&mut out, field);
            }
            out.extend(u32::from(NT_PRINCIPAL).to_be_bytes());
            out.extend(0u32.to_be_bytes());
            out.push(entry.kvno.to_be_bytes()[3]);
            out.extend(
                u16::try_from(entry.etype)
                    .expect("só AES: 17 e 18")
                    .to_be_bytes(),
            );
            put_octets(&mut out, &entry.key);
            out.extend(entry.kvno.to_be_bytes());
            let len =
                i32::try_from(out.len() - start - 4).expect("entrada de uma keytab de 16 KiB");
            out[start..start + 4].copy_from_slice(&len.to_be_bytes());
        }
        out
    }
}

/// O comprimento cabe em 16 bits: o campo foi lido assim.
fn put_octets(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend(
        u16::try_from(bytes.len())
            .expect("campo de comprimento de 16 bits")
            .to_be_bytes(),
    );
    out.extend_from_slice(bytes);
}

impl Entry {
    fn parse(record: &[u8]) -> Result<Option<Self>, KeytabError> {
        let mut reader = Reader(record);
        let count = reader.u16()?;
        let realm = reader.string()?;
        let components = (0..count)
            .map(|_| reader.string())
            .collect::<Result<Vec<_>, _>>()?;
        let _name_type = reader.u32()?;
        let _timestamp = reader.u32()?;
        let kvno8 = reader.u8()?;
        let etype = i64::from(reader.u16()?);
        let key = Zeroizing::new(reader.octets()?.to_vec());
        // O kvno de 32 bits, quando há, vale no lugar do de 8, que dá a volta depois do 255.
        let kvno = match reader.u32() {
            Ok(kvno) if kvno != 0 => kvno,
            _ => u32::from(kvno8),
        };
        let [service, host] = components.as_slice() else {
            return Ok(None);
        };
        let Some(cipher) = cipher(etype) else {
            return Ok(None);
        };
        if !service.eq_ignore_ascii_case(SERVICE) {
            return Ok(None);
        }
        if key.len() != cipher.key_size() {
            return Err(KeytabError::Malformed);
        }
        Ok(Some(Self {
            realm,
            host: host.clone(),
            kvno,
            etype,
            key,
        }))
    }
}

/// Só AES: o picky-krb 0.12 não tem RC4, e o DES3 está aposentado.
fn cipher(etype: i64) -> Option<Box<dyn Cipher>> {
    match etype {
        AES128_CTS_HMAC_SHA1_96 => Some(CipherSuite::Aes128CtsHmacSha196.cipher()),
        AES256_CTS_HMAC_SHA1_96 => Some(CipherSuite::Aes256CtsHmacSha196.cipher()),
        _ => None,
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], KeytabError> {
        if self.0.len() < len {
            return Err(KeytabError::Malformed);
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], KeytabError> {
        self.take(N)?.try_into().map_err(|_| KeytabError::Malformed)
    }

    fn u8(&mut self) -> Result<u8, KeytabError> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    fn u16(&mut self) -> Result<u16, KeytabError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, KeytabError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn i32(&mut self) -> Result<i32, KeytabError> {
        Ok(i32::from_be_bytes(self.array()?))
    }

    fn octets(&mut self) -> Result<&'a [u8], KeytabError> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }

    fn string(&mut self) -> Result<String, KeytabError> {
        String::from_utf8(self.octets()?.to_vec()).map_err(|_| KeytabError::Malformed)
    }
}

/// O que o servidor precisa do ticket conferido.
pub struct VerifiedTicket {
    /// A conta do cliente, sem o reino, que é o do serviço.
    pub client: String,
    pub realm: String,
    /// A parte cifrada do ticket já decifrada: o DER da EncTicketPart, com a chave da sessão.
    pub enc_part: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for VerifiedTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedTicket")
            .field("client", &self.client)
            .field("realm", &self.realm)
            .finish_non_exhaustive()
    }
}

impl VerifiedTicket {
    /// Se o cliente é a conta local `name`: `conta@reino` ou só `conta`, como o SSSD mostra com e sem
    /// nome qualificado, sem diferença de caixa, que o AD não faz.
    pub fn is_account(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case(&self.client)
            || name.split_once('@').is_some_and(|(user, domain)| {
                user.eq_ignore_ascii_case(&self.client) && domain.eq_ignore_ascii_case(&self.realm)
            })
    }
}

/// Confere o token Kerberos do cliente (o AP-REQ no envelope do GSS-API, RFC 4121) e devolve a parte
/// cifrada do ticket. O autenticador fica para o servidor, que o confere com a chave da sessão; a
/// repetição do AP-REQ em outra conexão não passa do CredSSP, que prende a autenticação à chave TLS.
pub fn verify(
    keytab: &Keytab,
    token: &[u8],
    now: OffsetDateTime,
) -> Result<VerifiedTicket, TicketError> {
    let message = KrbMessage::<ApReq>::decode_application_krb_message(token)
        .map_err(|_| TicketError::Malformed)?
        .0;
    if message.krb5_token_id != AP_REQ_TOKEN_ID {
        return Err(TicketError::Malformed);
    }
    let ticket = &message.krb_msg.0.ticket.0.0;
    let realm = ticket.realm.0.0.to_string();
    let sname: Vec<String> = ticket
        .sname
        .0
        .name_string
        .0
        .0
        .iter()
        .map(|name| name.0.to_string())
        .collect();
    let host = match sname.as_slice() {
        [service, host] if service.eq_ignore_ascii_case(SERVICE) => host,
        _ => {
            return Err(TicketError::WrongService(format!(
                "{}@{realm}",
                sname.join("/")
            )));
        }
    };

    let enc_part = &ticket.enc_part.0;
    let etype = integer(&enc_part.etype.0).ok_or(TicketError::Malformed)?;
    let kvno = match enc_part.kvno.0.as_ref() {
        Some(kvno) => Some(integer(&kvno.0).ok_or(TicketError::Malformed)?),
        None => None,
    };
    let no_key = || TicketError::NoKey { etype, kvno };
    let cipher = cipher(etype).ok_or_else(no_key)?;
    // Só a entrada do principal do ticket: com a mesma chave em TERMSRV de outro host (conta de serviço
    // de vários hosts), o ticket feito para lá abriria aqui.
    let plain = keytab
        .entries
        .iter()
        .filter(|entry| {
            entry.realm == realm
                && entry.host.eq_ignore_ascii_case(host)
                && entry.etype == etype
                && kvno.is_none_or(|kvno| i64::from(entry.kvno) == kvno)
        })
        .find_map(|entry| {
            cipher
                .decrypt(&entry.key, TICKET_REP, &enc_part.cipher.0.0)
                .ok()
        })
        .map(Zeroizing::new)
        .ok_or_else(no_key)?;

    let part: EncTicketPart =
        picky_asn1_der::from_bytes(&plain).map_err(|_| TicketError::Malformed)?;
    let part = &part.0;
    if flag(&part.flags.0, INVALID_FLAG) {
        return Err(TicketError::Invalid);
    }
    // Sem `starttime`, a validade conta do `authtime` (RFC 4120, 5.3).
    let start = part
        .starttime
        .0
        .as_ref()
        .map_or(&part.auth_time.0, |start| &start.0);
    if time(start)? > now + MAX_SKEW {
        return Err(TicketError::NotYetValid);
    }
    if now > time(&part.endtime.0)? + MAX_SKEW {
        return Err(TicketError::Expired);
    }
    // Confiança entre reinos fica de fora: o cliente é do reino do serviço.
    let crealm = part.crealm.0.0.to_string();
    if crealm != realm {
        return Err(TicketError::ForeignClient(crealm));
    }
    let cname = &part.cname.0;
    let client = match (
        integer(&cname.name_type.0),
        cname.name_string.0.0.as_slice(),
    ) {
        (Some(name_type), [name]) if name_type == i64::from(NT_PRINCIPAL) => name.0.to_string(),
        _ => return Err(TicketError::UnsupportedClientName),
    };
    Ok(VerifiedTicket {
        client,
        realm,
        enc_part: plain,
    })
}

/// Int32 e UInt32 do Kerberos, em complemento de dois.
fn integer(value: &IntegerAsn1) -> Option<i64> {
    let bytes = value.as_signed_bytes_be();
    let len = bytes.len();
    if len > 8 {
        return None;
    }
    let negative = bytes.first().is_some_and(|byte| byte & 0x80 != 0);
    let mut buf = [if negative { 0xff } else { 0 }; 8];
    buf[8 - len..].copy_from_slice(bytes);
    Some(i64::from_be_bytes(buf))
}

/// O `BitString::is_set` do picky-asn1 0.10 lê além do fim com o bit logo depois do último.
fn flag(flags: &BitStringAsn1, bit: usize) -> bool {
    flags
        .0
        .as_bytes()
        .get(1 + bit / 8)
        .is_some_and(|byte| byte & (0x80 >> (bit % 8)) != 0)
}

fn time(value: &KerberosTime) -> Result<OffsetDateTime, TicketError> {
    OffsetDateTime::try_from(value.0.clone()).map_err(|_| TicketError::Malformed)
}

#[cfg(any(test, feature = "testing"))]
pub mod testing;

#[cfg(test)]
mod tests;
