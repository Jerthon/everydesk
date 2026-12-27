//! Mensagens entre o processo da sessão e a frente, no par de sockets: tamanho (u32, big-endian) e
//! conteúdo, que começa pelo tipo. O processo da sessão lê o que vem da frente como dado de quem pode ter
//! sido tomado pelo cliente: tamanho limitado e cada campo conferido. Depois de `Authenticated`, o mesmo
//! socket passa a levar o fluxo em claro da conexão.

use std::fmt;
use std::io::{self, IoSlice, IoSliceMut, Read};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use ironrdp_server::NtlmRequest;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use zeroize::Zeroizing;

/// Mensagem maior é defeito ou ataque. A maior é o `Hello`, com a cadeia do certificado.
const MAX_FRAME: usize = 64 * 1024;

const HELLO: u8 = 1;
const SIGNATURE: u8 = 2;
const NTLM_KEY: u8 = 3;
const TICKET_PART: u8 = 4;
const SIGN: u8 = 11;
const NTLM: u8 = 12;
const KERBEROS: u8 = 13;
const AUTHENTICATED: u8 = 14;
const ENDED: u8 = 15;

/// Do processo da sessão para a frente.
#[derive(Debug, PartialEq, Eq)]
pub enum ToFront {
    Hello(Hello),
    /// Vazia quando o processo da sessão não assina.
    Signature(Vec<u8>),
    NtlmKey(Verdict<[u8; 16]>),
    TicketPart(Verdict<Vec<u8>>),
}

/// O começo da conversa: o que a frente precisa saber da conexão, sem segredo de longo prazo.
#[derive(Debug, PartialEq, Eq)]
pub struct Hello {
    pub peer: String,
    pub owner: String,
    pub kerberos: bool,
    /// Chave pública do certificado, a que o CredSSP amarra à TLS.
    pub public_key: Vec<u8>,
    /// `SignatureAlgorithm` e `SignatureScheme` do rustls, nos valores do protocolo.
    pub algorithm: u8,
    pub schemes: Vec<u16>,
    pub certs: Vec<Vec<u8>>,
}

/// Conferência aceita, recusada como senha errada ou que não deu para fazer (agente fora do ar).
/// `NotGranted`: a conta não entra pelo NLA, qualquer que seja a senha (`LogonNotGranted`).
#[derive(PartialEq, Eq)]
pub enum Verdict<T> {
    Accepted(T),
    Refused,
    Failed(String),
    NotGranted,
}

/// Da frente para o processo da sessão.
#[derive(PartialEq, Eq)]
pub enum ToSession {
    Sign {
        scheme: u16,
        message: Vec<u8>,
    },
    Ntlm(NtlmRequest),
    Kerberos(Vec<u8>),
    Authenticated {
        requested_protocol: u32,
        protocol: u32,
        user: String,
        domain: Option<String>,
        password: Zeroizing<String>,
    },
    Ended {
        refused: bool,
    },
}

// A chave da sessão, a parte do ticket e a senha delegada ficam fora do log.
impl<T> fmt::Debug for Verdict<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accepted(_) => f.write_str("Accepted"),
            Self::Refused => f.write_str("Refused"),
            Self::Failed(reason) => f.debug_tuple("Failed").field(reason).finish(),
            Self::NotGranted => f.write_str("NotGranted"),
        }
    }
}

impl fmt::Debug for ToSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sign { scheme, message } => f
                .debug_struct("Sign")
                .field("scheme", scheme)
                .field("len", &message.len())
                .finish(),
            Self::Ntlm(request) => f.debug_tuple("Ntlm").field(request).finish(),
            Self::Kerberos(token) => f
                .debug_struct("Kerberos")
                .field("len", &token.len())
                .finish(),
            Self::Authenticated {
                requested_protocol,
                protocol,
                user,
                domain,
                ..
            } => f
                .debug_struct("Authenticated")
                .field("requested_protocol", requested_protocol)
                .field("protocol", protocol)
                .field("user", user)
                .field("domain", domain)
                .finish_non_exhaustive(),
            Self::Ended { refused } => f.debug_struct("Ended").field("refused", refused).finish(),
        }
    }
}

impl ToFront {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Self::Hello(hello) => {
                let certs: usize = hello.certs.iter().map(|c| c.len() + 4).sum();
                let mut out = Out::new(HELLO, 64 + hello.peer.len() + hello.owner.len() + certs);
                out.bytes(hello.peer.as_bytes());
                out.bytes(hello.owner.as_bytes());
                out.u8(hello.kerberos.into());
                out.bytes(&hello.public_key);
                out.u8(hello.algorithm);
                out.u32(len_u32(hello.schemes.len()));
                for scheme in &hello.schemes {
                    out.0.extend(scheme.to_be_bytes());
                }
                out.u32(len_u32(hello.certs.len()));
                for cert in &hello.certs {
                    out.bytes(cert);
                }
                out.finish()
            }
            Self::Signature(signature) => {
                let mut out = Out::new(SIGNATURE, signature.len());
                out.bytes(signature);
                out.finish()
            }
            Self::NtlmKey(verdict) => {
                verdict.encode(NTLM_KEY, |key| key.len(), |out, key| out.bytes(key))
            }
            Self::TicketPart(verdict) => {
                verdict.encode(TICKET_PART, Vec::len, |out, part| out.bytes(part))
            }
        }
    }

    pub fn decode(frame: &[u8]) -> io::Result<Self> {
        let mut input = In(frame);
        let message = match input.u8()? {
            HELLO => {
                let peer = input.string()?;
                let owner = input.string()?;
                let kerberos = input.flag()?;
                let public_key = input.bytes()?.to_vec();
                let algorithm = input.u8()?;
                let schemes = (0..input.count()?)
                    .map(|_| Ok(u16::from_be_bytes(input.array()?)))
                    .collect::<io::Result<_>>()?;
                let certs = (0..input.count()?)
                    .map(|_| Ok(input.bytes()?.to_vec()))
                    .collect::<io::Result<_>>()?;
                Self::Hello(Hello {
                    peer,
                    owner,
                    kerberos,
                    public_key,
                    algorithm,
                    schemes,
                    certs,
                })
            }
            SIGNATURE => Self::Signature(input.bytes()?.to_vec()),
            NTLM_KEY => Self::NtlmKey(Verdict::decode(&mut input, |input| {
                input.bytes()?.try_into().map_err(|_| invalid())
            })?),
            TICKET_PART => Self::TicketPart(Verdict::decode(&mut input, |input| {
                Ok(input.bytes()?.to_vec())
            })?),
            _ => return Err(invalid()),
        };
        input.end()?;
        Ok(message)
    }
}

impl ToSession {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Self::Sign { scheme, message } => {
                let mut out = Out::new(SIGN, message.len());
                out.0.extend(scheme.to_be_bytes());
                out.bytes(message);
                out.finish()
            }
            Self::Ntlm(request) => {
                let mut out = Out::new(
                    NTLM,
                    request.user.len() + request.domain.len() + request.nt_response.len(),
                );
                out.bytes(request.user.as_bytes());
                out.bytes(request.domain.as_bytes());
                out.0.extend(request.server_challenge);
                out.bytes(&request.nt_response);
                out.finish()
            }
            Self::Kerberos(token) => {
                let mut out = Out::new(KERBEROS, token.len());
                out.bytes(token);
                out.finish()
            }
            Self::Authenticated {
                requested_protocol,
                protocol,
                user,
                domain,
                password,
            } => {
                let domain_len = domain.as_ref().map_or(0, String::len);
                let mut out = Out::new(AUTHENTICATED, user.len() + domain_len + password.len());
                out.u32(*requested_protocol);
                out.u32(*protocol);
                out.bytes(user.as_bytes());
                out.u8(domain.is_some().into());
                out.bytes(domain.as_deref().unwrap_or_default().as_bytes());
                out.bytes(password.as_bytes());
                out.finish()
            }
            Self::Ended { refused } => {
                let mut out = Out::new(ENDED, 0);
                out.u8((*refused).into());
                out.finish()
            }
        }
    }

    pub fn decode(frame: &[u8]) -> io::Result<Self> {
        let mut input = In(frame);
        let message = match input.u8()? {
            SIGN => Self::Sign {
                scheme: u16::from_be_bytes(input.array()?),
                message: input.bytes()?.to_vec(),
            },
            NTLM => Self::Ntlm(NtlmRequest {
                user: input.string()?,
                domain: input.string()?,
                server_challenge: input.array()?,
                nt_response: input.bytes()?.to_vec(),
            }),
            KERBEROS => Self::Kerberos(input.bytes()?.to_vec()),
            AUTHENTICATED => {
                let requested_protocol = input.u32()?;
                let protocol = input.u32()?;
                let user = input.string()?;
                let has_domain = input.flag()?;
                let domain = input.string()?;
                let password = Zeroizing::new(input.string()?);
                Self::Authenticated {
                    requested_protocol,
                    protocol,
                    user,
                    domain: has_domain.then_some(domain),
                    password,
                }
            }
            ENDED => Self::Ended {
                refused: input.flag()?,
            },
            _ => return Err(invalid()),
        };
        input.end()?;
        Ok(message)
    }
}

impl<T> Verdict<T> {
    fn encode(
        &self,
        tag: u8,
        len: impl Fn(&T) -> usize,
        accepted: impl Fn(&mut Out, &T),
    ) -> Zeroizing<Vec<u8>> {
        let mut out = Out::new(
            tag,
            match self {
                Self::Accepted(value) => len(value),
                Self::Refused | Self::NotGranted => 0,
                Self::Failed(reason) => reason.len(),
            },
        );
        match self {
            Self::Accepted(value) => {
                out.u8(0);
                accepted(&mut out, value);
            }
            Self::Refused => out.u8(1),
            Self::Failed(reason) => {
                out.u8(2);
                out.bytes(reason.as_bytes());
            }
            Self::NotGranted => out.u8(3),
        }
        out.finish()
    }

    fn decode(
        input: &mut In<'_>,
        accepted: impl Fn(&mut In<'_>) -> io::Result<T>,
    ) -> io::Result<Self> {
        Ok(match input.u8()? {
            0 => Self::Accepted(accepted(input)?),
            1 => Self::Refused,
            2 => Self::Failed(input.string()?),
            3 => Self::NotGranted,
            _ => return Err(invalid()),
        })
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "mensagem da frente fora do formato",
    )
}

fn len_u32(len: usize) -> u32 {
    u32::try_from(len).expect("campo menor que a mensagem")
}

/// A capacidade vem calculada para o vetor não crescer: crescer deixaria cópia da senha delegada na
/// memória liberada.
struct Out(Zeroizing<Vec<u8>>);

impl Out {
    fn new(tag: u8, payload: usize) -> Self {
        let mut bytes = Zeroizing::new(Vec::with_capacity(payload + 64));
        bytes.extend([0, 0, 0, 0, tag]);
        Self(bytes)
    }

    fn u8(&mut self, value: u8) {
        self.0.push(value);
    }

    fn u32(&mut self, value: u32) {
        self.0.extend(value.to_be_bytes());
    }

    fn bytes(&mut self, value: &[u8]) {
        self.u32(len_u32(value.len()));
        self.0.extend_from_slice(value);
    }

    fn finish(mut self) -> Zeroizing<Vec<u8>> {
        let len = len_u32(self.0.len() - 4);
        self.0[..4].copy_from_slice(&len.to_be_bytes());
        self.0
    }
}

struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    fn take(&mut self, len: usize) -> io::Result<&'a [u8]> {
        if len > self.0.len() {
            return Err(invalid());
        }
        let (taken, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("tamanho pedido"))
    }

    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn flag(&mut self) -> io::Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(invalid()),
        }
    }

    /// Quantidade de itens: cada um ocupa ao menos um byte, e mais do que isso não cabe no que sobrou.
    fn count(&mut self) -> io::Result<usize> {
        let count = self.u32()? as usize;
        if count > self.0.len() {
            return Err(invalid());
        }
        Ok(count)
    }

    fn bytes(&mut self) -> io::Result<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    fn string(&mut self) -> io::Result<String> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| invalid())
    }

    fn end(self) -> io::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}

fn frame_len(header: [u8; 4]) -> io::Result<usize> {
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(invalid());
    }
    Ok(len)
}

/// Próxima mensagem; `None` quando o outro lado fechou.
pub async fn read_async(
    reader: &mut (impl AsyncRead + Unpin),
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut header = [0; 4];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let mut frame = Zeroizing::new(vec![0; frame_len(header)?]);
    reader.read_exact(&mut frame).await?;
    Ok(Some(frame))
}

pub fn read_sync(reader: &mut impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    let mut frame = Zeroizing::new(vec![0; frame_len(header)?]);
    reader.read_exact(&mut frame)?;
    Ok(frame)
}

/// A conexão TCP vai num byte só, antes do `Hello`, para a frente recebê-la sem ler mensagem nenhuma.
pub fn send_fd(socket: impl AsFd, fd: BorrowedFd<'_>) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = [fd];
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::Error::other("descritor não coube na mensagem"));
    }
    rustix::net::sendmsg(
        socket,
        &[IoSlice::new(&[0])],
        &mut control,
        SendFlags::empty(),
    )?;
    Ok(())
}

pub fn receive_fd(socket: impl AsFd) -> io::Result<OwnedFd> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0];
    let received = rustix::net::recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut byte)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    if received.bytes != 1 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    control
        .drain()
        .find_map(|message| match message {
            RecvAncillaryMessage::ScmRights(mut fds) => fds.next(),
            _ => None,
        })
        .ok_or_else(|| io::Error::other("conexão sem o descritor"))
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;

    use super::*;

    fn hello() -> Hello {
        Hello {
            peer: "192.0.2.7:50000".to_owned(),
            owner: "maria".to_owned(),
            kerberos: true,
            public_key: vec![4; 65],
            algorithm: 3,
            schemes: vec![0x0403],
            certs: vec![vec![0x30; 300], vec![0x30; 2]],
        }
    }

    #[test]
    fn every_message_survives_the_trip() {
        let to_front = [
            ToFront::Hello(hello()),
            ToFront::Signature(vec![9; 72]),
            ToFront::Signature(Vec::new()),
            ToFront::NtlmKey(Verdict::Accepted([5; 16])),
            ToFront::NtlmKey(Verdict::Refused),
            ToFront::NtlmKey(Verdict::NotGranted),
            ToFront::TicketPart(Verdict::Accepted(vec![1, 2, 3])),
            ToFront::TicketPart(Verdict::Failed("agente fora do ar".to_owned())),
        ];
        for message in to_front {
            let frame = message.encode();
            assert_eq!(
                frame_len(frame[..4].try_into().unwrap()).unwrap(),
                frame.len() - 4
            );
            assert_eq!(ToFront::decode(&frame[4..]).unwrap(), message);
        }
        let to_session = [
            ToSession::Sign {
                scheme: 0x0403,
                message: vec![7; 130],
            },
            ToSession::Ntlm(NtlmRequest {
                user: "maria".to_owned(),
                domain: "EVERYDESK".to_owned(),
                server_challenge: [3; 8],
                nt_response: vec![8; 64],
            }),
            ToSession::Kerberos(vec![0x60; 700]),
            ToSession::Authenticated {
                requested_protocol: 0xb,
                protocol: 0x8,
                user: "maria".to_owned(),
                domain: None,
                password: Zeroizing::new("senha delegada".to_owned()),
            },
            ToSession::Authenticated {
                requested_protocol: 0x3,
                protocol: 0x2,
                user: "maria".to_owned(),
                domain: Some(String::new()),
                password: Zeroizing::new(String::new()),
            },
            ToSession::Ended { refused: true },
        ];
        for message in to_session {
            assert_eq!(ToSession::decode(&message.encode()[4..]).unwrap(), message);
        }
    }

    /// O processo da sessão recusa o que a frente manda fora do formato, sem pânico e sem alocar o
    /// tamanho que ela diz.
    #[test]
    fn malformed_messages_are_refused() {
        let good = ToSession::Ntlm(NtlmRequest {
            user: "maria".to_owned(),
            domain: String::new(),
            server_challenge: [3; 8],
            nt_response: vec![8; 64],
        })
        .encode();
        for cut in 0..good.len() - 4 {
            assert!(ToSession::decode(&good[4..4 + cut]).is_err(), "{cut}");
        }
        let mut trailing = good[4..].to_vec();
        trailing.push(0);
        assert!(ToSession::decode(&trailing).is_err());
        assert!(ToSession::decode(&[99]).is_err());
        assert!(ToSession::decode(&[ENDED, 2]).is_err());
        // Tamanho de campo além do fim e contagem que não cabe.
        assert!(ToSession::decode(&[KERBEROS, 0xff, 0xff, 0xff, 0xff]).is_err());
        let mut hello = vec![HELLO];
        hello.extend([0; 14]);
        hello.extend([0xff; 4]);
        assert!(ToFront::decode(&hello).is_err());
        assert!(frame_len(((MAX_FRAME + 1) as u32).to_be_bytes()).is_err());
        assert!(frame_len([0; 4]).is_err());
    }

    #[test]
    fn descriptor_goes_with_one_byte_and_the_rest_follows() {
        let (session, front) = UnixStream::pair().unwrap();
        let (mut kept, sent) = UnixStream::pair().unwrap();
        send_fd(&session, sent.as_fd()).unwrap();
        drop(sent);
        (&session)
            .write_all(&ToFront::Hello(hello()).encode())
            .unwrap();

        let mut received = UnixStream::from(receive_fd(&front).unwrap());
        assert_eq!(
            ToFront::decode(&read_sync(&mut &front).unwrap()).unwrap(),
            ToFront::Hello(hello())
        );
        received.write_all(b"ok").unwrap();
        let mut answer = [0; 2];
        kept.read_exact(&mut answer).unwrap();
        assert_eq!(&answer, b"ok");
    }
}
