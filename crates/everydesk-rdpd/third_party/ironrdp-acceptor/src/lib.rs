#![cfg_attr(doc, doc = include_str!("../README.md"))]
#![doc(html_logo_url = "https://cdnweb.devolutions.net/images/projects/devolutions/logos/devolutions-icon-shadow.svg")]

use ironrdp_async::{Framed, FramedRead, FramedWrite, NetworkClient, StreamWrapper, single_sequence_step};
use ironrdp_connector::sspi::credssp::EarlyUserAuthResult;
use ironrdp_connector::sspi::Username;
use ironrdp_connector::{ConnectorResult, ServerName, custom_err, general_err};
use ironrdp_core::WriteBuf;
use tracing::{debug, instrument, trace};

mod channel_connection;
mod connection;
pub mod credssp;
mod finalization;
mod kerberos;
mod ntlm;
mod util;

pub use ironrdp_connector::DesktopSize;
use ironrdp_pdu::nego;

pub use self::channel_connection::{ChannelConnectionSequence, ChannelConnectionState};
pub use self::connection::{Acceptor, AcceptorResult, AcceptorState};
pub use self::finalization::{FinalizationSequence, FinalizationState};
pub use self::kerberos::{KerberosVerifier, TicketVerification};
pub use self::ntlm::{LogonNotGranted, NtlmRequest, NtlmVerification, NtlmVerifier};
use crate::credssp::resolve_generator;

pub enum BeginResult<S>
where
    S: StreamWrapper,
{
    ShouldUpgrade(S::InnerStream),
    Continue(Framed<S>),
}

pub async fn accept_begin<S>(mut framed: Framed<S>, acceptor: &mut Acceptor) -> ConnectorResult<BeginResult<S>>
where
    S: FramedRead + FramedWrite + StreamWrapper,
{
    let mut buf = WriteBuf::new();

    loop {
        if let Some(security) = acceptor.reached_security_upgrade() {
            let result = if security.is_empty() {
                BeginResult::Continue(framed)
            } else {
                BeginResult::ShouldUpgrade(framed.into_inner_no_leftover())
            };

            return Ok(result);
        }

        // EveryDesk (Q12): o passo que recusa a negociação já codificou o `RDP_NEG_FAILURE` no buffer
        // antes de devolver o erro, e o `single_sequence_step` saía sem enviá-lo. O cliente só via a
        // conexão cair, em vez de "o servidor exige NLA".
        buf.clear();
        match ironrdp_async::single_sequence_step_read(&mut framed, acceptor, &mut buf).await {
            Ok(written) => {
                if let Some(len) = written.size() {
                    framed
                        .write_all(&buf.filled()[..len])
                        .await
                        .map_err(|e| custom_err!("write all", e))?;
                }
            }
            Err(e) => {
                if !buf.filled().is_empty() {
                    let _ = framed.write_all(buf.filled()).await;
                }
                return Err(e);
            }
        }
    }
}

// EveryDesk (T-193, T-191): `verifier` confere a resposta NTLMv2 do cliente; com `kerberos`, o servidor
// oferece Kerberos no SPNEGO, e o ticket do cliente vai a ele.
pub async fn accept_credssp<S, N>(
    framed: &mut Framed<S>,
    acceptor: &mut Acceptor,
    network_client: &mut N,
    client_computer_name: ServerName,
    public_key: Vec<u8>,
    verifier: &dyn NtlmVerifier,
    kerberos: Option<&dyn KerberosVerifier>,
) -> ConnectorResult<()>
where
    S: FramedRead + FramedWrite,
    N: NetworkClient,
{
    let mut buf = WriteBuf::new();

    if acceptor.should_perform_credssp() {
        perform_credssp_step(
            framed,
            acceptor,
            network_client,
            &mut buf,
            client_computer_name,
            public_key,
            verifier,
            kerberos,
        )
        .await
    } else {
        Ok(())
    }
}

pub async fn accept_finalize<S>(
    mut framed: Framed<S>,
    acceptor: &mut Acceptor,
) -> ConnectorResult<(Framed<S>, AcceptorResult)>
where
    S: FramedRead + FramedWrite,
{
    let mut buf = WriteBuf::new();

    loop {
        if let Some(result) = acceptor.get_result() {
            return Ok((framed, result));
        }
        single_sequence_step(&mut framed, acceptor, &mut buf).await?;
    }
}

#[instrument(level = "trace", skip_all, ret)]
async fn perform_credssp_step<S, N>(
    framed: &mut Framed<S>,
    acceptor: &mut Acceptor,
    network_client: &mut N,
    buf: &mut WriteBuf,
    client_computer_name: ServerName,
    public_key: Vec<u8>,
    verifier: &dyn NtlmVerifier,
    kerberos: Option<&dyn KerberosVerifier>,
) -> ConnectorResult<()>
where
    S: FramedRead + FramedWrite,
    N: NetworkClient,
{
    assert!(acceptor.should_perform_credssp());
    let AcceptorState::Credssp { protocol, .. } = acceptor.state else {
        unreachable!()
    };

    let result = credssp_loop(
        framed,
        acceptor,
        network_client,
        buf,
        client_computer_name,
        public_key,
        verifier,
        kerberos,
    )
    .await;

    if protocol.intersects(nego::SecurityProtocol::HYBRID_EX) {
        trace!(?result, "HYBRID_EX");

        let result = if result.is_ok() {
            EarlyUserAuthResult::Success
        } else {
            EarlyUserAuthResult::AccessDenied
        };

        buf.clear();
        result
            .to_buffer(&mut *buf)
            .map_err(|e| ironrdp_connector::custom_err!("to_buffer", e))?;
        let response = &buf[..result.buffer_len()];
        framed
            .write_all(response)
            .await
            .map_err(|e| ironrdp_connector::custom_err!("write all", e))?;
    }

    result?;

    acceptor.mark_credssp_as_done();

    return Ok(());

    async fn credssp_loop<S, N>(
        framed: &mut Framed<S>,
        acceptor: &mut Acceptor,
        network_client: &mut N,
        buf: &mut WriteBuf,
        client_computer_name: ServerName,
        public_key: Vec<u8>,
        verifier: &dyn NtlmVerifier,
        kerberos: Option<&dyn KerberosVerifier>,
    ) -> ConnectorResult<()>
    where
        S: FramedRead + FramedWrite,
        N: NetworkClient,
    {
        let creds = acceptor
            .creds
            .as_ref()
            .ok_or_else(|| general_err!("no credentials while doing credssp"))?;
        // EveryDesk (T-193): da credencial, só a conta; a senha fica com quem confere a resposta.
        let owner = Username::new(&creds.username, None).map_err(|e| custom_err!("invalid username", e))?;

        let mut sequence =
            credssp::CredsspSequence::init(owner, client_computer_name, public_key, kerberos.is_some())?;

        loop {
            let Some(next_pdu_hint) = sequence.next_pdu_hint()? else {
                break;
            };

            debug!(
                acceptor.state = ?acceptor.state,
                hint = ?next_pdu_hint,
                "Wait for PDU"
            );

            let pdu = framed
                .read_by_hint(next_pdu_hint)
                .await
                .map_err(|e| ironrdp_connector::custom_err!("read frame by hint", e))?;

            trace!(length = pdu.len(), "PDU received");

            let Some(ts_request) = sequence.decode_client_message(&pdu)? else {
                break;
            };

            // EveryDesk (T-193): sem chave, o `sspi` recusa a resposta como senha errada (LogonDenied) e
            // avisa o cliente; sem conferência possível, a conexão cai sem contar como tentativa de senha.
            // A conta que não entra pelo NLA também não conta, e o cliente fica sabendo por quê.
            if let Some(request) = sequence.ntlm_request(&ts_request) {
                match verifier.verify(&request).await {
                    Ok(Some(key)) => sequence.set_session_key(key),
                    Ok(None) => debug!("NTLM response refused"),
                    Err(e) if LogonNotGranted::is(&e) => {
                        buf.clear();
                        let written = sequence.refuse_logon_type(buf)?;
                        if let Some(response_len) = written.size() {
                            framed
                                .write_all(&buf[..response_len])
                                .await
                                .map_err(|e| ironrdp_connector::custom_err!("write all", e))?;
                        }
                        return Err(custom_err!("NTLM verification", e));
                    }
                    Err(e) => return Err(custom_err!("NTLM verification", e)),
                }
            }
            // EveryDesk (T-191): o mesmo para o ticket do Kerberos; recusado, fica sem a parte decifrada.
            if let Some(kerberos) = kerberos
                && let Some(token) = sequence.kerberos_request(&ts_request)
            {
                match kerberos.verify(&token).await {
                    Ok(Some(enc_part)) => sequence.set_ticket_part(enc_part),
                    Ok(None) => debug!("Kerberos ticket refused"),
                    Err(e) => return Err(custom_err!("Kerberos verification", e)),
                }
            }

            let result = {
                let mut generator = sequence.process_ts_request(ts_request);
                resolve_generator(&mut generator, network_client).await
            }; // drop generator

            buf.clear();
            let written = sequence.handle_process_result(result, buf)?;

            if let Some(response_len) = written.size() {
                let response = &buf[..response_len];
                trace!(response_len, "Send response");
                framed
                    .write_all(response)
                    .await
                    .map_err(|e| ironrdp_connector::custom_err!("write all", e))?;
            }
        }

        // EveryDesk (Q12): a credencial delegada segue no `AcceptorResult` até o `CredentialValidator`
        // do servidor. Sem ela a conexão cai: o servidor pularia a validação.
        let delegated = sequence
            .take_delegated_identity()
            .ok_or_else(|| general_err!("CredSSP terminou sem credencial delegada"))?;
        let (username, domain) = match delegated.username.parts() {
            ironrdp_connector::sspi::UsernameParts::DownLevelLogonName(p) => (p.account_name(), p.netbios_domain()),
            // Sufixo de UPN não é domínio NetBIOS: fica de fora, como no NLA, que só compara a conta.
            ironrdp_connector::sspi::UsernameParts::UserPrincipalName(p) => (p.account_name(), None),
        };
        acceptor.received_credentials = Some(ironrdp_pdu::rdp::client_info::Credentials {
            username: username.to_owned(),
            password: delegated.password.as_ref().clone(),
            domain: domain.map(str::to_owned),
        });

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use core::future::{Ready, ready};
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use std::io;
    use std::sync::mpsc;
    use std::time::Duration;

    use ironrdp_async::bytes::BytesMut;
    use ironrdp_pdu::nego::SecurityProtocol;

    use super::*;

    /// Cliente que já mandou tudo: a leitura entrega o que sobrou e depois o fim do fluxo.
    struct Sent(Vec<u8>);

    impl StreamWrapper for Sent {
        type InnerStream = Self;

        fn from_inner(stream: Self) -> Self {
            stream
        }

        fn into_inner(self) -> Self {
            self
        }

        fn get_inner(&self) -> &Self {
            self
        }

        fn get_inner_mut(&mut self) -> &mut Self {
            self
        }
    }

    impl FramedRead for Sent {
        type ReadFut<'read> = Ready<io::Result<usize>>;

        fn read<'a>(&'a mut self, buf: &'a mut BytesMut) -> Self::ReadFut<'a> {
            buf.extend_from_slice(&self.0);
            ready(Ok(core::mem::take(&mut self.0).len()))
        }
    }

    impl FramedWrite for Sent {
        type WriteAllFut<'write> = Ready<io::Result<()>>;

        fn write_all<'a>(&'a mut self, _: &'a [u8]) -> Self::WriteAllFut<'a> {
            ready(Ok(()))
        }
    }

    /// Começo da negociação com o que o cliente mandou, numa thread à parte: o laço que não cede ao
    /// runtime não tem como ser interrompido de dentro.
    fn negotiation_fails(sent: &[u8]) -> bool {
        let (done, finished) = mpsc::channel();
        let sent = sent.to_vec();
        std::thread::spawn(move || {
            let security = SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX;
            let size = DesktopSize { width: 1024, height: 768 };
            let mut acceptor = Acceptor::new(security, size, Vec::new(), None);
            let mut begin = pin!(accept_begin(Framed::<Sent>::new(Sent(sent)), &mut acceptor));
            let failed = match begin.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                Poll::Ready(result) => result.is_err(),
                Poll::Pending => unreachable!("o fluxo em memória nunca espera"),
            };
            let _ = done.send(failed);
        });
        finished
            .recv_timeout(Duration::from_secs(10))
            .expect("a negociação travou")
    }

    #[test]
    fn empty_fast_path_header_does_not_hang_the_negotiation() {
        // Fast-path de tamanho zero, nas formas curta e longa: a dica do X.224 devolvia "não casa, zero
        // bytes", e o `read_by_hint` relia os mesmos bytes para sempre.
        assert!(negotiation_fails(&[0x00, 0x00]));
        assert!(negotiation_fails(&[0x00, 0x80, 0x00]));
        // Fast-path com tamanho continua descartado, como antes, e a negociação segue até o fim do fluxo.
        assert!(negotiation_fails(&[0x00, 0x02]));
    }
}
