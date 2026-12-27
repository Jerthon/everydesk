use std::borrow::Cow;

use ironrdp_connector::{ConnectorError, ConnectorErrorExt as _, ConnectorResult};
use ironrdp_core::{DecodeResult, Encode, WriteBuf, encode_vec, invalid_field_err};
use ironrdp_pdu::{PduHint, rdp};
use ironrdp_pdu::x224::X224;

/// EveryDesk (Q12, T-195): PDU sem tamanho vira erro. Com a dica respondendo zero bytes, o `read_by_hint`
/// do ironrdp-async 0.10 não consome nada: o PDU que não casa é descartado e relido para sempre, e o que
/// casa sai vazio, e a espera do Font List o guarda como entrada e lê de novo, até acabar a memória. Os
/// dois laços não cedem ao runtime (o 0.12 já recusa o primeiro): dois bytes antes do NLA travavam o
/// `everydesk-rdpd` inteiro, que roda num runtime de uma thread.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NonEmpty<H>(H);

pub(crate) const X224_HINT: NonEmpty<ironrdp_pdu::X224Hint> = NonEmpty(ironrdp_pdu::X224_HINT);
pub(crate) const RDP_HINT: NonEmpty<ironrdp_pdu::RdpHint> = NonEmpty(ironrdp_pdu::RDP_HINT);

impl<H: PduHint> PduHint for NonEmpty<H> {
    fn find_size(&self, bytes: &[u8]) -> DecodeResult<Option<(bool, usize)>> {
        match self.0.find_size(bytes)? {
            Some((_, 0)) => Err(invalid_field_err!("length", "PDU without length")),
            size => Ok(size),
        }
    }
}

/// EveryDesk (auditoria, 07/12/2026): o servidor só processa o backlog no fim da sequência, depois do PAM.
/// Sem teto, quem passou do NLA sem a senha que o PAM aceita empilhava PDUs até o prazo da autenticação, a
/// uns 57 bytes de memória por PDU de 2 bytes. A finalização continua o backlog da espera do Confirm Active:
/// um teto só para as duas.
#[derive(Debug, Default)]
pub(crate) struct Backlog {
    events: Vec<Vec<u8>>,
    bytes: usize,
}

impl Backlog {
    /// A ativação inicial não guarda nada; na reativação o cliente segue nos canais, e o microfone sozinho
    /// manda uns 100 PDUs de 1,6 KB por segundo. Nas 8 vagas sem autenticação do rdpd, no máximo 8 MiB.
    pub(crate) const MAX_PDUS: usize = 512;
    pub(crate) const MAX_BYTES: usize = 1024 * 1024;
    /// O bloco do alocador e a vaga no vetor custam mais que o PDU curto.
    pub(crate) const ENTRY_OVERHEAD: usize = 56;

    pub(crate) fn push(&mut self, input: &[u8]) -> ConnectorResult<()> {
        let bytes = self.bytes + input.len() + Self::ENTRY_OVERHEAD;
        if self.events.len() >= Self::MAX_PDUS || bytes > Self::MAX_BYTES {
            return Err(ConnectorError::general("cliente passou do teto do backlog"));
        }
        self.bytes = bytes;
        self.events.push(input.to_vec());
        Ok(())
    }

    pub(crate) fn into_events(self) -> Vec<Vec<u8>> {
        self.events
    }
}

pub(crate) fn encode_send_data_indication<T>(
    initiator_id: u16,
    channel_id: u16,
    user_msg: &T,
    buf: &mut WriteBuf,
) -> ConnectorResult<usize>
where
    T: Encode,
{
    let user_data = encode_vec(user_msg).map_err(ConnectorError::encode)?;

    let pdu = ironrdp_pdu::mcs::SendDataIndication {
        initiator_id,
        channel_id,
        user_data: Cow::Owned(user_data),
    };

    let written = ironrdp_core::encode_buf(&X224(pdu), buf).map_err(ConnectorError::encode)?;

    Ok(written)
}

pub(crate) fn wrap_share_data(pdu: rdp::headers::ShareDataPdu, io_channel_id: u16) -> rdp::headers::ShareControlHeader {
    rdp::headers::ShareControlHeader {
        share_id: 0,
        pdu_source: io_channel_id,
        share_control_pdu: rdp::headers::ShareControlPdu::Data(rdp::headers::ShareDataHeader {
            share_data_pdu: pdu,
            stream_priority: rdp::headers::StreamPriority::Undefined,
            compression_flags: rdp::headers::CompressionFlags::empty(),
            compression_type: rdp::client_info::CompressionType::K8,
        }),
    }
}
