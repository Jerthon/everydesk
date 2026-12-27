//! Clipboard de texto (cliprdr, MS-RDPECLIP) com as direções já resolvidas pelo núcleo do
//! cliente. O FreeRDP também filtra pelas mesmas direções (`ClipboardFeatureMask`); aqui a regra
//! é aplicada de novo antes de qualquer dado sair ou entrar. Conteúdo nunca vai para log.

use std::ffi::c_void;
use std::sync::Mutex;

use freerdp_sys as sys;

use super::context::shared_of;
use super::session::{Shared, lock};
use crate::{ChannelId, ChannelState};

/// Teto do texto aceito do host: protege a memória do cliente contra clipboard gigante.
const MAX_TEXT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
pub(super) struct ClipState {
    /// Texto local oferecido ao host; só existe se a direção cliente→host for permitida.
    local_text: Option<String>,
    ready: bool,
}

/// Ponteiro do contexto cliprdr da sessão. A trava serializa os envios, que podem partir da
/// thread do canal (respostas) e da thread da sessão (oferta de texto local).
static SEND_LOCK: Mutex<()> = Mutex::new(());

pub(super) fn attach(shared: &Shared, context: *mut c_void, clip: *mut sys::CliprdrClientContext) {
    // SAFETY: interface entregue pelo evento de conexão do canal; válida até a desconexão.
    unsafe {
        (*clip).custom = context;
        (*clip).MonitorReady = Some(monitor_ready);
        (*clip).ServerCapabilities = Some(server_capabilities);
        (*clip).ServerFormatList = Some(server_format_list);
        (*clip).ServerFormatListResponse = Some(server_format_list_response);
        (*clip).ServerFormatDataRequest = Some(server_format_data_request);
        (*clip).ServerFormatDataResponse = Some(server_format_data_response);
    }
    lock(&shared.channels).cliprdr = Some(clip as usize);
}

pub(super) fn detach(shared: &Shared) {
    lock(&shared.channels).cliprdr = None;
    lock(&shared.clip).ready = false;
}

/// Novo texto local: guarda e anuncia ao host (lista de formatos com CF_UNICODETEXT).
pub(super) fn offer_local_text(shared: &Shared, text: String) {
    if !shared.clipboard.client_to_host {
        return;
    }
    let ready = {
        let mut state = lock(&shared.clip);
        state.local_text = Some(text);
        state.ready
    };
    let clip = lock(&shared.channels).cliprdr;
    if let (true, Some(clip)) = (ready, clip) {
        // SAFETY: ponteiro registrado no `attach` e removido no `detach`.
        unsafe { send_format_list(clip as *mut sys::CliprdrClientContext, true) };
    }
}

unsafe fn shared_of_clip<'a>(clip: *mut sys::CliprdrClientContext) -> Option<&'a Shared> {
    // SAFETY: `custom` recebeu o contexto da sessão no `attach`.
    unsafe { shared_of((*clip).custom.cast()) }
}

unsafe fn send_format_list(clip: *mut sys::CliprdrClientContext, with_text: bool) -> sys::UINT {
    let _guard = lock(&SEND_LOCK);
    let mut format = sys::CLIPRDR_FORMAT {
        formatId: sys::CF_UNICODETEXT,
        formatName: std::ptr::null_mut(),
    };
    let list = sys::CLIPRDR_FORMAT_LIST {
        numFormats: u32::from(with_text),
        formats: if with_text {
            &mut format
        } else {
            std::ptr::null_mut()
        },
        ..Default::default()
    };
    // SAFETY: estruturas locais válidas durante a chamada; o FreeRDP serializa e copia.
    unsafe {
        match (*clip).ClientFormatList {
            Some(send) => send(clip, &list),
            None => sys::CHANNEL_RC_OK,
        }
    }
}

unsafe extern "C" fn monitor_ready(
    clip: *mut sys::CliprdrClientContext,
    _ready: *const sys::CLIPRDR_MONITOR_READY,
) -> sys::UINT {
    // SAFETY: callback do canal com a interface viva.
    unsafe {
        let Some(shared) = shared_of_clip(clip) else {
            return sys::CHANNEL_RC_OK;
        };
        let mut general = sys::CLIPRDR_GENERAL_CAPABILITY_SET {
            capabilitySetType: u16::try_from(sys::CB_CAPSTYPE_GENERAL).unwrap_or(1),
            capabilitySetLength: u16::try_from(sys::CB_CAPSTYPE_GENERAL_LEN).unwrap_or(12),
            version: sys::CB_CAPS_VERSION_2,
            generalFlags: sys::CB_USE_LONG_FORMAT_NAMES,
        };
        let caps = sys::CLIPRDR_CAPABILITIES {
            cCapabilitiesSets: 1,
            capabilitySets: (&mut general as *mut sys::CLIPRDR_GENERAL_CAPABILITY_SET).cast(),
            ..Default::default()
        };
        let rc = {
            let _guard = lock(&SEND_LOCK);
            match (*clip).ClientCapabilities {
                Some(send) => send(clip, &caps),
                None => sys::CHANNEL_RC_OK,
            }
        };
        if rc != sys::CHANNEL_RC_OK {
            return rc;
        }
        let has_text = {
            let mut state = lock(&shared.clip);
            state.ready = true;
            state.local_text.is_some()
        };
        shared.set_channel_state(ChannelId::Cliprdr, ChannelState::Negotiated);
        send_format_list(clip, has_text && shared.clipboard.client_to_host)
    }
}

unsafe extern "C" fn server_capabilities(
    _clip: *mut sys::CliprdrClientContext,
    _caps: *const sys::CLIPRDR_CAPABILITIES,
) -> sys::UINT {
    sys::CHANNEL_RC_OK
}

unsafe extern "C" fn server_format_list(
    clip: *mut sys::CliprdrClientContext,
    list: *const sys::CLIPRDR_FORMAT_LIST,
) -> sys::UINT {
    // SAFETY: lista entregue pelo canal com `numFormats` itens válidos durante o callback.
    unsafe {
        let Some(shared) = shared_of_clip(clip) else {
            return sys::CHANNEL_RC_OK;
        };
        let response = sys::CLIPRDR_FORMAT_LIST_RESPONSE {
            common: sys::CLIPRDR_HEADER {
                msgType: 0,
                msgFlags: u16::try_from(sys::CB_RESPONSE_OK).unwrap_or(1),
                dataLen: 0,
            },
        };
        let _guard = lock(&SEND_LOCK);
        if let Some(send) = (*clip).ClientFormatListResponse {
            let rc = send(clip, &response);
            if rc != sys::CHANNEL_RC_OK {
                return rc;
            }
        }
        if !shared.clipboard.host_to_client || list.is_null() {
            return sys::CHANNEL_RC_OK;
        }
        let count = usize::try_from((*list).numFormats).unwrap_or(0);
        let formats = (*list).formats;
        let has_text = !formats.is_null()
            && (0..count).any(|i| (*formats.add(i)).formatId == sys::CF_UNICODETEXT);
        if !has_text {
            return sys::CHANNEL_RC_OK;
        }
        let request = sys::CLIPRDR_FORMAT_DATA_REQUEST {
            common: sys::CLIPRDR_HEADER::default(),
            requestedFormatId: sys::CF_UNICODETEXT,
        };
        match (*clip).ClientFormatDataRequest {
            Some(send) => send(clip, &request),
            None => sys::CHANNEL_RC_OK,
        }
    }
}

unsafe extern "C" fn server_format_list_response(
    _clip: *mut sys::CliprdrClientContext,
    _response: *const sys::CLIPRDR_FORMAT_LIST_RESPONSE,
) -> sys::UINT {
    sys::CHANNEL_RC_OK
}

/// O host pediu o texto local. O FreeRDP só chega aqui com a direção cliente→host liberada.
unsafe extern "C" fn server_format_data_request(
    clip: *mut sys::CliprdrClientContext,
    request: *const sys::CLIPRDR_FORMAT_DATA_REQUEST,
) -> sys::UINT {
    // SAFETY: pedido válido durante o callback; resposta montada com buffer local.
    unsafe {
        let Some(shared) = shared_of_clip(clip) else {
            return sys::CHANNEL_RC_OK;
        };
        if !shared.clipboard.client_to_host {
            return sys::CHANNEL_RC_OK;
        }
        let wants_text = !request.is_null() && (*request).requestedFormatId == sys::CF_UNICODETEXT;
        let text = if wants_text {
            lock(&shared.clip).local_text.clone()
        } else {
            None
        };
        let payload = text.map(|t| utf16_payload(&t));
        let (flags, data, len) = match &payload {
            Some(bytes) => (sys::CB_RESPONSE_OK, bytes.as_ptr(), bytes.len()),
            None => (sys::CB_RESPONSE_FAIL, std::ptr::null(), 0),
        };
        let response = sys::CLIPRDR_FORMAT_DATA_RESPONSE {
            common: sys::CLIPRDR_HEADER {
                msgType: 0,
                msgFlags: u16::try_from(flags).unwrap_or(2),
                dataLen: u32::try_from(len).unwrap_or(0),
            },
            requestedFormatData: data,
        };
        let _guard = lock(&SEND_LOCK);
        match (*clip).ClientFormatDataResponse {
            Some(send) => send(clip, &response),
            None => sys::CHANNEL_RC_OK,
        }
    }
}

unsafe extern "C" fn server_format_data_response(
    clip: *mut sys::CliprdrClientContext,
    response: *const sys::CLIPRDR_FORMAT_DATA_RESPONSE,
) -> sys::UINT {
    // SAFETY: os dados do host têm `dataLen` bytes válidos durante o callback.
    unsafe {
        let Some(shared) = shared_of_clip(clip) else {
            return sys::CHANNEL_RC_OK;
        };
        if !shared.clipboard.host_to_client || response.is_null() {
            return sys::CHANNEL_RC_OK;
        }
        let header = (*response).common;
        if u32::from(header.msgFlags) & sys::CB_RESPONSE_OK == 0
            || (*response).requestedFormatData.is_null()
        {
            return sys::CHANNEL_RC_OK;
        }
        let len = usize::try_from(header.dataLen)
            .unwrap_or(0)
            .min(MAX_TEXT_BYTES);
        let bytes = std::slice::from_raw_parts((*response).requestedFormatData, len);
        shared.cb.on_clipboard_text(decode_utf16(bytes));
    }
    sys::CHANNEL_RC_OK
}

/// CF_UNICODETEXT: UTF-16LE terminado em zero.
pub(super) fn utf16_payload(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

pub(super) fn decode_utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_roundtrip_with_terminator() {
        let payload = utf16_payload("ação 😀");
        assert_eq!(&payload[payload.len() - 2..], &[0, 0]);
        assert_eq!(decode_utf16(&payload), "ação 😀");
    }

    #[test]
    fn decoding_stops_at_nul_and_ignores_odd_byte() {
        let mut bytes = utf16_payload("abc");
        bytes.extend_from_slice(&[0x41, 0x00, 0x42]);
        assert_eq!(decode_utf16(&bytes), "abc");
        assert_eq!(decode_utf16(&[0x41]), "");
    }
}
