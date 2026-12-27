#![no_main]

//! O handshake do servidor (T-195): a negociação X.224, que vem antes do NLA, e o que vem depois do
//! CredSSP (MCS, canais, Client Info, licença, capacidades e finalização). O cliente do IronRDP gera aqui
//! mesmo uma conversa válida, o fuzzer muda os bytes dela, e o aceitador corre como no laço de produção
//! (`accept_begin` e `accept_finalize`), com a TLS e o CredSSP dados como feitos.

use std::net::SocketAddr;
use std::sync::OnceLock;

use arbitrary::Arbitrary;
use ironrdp_acceptor::Acceptor;
use ironrdp_connector::{
    BitmapConfig, ClientConnector, Config, Credentials, DesktopSize, Sequence,
};
use ironrdp_core::WriteBuf;
use ironrdp_dvc::{DrdynvcClient, DrdynvcServer};
use ironrdp_pdu::PduHint;
use ironrdp_pdu::gcc::KeyboardType;
use ironrdp_pdu::nego::SecurityProtocol;
use ironrdp_pdu::rdp::capability_sets::{
    Bitmap, BitmapDrawingFlags, CapabilitySet, CmdFlags, General, GeneralExtraFlags, Input,
    InputFlags, MajorPlatformType, MultifragmentUpdate, Order, OrderFlags, OrderSupportExFlags,
    Pointer, SurfaceCommands, VirtualChannel, VirtualChannelFlags, client_codecs_capabilities,
    server_codecs_capabilities,
};
use ironrdp_pdu::rdp::client_info::{self, PerformanceFlags, TimezoneInfo};
use libfuzzer_sys::fuzz_target;

const SERVER_SIZE: DesktopSize = DesktopSize {
    width: 1024,
    height: 768,
};
/// Diferente do servidor, para o modo privado ter o que adotar.
const CLIENT_SIZE: DesktopSize = DesktopSize {
    width: 1280,
    height: 720,
};

#[derive(Arbitrary, Debug)]
struct Case {
    /// Modo privado: o aceitador adota o tamanho que o cliente pede (`with_honor_client_desktop_size`).
    private: bool,
    /// Mudanças na conversa válida, em ordem. Sem nenhuma, ela vai inteira.
    edits: Vec<Edit>,
}

#[derive(Arbitrary, Debug)]
enum Edit {
    Set {
        at: u32,
        value: u8,
    },
    /// Mexe em campos de tamanho e de contagem sem jogá-los longe.
    Add {
        at: u32,
        delta: u8,
    },
    Insert {
        at: u32,
        bytes: Vec<u8>,
    },
    Remove {
        at: u32,
        len: u16,
    },
    /// O cliente para de mandar ali.
    Cut {
        at: u32,
    },
}

impl Edit {
    fn apply(&self, bytes: &mut Vec<u8>) {
        let len = bytes.len();
        match *self {
            Edit::Set { at, value } if len > 0 => bytes[index(at, len)] = value,
            Edit::Add { at, delta } if len > 0 => {
                let byte = &mut bytes[index(at, len)];
                *byte = byte.wrapping_add(delta);
            }
            Edit::Insert {
                at,
                bytes: ref inserted,
            } => {
                let at = index(at, len + 1);
                bytes.splice(at..at, inserted.iter().copied());
            }
            Edit::Remove { at, len: removed } if len > 0 => {
                let at = index(at, len);
                bytes.drain(at..len.min(at + usize::from(removed)));
            }
            Edit::Cut { at } => bytes.truncate(index(at, len + 1)),
            _ => {}
        }
    }
}

fn index(at: u32, len: usize) -> usize {
    usize::try_from(at).unwrap_or(usize::MAX) % len
}

fuzz_target!(|case: Case| {
    let mut stream = conversation(case.private).to_vec();
    for edit in &case.edits {
        edit.apply(&mut stream);
    }
    accept(case.private, &stream);
});

/// O laço de produção sobre o que o cliente mandou: termina quando o aceitador conclui, erra ou fica
/// esperando bytes que não vêm.
fn accept(private: bool, mut stream: &[u8]) {
    let mut acceptor = acceptor(private);
    let mut output = WriteBuf::new();
    loop {
        if acceptor.reached_security_upgrade().is_some() {
            acceptor.mark_security_upgrade_as_done();
        } else if acceptor.should_perform_credssp() {
            acceptor.mark_credssp_as_done();
        } else if acceptor.get_result().is_some() {
            return;
        } else {
            let input = match acceptor.next_pdu_hint() {
                Some(hint) => match read_by_hint(hint, &mut stream) {
                    Some(pdu) => pdu,
                    None => return,
                },
                None => &[],
            };
            output.clear();
            if acceptor.step(input, &mut output).is_err() {
                return;
            }
        }
    }
}

/// O `read_by_hint` do ironrdp-async 0.10, que o servidor usa: o PDU que não casa com a dica é descartado
/// e a leitura continua. Um PDU descartado sem tamanho prendia este laço (corrigido na cópia do acceptor).
fn read_by_hint<'a>(hint: &dyn PduHint, stream: &mut &'a [u8]) -> Option<&'a [u8]> {
    loop {
        let (matched, size) = hint.find_size(stream).ok()??;
        if size > stream.len() {
            return None;
        }
        let (pdu, rest) = stream.split_at(size);
        *stream = rest;
        if matched {
            return Some(pdu);
        }
    }
}

/// O aceitador como o `ironrdp-server` o monta para o `everydesk-rdpd`: NLA, as capacidades do servidor e
/// o canal dinâmico.
fn acceptor(private: bool) -> Acceptor {
    let credentials = client_info::Credentials {
        username: "fuzz".to_owned(),
        password: "fuzz".to_owned(),
        domain: None,
    };
    let security = SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX;
    let mut acceptor = Acceptor::new(security, SERVER_SIZE, capabilities(), Some(credentials));
    acceptor.set_honor_client_desktop_size(private);
    acceptor.attach_static_channel(DrdynvcServer::new());
    acceptor
}

/// As do `ironrdp-server` (`capabilities.rs`), com o RemoteFX que o servidor anuncia.
fn capabilities() -> Vec<CapabilitySet> {
    vec![
        CapabilitySet::General(General {
            extra_flags: GeneralExtraFlags::FASTPATH_OUTPUT_SUPPORTED,
            refresh_rect_support: true,
            suppress_output_support: true,
            ..Default::default()
        }),
        CapabilitySet::Bitmap(Bitmap {
            pref_bits_per_pix: 32,
            desktop_width: SERVER_SIZE.width,
            desktop_height: SERVER_SIZE.height,
            desktop_resize_flag: true,
            drawing_flags: BitmapDrawingFlags::empty(),
        }),
        CapabilitySet::Order(Order::new(
            OrderFlags::empty(),
            OrderSupportExFlags::empty(),
            2048,
            224,
        )),
        CapabilitySet::SurfaceCommands(SurfaceCommands {
            flags: CmdFlags::all(),
        }),
        CapabilitySet::Pointer(Pointer {
            color_pointer_cache_size: 2048,
            pointer_cache_size: 2048,
        }),
        CapabilitySet::Input(Input {
            input_flags: InputFlags::SCANCODES
                | InputFlags::MOUSE_RELATIVE
                | InputFlags::MOUSEX
                | InputFlags::FASTPATH_INPUT
                | InputFlags::UNICODE
                | InputFlags::FASTPATH_INPUT_2,
            keyboard_layout: 0,
            keyboard_type: None,
            keyboard_subtype: 0,
            keyboard_function_key: 128,
            keyboard_ime_filename: String::new(),
        }),
        CapabilitySet::VirtualChannel(VirtualChannel {
            flags: VirtualChannelFlags::NO_COMPRESSION,
            chunk_size: None,
        }),
        CapabilitySet::MultiFragmentUpdate(MultifragmentUpdate {
            max_request_size: 8 * 1024 * 1024,
        }),
        CapabilitySet::BitmapCodecs(
            server_codecs_capabilities(&["remotefx:on"]).expect("codec conhecido"),
        ),
    ]
}

/// O que um cliente válido manda do começo ao fim do handshake contra este aceitador, uma vez por modo.
fn conversation(private: bool) -> &'static [u8] {
    static CONVERSATIONS: [OnceLock<Vec<u8>>; 2] = [OnceLock::new(), OnceLock::new()];
    CONVERSATIONS[usize::from(private)].get_or_init(|| record(private))
}

fn record(private: bool) -> Vec<u8> {
    let mut client =
        ClientConnector::new(client_config(), SocketAddr::from(([192, 0, 2, 1], 50000)))
            .with_static_channel(DrdynvcClient::new());
    let mut server = acceptor(private);
    let (mut sent, mut replies) = (Vec::new(), Vec::new());
    let (mut client_read, mut server_read) = (0, 0);
    while !server.state().is_terminal() {
        if client.should_perform_security_upgrade() {
            client.mark_security_upgrade_as_done();
        }
        if client.should_perform_credssp() {
            client.mark_credssp_as_done();
        }
        if server.reached_security_upgrade().is_some() {
            server.mark_security_upgrade_as_done();
        }
        if server.should_perform_credssp() {
            server.mark_credssp_as_done();
        }
        let client_moved = !client.state().is_terminal()
            && advance(&mut client, &replies, &mut client_read, &mut sent);
        let server_moved = advance(&mut server, &sent, &mut server_read, &mut replies);
        assert!(client_moved || server_moved, "a conversa válida parou");
    }
    sent
}

/// Um passo de um dos lados, lendo o que o outro já mandou. Falso quando o PDU esperado ainda não chegou.
fn advance(
    sequence: &mut dyn Sequence,
    received: &[u8],
    read: &mut usize,
    sent: &mut Vec<u8>,
) -> bool {
    let pending = &received[*read..];
    let size = match sequence.next_pdu_hint() {
        Some(hint) => match hint
            .find_size(pending)
            .expect("a conversa válida se decodifica")
        {
            Some((_, size)) if size <= pending.len() => size,
            _ => return false,
        },
        None => 0,
    };
    let mut output = WriteBuf::new();
    let written = sequence
        .step(&pending[..size], &mut output)
        .expect("a conversa válida avança");
    *read += size;
    if let Some(len) = written.size() {
        sent.extend_from_slice(&output.filled()[..len]);
    }
    true
}

fn client_config() -> Config {
    Config {
        desktop_size: CLIENT_SIZE,
        desktop_scale_factor: 0,
        enable_tls: false,
        enable_credssp: true,
        credentials: Credentials::UsernamePassword {
            username: "fuzz".to_owned(),
            password: "fuzz".to_owned(),
        },
        domain: None,
        client_build: 0,
        client_name: "cliente".to_owned(),
        keyboard_type: KeyboardType::IbmEnhanced,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0x0416,
        ime_file_name: String::new(),
        bitmap: Some(BitmapConfig {
            lossy_compression: true,
            color_depth: 32,
            codecs: client_codecs_capabilities(&[]).expect("configuração padrão"),
        }),
        dig_product_id: String::new(),
        client_dir: String::new(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        platform: MajorPlatformType::UNIX,
        hardware_id: None,
        request_data: None,
        autologon: false,
        enable_audio_playback: false,
        performance_flags: PerformanceFlags::default(),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        compression_type: None,
        enable_server_pointer: true,
        pointer_software_rendering: false,
        multitransport_flags: None,
    }
}
