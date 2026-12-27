use core::mem;

use ironrdp_connector::{
    ConnectorError, ConnectorErrorExt as _, ConnectorResult, DesktopSize, Sequence, State, Written, encode_x224_packet,
    general_err, reason_err,
};
use ironrdp_core::{WriteBuf, decode};
use ironrdp_pdu as pdu;
use ironrdp_pdu::nego::SecurityProtocol;
use ironrdp_pdu::x224::X224;
use ironrdp_svc::{StaticChannelSet, SvcServerProcessor};
use pdu::rdp::capability_sets::CapabilitySet;
use pdu::rdp::client_info::Credentials;
use pdu::rdp::headers::ShareControlPdu;
use pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode, ServerSetErrorInfoPdu};
use pdu::rdp::server_license::{LicensePdu, LicensingErrorMessage};
use pdu::{gcc, mcs, nego, rdp};
use tracing::{debug, warn};

use super::channel_connection::ChannelConnectionSequence;
use super::finalization::FinalizationSequence;
use crate::util::{self, Backlog, wrap_share_data};

const IO_CHANNEL_ID: u16 = 1003;
const USER_CHANNEL_ID: u16 = 1002;

pub struct Acceptor {
    pub(crate) state: AcceptorState,
    security: SecurityProtocol,
    io_channel_id: u16,
    user_channel_id: u16,
    message_channel_id: Option<u16>,
    desktop_size: DesktopSize,
    keyboard_layout: u32,
    // EveryDesk (T-190): os monitores do Client Monitor Data, para o servidor.
    monitors: Vec<gcc::Monitor>,
    // EveryDesk (T-246): os monitores do desktop no Monitor Layout PDU; vazio manda um monitor só.
    server_monitors: Vec<gcc::Monitor>,
    server_capabilities: Vec<CapabilitySet>,
    static_channels: StaticChannelSet,
    saved_for_reactivation: AcceptorState,
    pub(crate) creds: Option<Credentials>,
    // EveryDesk (Q12): `pub(crate)` para o CredSSP gravar a credencial delegada.
    pub(crate) received_credentials: Option<Credentials>,
    // EveryDesk (Q12): dados de canal virtual que chegam enquanto se espera o Confirm Active.
    channel_backlog: Backlog,
    reactivation: bool,
    honor_client_desktop_size: bool,
}

/// Minimum and maximum desktop dimension honored from a client.
///
/// A desktop dimension in RDP is a `u16`; [MS-RDPBCGR] caps it at 8192, and
/// 200 is a conservative floor. A client-requested dimension outside this
/// range is not honored: the acceptor keeps the server-provided desktop size
/// rather than treating the request as an error.
const MIN_DESKTOP_DIM: u16 = 200;
const MAX_DESKTOP_DIM: u16 = 8192;

/// Returns the client-requested desktop size if both dimensions are within the
/// protocol-legal range, otherwise `None`.
fn validate_desktop_size(width: u16, height: u16) -> Option<DesktopSize> {
    if (MIN_DESKTOP_DIM..=MAX_DESKTOP_DIM).contains(&width) && (MIN_DESKTOP_DIM..=MAX_DESKTOP_DIM).contains(&height) {
        Some(DesktopSize { width, height })
    } else {
        None
    }
}

/// EveryDesk (T-246): o retângulo de todos os monitores cabe no desktop anunciado. Um arranjo lido antes
/// de o tamanho mudar de novo não vai ao cliente.
fn monitors_fit(monitors: &[gcc::Monitor], size: DesktopSize) -> bool {
    let span = |low: Option<i32>, high: Option<i32>, limit: u16| match (low, high) {
        (Some(low), Some(high)) => high >= low && i64::from(high) - i64::from(low) < i64::from(limit),
        _ => false,
    };
    let valid = monitors.iter().all(|m| m.right >= m.left && m.bottom >= m.top);
    valid
        && span(
            monitors.iter().map(|m| m.left).min(),
            monitors.iter().map(|m| m.right).max(),
            size.width,
        )
        && span(
            monitors.iter().map(|m| m.top).min(),
            monitors.iter().map(|m| m.bottom).max(),
            size.height,
        )
}

/// Writes `size` into every Bitmap capability set in `capabilities`.
///
/// The server advertises its desktop size in the Bitmap capability set of the
/// Demand Active PDU; this keeps that advertisement in sync with `size`.
fn set_bitmap_desktop_size(capabilities: &mut [CapabilitySet], size: DesktopSize) {
    for cap in capabilities.iter_mut() {
        if let CapabilitySet::Bitmap(cap) = cap {
            cap.desktop_width = size.width;
            cap.desktop_height = size.height;
        }
    }
}

#[derive(Debug)]
pub struct AcceptorResult {
    pub static_channels: StaticChannelSet,
    pub capabilities: Vec<CapabilitySet>,
    pub input_events: Vec<Vec<u8>>,
    pub user_channel_id: u16,
    pub io_channel_id: u16,
    /// MCS channel ID of the message channel, present when the client requested
    /// one via Client Message Channel Data (section 2.2.1.3.7).
    ///
    /// Server-initiated PDUs that ride the message channel (network auto-detect
    /// per section 2.2.14, multitransport bootstrap, heartbeat) are sent on this
    /// channel. `None` when the client did not request it.
    pub message_channel_id: Option<u16>,
    pub reactivation: bool,
    /// Keyboard layout identifier (KLID) announced by the client in its GCC
    /// Client Core Data (section 2.2.1.3.2, `keyboardLayout`).
    ///
    /// This is the low word of a Windows locale identifier (e.g. `0x0000_0409`
    /// for US English, `0x0000_040C` for French). `0` when the client did not
    /// announce one. Servers can use it to pick a server-side keyboard layout
    /// matching the client without changing any local input state.
    pub keyboard_layout: u32,
    /// EveryDesk (T-190): monitores do Client Monitor Data (2.2.1.3.6), que o cliente manda quando vai usar
    /// vários monitores, como o mstsc com "Usar todos os monitores" e o FreeRDP com `/multimon`. Vazio sem
    /// o bloco e na reativação.
    pub monitors: Vec<gcc::Monitor>,
    /// Credentials received from the client during SecureSettingsExchange.
    ///
    /// Present for TLS-mode connections where the client sends credentials
    /// in the ClientInfoPdu. `None` for CredSSP/Hybrid connections (where
    /// authentication happens during the CredSSP exchange instead).
    ///
    /// Servers that need to validate credentials (e.g., via PAM or LDAP)
    /// can use this field for post-handshake validation.
    pub credentials: Option<Credentials>,
}

impl Acceptor {
    pub fn new(
        security: SecurityProtocol,
        desktop_size: DesktopSize,
        capabilities: Vec<CapabilitySet>,
        creds: Option<Credentials>,
    ) -> Self {
        Self {
            security,
            state: AcceptorState::InitiationWaitRequest,
            user_channel_id: USER_CHANNEL_ID,
            io_channel_id: IO_CHANNEL_ID,
            message_channel_id: None,
            desktop_size,
            keyboard_layout: 0,
            monitors: Vec::new(),
            server_monitors: Vec::new(),
            server_capabilities: capabilities,
            static_channels: StaticChannelSet::new(),
            saved_for_reactivation: Default::default(),
            creds,
            received_credentials: None,
            channel_backlog: Backlog::default(),
            reactivation: false,
            honor_client_desktop_size: false,
        }
    }

    /// Adopt the desktop size requested by the client in its Client Core Data
    /// instead of the size this acceptor was constructed with.
    ///
    /// The client's requested resolution is only carried in the GCC Client
    /// Core Data of the MCS Connect Initial PDU; the desktop size echoed back
    /// later in the client's Confirm Active is, per [MS-RDPBCGR] 2.2.1.13.2,
    /// the value the client copied from the *server's* Demand Active, so it
    /// cannot be used to discover what the client originally asked for. When
    /// this is enabled and the client's request is within the protocol-legal
    /// range, the acceptor negotiates that size from the start (it is written
    /// into the server's Bitmap capability set before Demand Active is sent),
    /// avoiding a Deactivation-Reactivation resize round trip.
    ///
    /// Disabled by default, preserving the previous behavior of always
    /// enforcing the server-provided size.
    ///
    /// # Precondition
    ///
    /// Enabling this only makes sense together with a display handler
    /// ([`RdpServerDisplay`]) whose `request_initial_size` actually adopts (or
    /// at least intersects) the size it is given. The acceptor negotiates the
    /// client's size, but the server still builds its framebuffer/encoder from
    /// the size the display handler reports; if that handler ignores the
    /// requested size and returns a fixed, smaller framebuffer, the resulting
    /// mismatch can cause the client to be dropped. With a fixed-size display
    /// handler, leave this disabled.
    ///
    /// [`RdpServerDisplay`]: <https://docs.rs/ironrdp-server/latest/ironrdp_server/trait.RdpServerDisplay.html>
    pub fn set_honor_client_desktop_size(&mut self, honor: bool) {
        self.honor_client_desktop_size = honor;
    }

    /// EveryDesk (T-246): onde cada monitor do servidor fica no desktop (bordas inclusivas), para o
    /// Monitor Layout PDU. Arranjo que não cabe no desktop anunciado fica de fora.
    pub fn set_server_monitors(&mut self, monitors: Vec<gcc::Monitor>) {
        self.server_monitors = monitors;
    }

    pub fn new_deactivation_reactivation(
        mut consumed: Acceptor,
        static_channels: StaticChannelSet,
        desktop_size: DesktopSize,
    ) -> ConnectorResult<Self> {
        let AcceptorState::CapabilitiesSendServer {
            early_capability,
            channels,
        } = consumed.saved_for_reactivation
        else {
            return Err(general_err!("invalid acceptor state"));
        };

        set_bitmap_desktop_size(&mut consumed.server_capabilities, desktop_size);
        let state = AcceptorState::CapabilitiesSendServer {
            early_capability,
            channels: channels.clone(),
        };
        let saved_for_reactivation = AcceptorState::CapabilitiesSendServer {
            early_capability,
            channels,
        };
        Ok(Self {
            security: consumed.security,
            state,
            user_channel_id: consumed.user_channel_id,
            io_channel_id: consumed.io_channel_id,
            message_channel_id: consumed.message_channel_id,
            desktop_size,
            keyboard_layout: consumed.keyboard_layout,
            monitors: Vec::new(),
            server_monitors: Vec::new(),
            server_capabilities: consumed.server_capabilities,
            static_channels,
            saved_for_reactivation,
            creds: consumed.creds,
            received_credentials: consumed.received_credentials,
            channel_backlog: Backlog::default(),
            reactivation: true,
            honor_client_desktop_size: consumed.honor_client_desktop_size,
        })
    }

    pub fn attach_static_channel<T>(&mut self, channel: T)
    where
        T: SvcServerProcessor + 'static,
    {
        self.static_channels.insert(channel);
    }

    pub fn reached_security_upgrade(&self) -> Option<SecurityProtocol> {
        match self.state {
            AcceptorState::SecurityUpgrade { .. } => Some(self.security),
            _ => None,
        }
    }

    /// # Panics
    ///
    /// Panics if state is not [AcceptorState::SecurityUpgrade].
    pub fn mark_security_upgrade_as_done(&mut self) {
        assert!(self.reached_security_upgrade().is_some());
        self.step(&[], &mut WriteBuf::new()).expect("transition to next state");
        debug_assert!(self.reached_security_upgrade().is_none());
    }

    pub fn should_perform_credssp(&self) -> bool {
        matches!(self.state, AcceptorState::Credssp { .. })
    }

    /// # Panics
    ///
    /// Panics if state is not [AcceptorState::Credssp].
    pub fn mark_credssp_as_done(&mut self) {
        assert!(self.should_perform_credssp());
        let res = self.step(&[], &mut WriteBuf::new()).expect("transition to next state");
        debug_assert!(!self.should_perform_credssp());
        assert_eq!(res, Written::Nothing);
    }

    /// EveryDesk (T-196): o que a frente de rede entrega ao processo da sessão depois do CredSSP: o
    /// protocolo pedido pelo cliente, o escolhido e a credencial delegada.
    pub fn take_credssp_outcome(&mut self) -> Option<(SecurityProtocol, SecurityProtocol, Credentials)> {
        let AcceptorState::BasicSettingsWaitInitial {
            requested_protocol,
            protocol,
        } = self.state
        else {
            return None;
        };
        Some((requested_protocol, protocol, self.received_credentials.take()?))
    }

    /// EveryDesk (T-196): continua a conexão cujo CredSSP a frente de rede fez em outro processo.
    ///
    /// # Panics
    ///
    /// Panics if state is not [AcceptorState::InitiationWaitRequest].
    pub fn resume_after_credssp(
        &mut self,
        requested_protocol: SecurityProtocol,
        protocol: SecurityProtocol,
        credentials: Credentials,
    ) {
        assert!(matches!(self.state, AcceptorState::InitiationWaitRequest));
        self.state = AcceptorState::BasicSettingsWaitInitial {
            requested_protocol,
            protocol,
        };
        self.received_credentials = Some(credentials);
    }

    pub fn get_result(&mut self) -> Option<AcceptorResult> {
        match mem::take(&mut self.state) {
            AcceptorState::Accepted {
                channels: _channels, // TODO: what about ChannelDef?
                client_capabilities,
                input_events,
            } => Some(AcceptorResult {
                static_channels: mem::take(&mut self.static_channels),
                capabilities: client_capabilities,
                input_events,
                user_channel_id: self.user_channel_id,
                io_channel_id: self.io_channel_id,
                message_channel_id: self.message_channel_id,
                keyboard_layout: self.keyboard_layout,
                monitors: mem::take(&mut self.monitors),
                reactivation: self.reactivation,
                credentials: self.received_credentials.take(),
            }),
            previous_state => {
                self.state = previous_state;
                None
            }
        }
    }
}

#[derive(Default, Debug)]
pub enum AcceptorState {
    #[default]
    Consumed,

    InitiationWaitRequest,
    InitiationSendConfirm {
        requested_protocol: SecurityProtocol,
    },
    SecurityUpgrade {
        requested_protocol: SecurityProtocol,
        protocol: SecurityProtocol,
    },
    Credssp {
        requested_protocol: SecurityProtocol,
        protocol: SecurityProtocol,
    },
    BasicSettingsWaitInitial {
        requested_protocol: SecurityProtocol,
        protocol: SecurityProtocol,
    },
    BasicSettingsSendResponse {
        requested_protocol: SecurityProtocol,
        protocol: SecurityProtocol,
        early_capability: Option<gcc::ClientEarlyCapabilityFlags>,
        channels: Vec<(u16, Option<gcc::ChannelDef>)>,
    },
    ChannelConnection {
        protocol: SecurityProtocol,
        early_capability: Option<gcc::ClientEarlyCapabilityFlags>,
        channels: Vec<(u16, gcc::ChannelDef)>,
        connection: ChannelConnectionSequence,
    },
    RdpSecurityCommencement {
        protocol: SecurityProtocol,
        early_capability: Option<gcc::ClientEarlyCapabilityFlags>,
        channels: Vec<(u16, gcc::ChannelDef)>,
    },
    SecureSettingsExchange {
        protocol: SecurityProtocol,
        early_capability: Option<gcc::ClientEarlyCapabilityFlags>,
        channels: Vec<(u16, gcc::ChannelDef)>,
    },
    LicensingExchange {
        early_capability: Option<gcc::ClientEarlyCapabilityFlags>,
        channels: Vec<(u16, gcc::ChannelDef)>,
    },
    CapabilitiesSendServer {
        early_capability: Option<gcc::ClientEarlyCapabilityFlags>,
        channels: Vec<(u16, gcc::ChannelDef)>,
    },
    MonitorLayoutSend {
        channels: Vec<(u16, gcc::ChannelDef)>,
    },
    CapabilitiesWaitConfirm {
        channels: Vec<(u16, gcc::ChannelDef)>,
    },
    ConnectionFinalization {
        finalization: FinalizationSequence,
        channels: Vec<(u16, gcc::ChannelDef)>,
        client_capabilities: Vec<CapabilitySet>,
    },
    Accepted {
        channels: Vec<(u16, gcc::ChannelDef)>,
        client_capabilities: Vec<CapabilitySet>,
        input_events: Vec<Vec<u8>>,
    },
}

impl State for AcceptorState {
    fn name(&self) -> &'static str {
        match self {
            Self::Consumed => "Consumed",
            Self::InitiationWaitRequest => "InitiationWaitRequest",
            Self::InitiationSendConfirm { .. } => "InitiationSendConfirm",
            Self::SecurityUpgrade { .. } => "SecurityUpgrade",
            Self::Credssp { .. } => "Credssp",
            Self::BasicSettingsWaitInitial { .. } => "BasicSettingsWaitInitial",
            Self::BasicSettingsSendResponse { .. } => "BasicSettingsSendResponse",
            Self::ChannelConnection { .. } => "ChannelConnection",
            Self::RdpSecurityCommencement { .. } => "RdpSecurityCommencement",
            Self::SecureSettingsExchange { .. } => "SecureSettingsExchange",
            Self::LicensingExchange { .. } => "LicensingExchange",
            Self::CapabilitiesSendServer { .. } => "CapabilitiesSendServer",
            Self::MonitorLayoutSend { .. } => "MonitorLayoutSend",
            Self::CapabilitiesWaitConfirm { .. } => "CapabilitiesWaitConfirm",
            Self::ConnectionFinalization { .. } => "ConnectionFinalization",
            Self::Accepted { .. } => "Connected",
        }
    }

    fn is_terminal(&self) -> bool {
        matches!(self, Self::Accepted { .. })
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl Sequence for Acceptor {
    fn next_pdu_hint(&self) -> Option<&dyn pdu::PduHint> {
        match &self.state {
            AcceptorState::Consumed => None,
            AcceptorState::InitiationWaitRequest => Some(&util::X224_HINT),
            AcceptorState::InitiationSendConfirm { .. } => None,
            AcceptorState::SecurityUpgrade { .. } => None,
            AcceptorState::Credssp { .. } => None,
            AcceptorState::BasicSettingsWaitInitial { .. } => Some(&util::X224_HINT),
            AcceptorState::BasicSettingsSendResponse { .. } => None,
            AcceptorState::ChannelConnection { connection, .. } => connection.next_pdu_hint(),
            AcceptorState::RdpSecurityCommencement { .. } => None,
            AcceptorState::SecureSettingsExchange { .. } => Some(&util::X224_HINT),
            AcceptorState::LicensingExchange { .. } => None,
            AcceptorState::CapabilitiesSendServer { .. } => None,
            AcceptorState::MonitorLayoutSend { .. } => None,
            AcceptorState::CapabilitiesWaitConfirm { .. } => Some(&util::X224_HINT),
            AcceptorState::ConnectionFinalization { finalization, .. } => finalization.next_pdu_hint(),
            AcceptorState::Accepted { .. } => None,
        }
    }

    fn state(&self) -> &dyn State {
        &self.state
    }

    fn step(&mut self, input: &[u8], output: &mut WriteBuf) -> ConnectorResult<Written> {
        let prev_state = mem::take(&mut self.state);

        let (written, next_state) = match prev_state {
            AcceptorState::InitiationWaitRequest => {
                let connection_request = decode::<X224<nego::ConnectionRequest>>(input)
                    .map_err(ConnectorError::decode)
                    .map(|p| p.0)?;

                debug!(message = ?connection_request, "Received");

                (
                    Written::Nothing,
                    AcceptorState::InitiationSendConfirm {
                        requested_protocol: connection_request.protocol,
                    },
                )
            }

            AcceptorState::InitiationSendConfirm { requested_protocol } => {
                let protocols = requested_protocol & self.security;
                let protocol = if protocols.intersects(SecurityProtocol::HYBRID_EX) {
                    SecurityProtocol::HYBRID_EX
                } else if protocols.intersects(SecurityProtocol::HYBRID) {
                    SecurityProtocol::HYBRID
                } else if protocols.intersects(SecurityProtocol::SSL) {
                    SecurityProtocol::SSL
                } else if self.security.is_empty() {
                    SecurityProtocol::empty()
                } else {
                    // No common security protocol. Send RDP_NEG_FAILURE so the client
                    // gets a well-formed response instead of a TCP reset (MS-RDPBCGR 2.2.1.2.2).
                    let failure_code = if self.security.intersects(SecurityProtocol::SSL) {
                        nego::FailureCode::SSL_REQUIRED_BY_SERVER
                    } else if self
                        .security
                        .intersects(SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX)
                    {
                        nego::FailureCode::HYBRID_REQUIRED_BY_SERVER
                    } else {
                        nego::FailureCode::SSL_REQUIRED_BY_SERVER
                    };

                    let failure = nego::ConnectionConfirm::Failure { code: failure_code };

                    debug!(message = ?failure, "Send");

                    ironrdp_core::encode_buf(&X224(failure), output).map_err(ConnectorError::encode)?;

                    return Err(reason_err!(
                        "security protocol mismatch",
                        "server requires {:?} but client only offered {:?}",
                        self.security,
                        requested_protocol,
                    ));
                };
                let connection_confirm = nego::ConnectionConfirm::Response {
                    flags: nego::ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED,
                    protocol,
                };

                debug!(message = ?connection_confirm, "Send");

                let written =
                    ironrdp_core::encode_buf(&X224(connection_confirm), output).map_err(ConnectorError::encode)?;

                (
                    Written::from_size(written)?,
                    AcceptorState::SecurityUpgrade {
                        requested_protocol,
                        protocol,
                    },
                )
            }

            AcceptorState::SecurityUpgrade {
                requested_protocol,
                protocol,
            } => {
                debug!(?requested_protocol);
                let next_state = if protocol.intersects(SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX) {
                    AcceptorState::Credssp {
                        requested_protocol,
                        protocol,
                    }
                } else {
                    AcceptorState::BasicSettingsWaitInitial {
                        requested_protocol,
                        protocol,
                    }
                };
                (Written::Nothing, next_state)
            }

            AcceptorState::Credssp {
                requested_protocol,
                protocol,
            } => (
                Written::Nothing,
                AcceptorState::BasicSettingsWaitInitial {
                    requested_protocol,
                    protocol,
                },
            ),

            AcceptorState::BasicSettingsWaitInitial {
                requested_protocol,
                protocol,
            } => {
                let x224_payload = decode::<X224<pdu::x224::X224Data<'_>>>(input)
                    .map_err(ConnectorError::decode)
                    .map(|p| p.0)?;
                let settings_initial =
                    decode::<mcs::ConnectInitial>(x224_payload.data.as_ref()).map_err(ConnectorError::decode)?;

                debug!(message = ?settings_initial, "Received");

                let gcc_blocks = settings_initial.conference_create_request.into_gcc_blocks();
                let early_capability = gcc_blocks.core.optional_data.early_capability_flags;
                let client_wants_message_channel = gcc_blocks.message_channel.is_some();
                self.keyboard_layout = gcc_blocks.core.keyboard_layout;
                self.monitors = gcc_blocks.monitor.map(|data| data.monitors).unwrap_or_default();

                // Adopt the client's requested desktop size (from its Client
                // Core Data) before Demand Active is sent, so the session is
                // negotiated at that size without a Deactivation-Reactivation
                // resize. See `set_honor_client_desktop_size`.
                if self.honor_client_desktop_size {
                    if let Some(client_size) =
                        validate_desktop_size(gcc_blocks.core.desktop_width, gcc_blocks.core.desktop_height)
                    {
                        if client_size != self.desktop_size {
                            debug!(
                                requested = ?client_size,
                                previous = ?self.desktop_size,
                                "Honoring client-requested desktop size"
                            );
                            self.desktop_size = client_size;
                            set_bitmap_desktop_size(&mut self.server_capabilities, client_size);
                        }
                    } else {
                        debug!(
                            width = gcc_blocks.core.desktop_width,
                            height = gcc_blocks.core.desktop_height,
                            "Client requested an out-of-range desktop size; keeping the server-provided size"
                        );
                    }
                }

                let joined: Vec<_> = gcc_blocks
                    .network
                    .map(|network| {
                        network
                            .channels
                            .into_iter()
                            .map(|c| {
                                self.static_channels
                                    .get_by_channel_name(&c.name)
                                    .map(|(type_id, _)| (type_id, c))
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                #[expect(clippy::arithmetic_side_effects)] // IO channel ID is not big enough for overflowing.
                let channels: Vec<_> = joined
                    .into_iter()
                    .enumerate()
                    .map(|(i, channel)| {
                        let channel_id = u16::try_from(i).expect("always in the range") + self.io_channel_id + 1;
                        if let Some((type_id, c)) = channel {
                            self.static_channels.attach_channel_id(type_id, channel_id);
                            (channel_id, Some(c))
                        } else {
                            (channel_id, None)
                        }
                    })
                    .collect();

                if client_wants_message_channel {
                    // Allocate the message channel ID after the I/O channel and
                    // any static virtual channels. It is advertised in Server
                    // Message Channel Data and joined alongside the others.
                    #[expect(clippy::arithmetic_side_effects)] // IO channel ID is not big enough for overflowing.
                    let channel_id =
                        u16::try_from(channels.len()).expect("always in the range") + self.io_channel_id + 1;
                    self.message_channel_id = Some(channel_id);
                }

                (
                    Written::Nothing,
                    AcceptorState::BasicSettingsSendResponse {
                        requested_protocol,
                        protocol,
                        early_capability,
                        channels,
                    },
                )
            }

            AcceptorState::BasicSettingsSendResponse {
                requested_protocol,
                protocol,
                early_capability,
                channels,
            } => {
                let channel_ids: Vec<u16> = channels.iter().map(|&(i, _)| i).collect();

                let skip_channel_join = early_capability
                    .is_some_and(|client| client.contains(gcc::ClientEarlyCapabilityFlags::SUPPORT_SKIP_CHANNELJOIN));

                let server_blocks = create_gcc_blocks(
                    self.io_channel_id,
                    channel_ids.clone(),
                    requested_protocol,
                    skip_channel_join,
                    self.message_channel_id,
                );

                let settings_response = mcs::ConnectResponse {
                    conference_create_response: gcc::ConferenceCreateResponse::new(self.user_channel_id, server_blocks)
                        .map_err(ConnectorError::decode)?,
                    called_connect_id: 1,
                    domain_parameters: mcs::DomainParameters::target(),
                };

                debug!(message = ?settings_response, "Send");

                let written = encode_x224_packet(&settings_response, output)?;
                let channels = channels.into_iter().filter_map(|(i, c)| c.map(|c| (i, c))).collect();

                (
                    Written::from_size(written)?,
                    AcceptorState::ChannelConnection {
                        protocol,
                        early_capability,
                        channels,
                        connection: if skip_channel_join {
                            ChannelConnectionSequence::skip_channel_join(self.user_channel_id)
                        } else {
                            let mut join_channel_ids = channel_ids;
                            join_channel_ids.extend(self.message_channel_id);
                            ChannelConnectionSequence::new(self.user_channel_id, self.io_channel_id, join_channel_ids)
                        },
                    },
                )
            }

            AcceptorState::ChannelConnection {
                protocol,
                early_capability,
                channels,
                mut connection,
            } => {
                let written = connection.step(input, output)?;
                let state = if connection.is_done() {
                    AcceptorState::RdpSecurityCommencement {
                        protocol,
                        early_capability,
                        channels,
                    }
                } else {
                    AcceptorState::ChannelConnection {
                        protocol,
                        early_capability,
                        channels,
                        connection,
                    }
                };

                (written, state)
            }

            AcceptorState::RdpSecurityCommencement {
                protocol,
                early_capability,
                channels,
                ..
            } => (
                Written::Nothing,
                AcceptorState::SecureSettingsExchange {
                    protocol,
                    early_capability,
                    channels,
                },
            ),

            AcceptorState::SecureSettingsExchange {
                protocol,
                early_capability,
                channels,
            } => {
                let data: X224<mcs::SendDataRequest<'_>> = decode(input).map_err(ConnectorError::decode)?;
                let data = data.0;
                let client_info: rdp::ClientInfoPdu =
                    decode(data.user_data.as_ref()).map_err(ConnectorError::decode)?;

                debug!(message = ?client_info, "Received");

                if !protocol.intersects(SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX) {
                    let creds = client_info.client_info.credentials;

                    if let Some(expected) = &self.creds {
                        if expected != &creds {
                            // FIXME: How authorization should be denied with standard RDP security?
                            // Since standard RDP security is not a priority, we just send a ServerDeniedConnection ServerSetErrorInfo PDU.
                            let info = ServerSetErrorInfoPdu(ErrorInfo::ProtocolIndependentCode(
                                ProtocolIndependentCode::ServerDeniedConnection,
                            ));

                            debug!(message = ?info, "Send");

                            util::encode_send_data_indication(self.user_channel_id, self.io_channel_id, &info, output)?;

                            return Err(ConnectorError::general("invalid credentials"));
                        }
                    }

                    // Store credentials for later retrieval via AcceptorResult.
                    self.received_credentials = Some(creds);
                }

                (
                    Written::Nothing,
                    AcceptorState::LicensingExchange {
                        early_capability,
                        channels,
                    },
                )
            }

            AcceptorState::LicensingExchange {
                early_capability,
                channels,
            } => {
                let license: LicensePdu = LicensingErrorMessage::new_valid_client()
                    .map_err(ConnectorError::encode)?
                    .into();

                debug!(message = ?license, "Send");

                let written =
                    util::encode_send_data_indication(self.user_channel_id, self.io_channel_id, &license, output)?;

                self.saved_for_reactivation = AcceptorState::CapabilitiesSendServer {
                    early_capability,
                    channels: channels.clone(),
                };

                (
                    Written::from_size(written)?,
                    AcceptorState::CapabilitiesSendServer {
                        early_capability,
                        channels,
                    },
                )
            }

            AcceptorState::CapabilitiesSendServer {
                early_capability,
                channels,
            } => {
                let demand_active = rdp::headers::ShareControlHeader {
                    share_id: 0,
                    pdu_source: self.io_channel_id,
                    share_control_pdu: ShareControlPdu::ServerDemandActive(rdp::capability_sets::ServerDemandActive {
                        pdu: rdp::capability_sets::DemandActive {
                            source_descriptor: "".into(),
                            capability_sets: self.server_capabilities.clone(),
                        },
                    }),
                };

                debug!(message = ?demand_active, "Send");

                let written = util::encode_send_data_indication(
                    self.user_channel_id,
                    self.io_channel_id,
                    &demand_active,
                    output,
                )?;

                let layout_flag = gcc::ClientEarlyCapabilityFlags::SUPPORT_MONITOR_LAYOUT_PDU;
                let next_state = if early_capability.is_some_and(|c| c.contains(layout_flag)) {
                    AcceptorState::MonitorLayoutSend { channels }
                } else {
                    AcceptorState::CapabilitiesWaitConfirm { channels }
                };

                (Written::from_size(written)?, next_state)
            }

            AcceptorState::MonitorLayoutSend { channels } => {
                let monitors = if monitors_fit(&self.server_monitors, self.desktop_size) {
                    self.server_monitors.clone()
                } else {
                    vec![gcc::Monitor {
                        left: 0,
                        top: 0,
                        right: i32::from(self.desktop_size.width),
                        bottom: i32::from(self.desktop_size.height),
                        flags: gcc::MonitorFlags::PRIMARY,
                    }]
                };
                let monitor_layout =
                    rdp::headers::ShareDataPdu::MonitorLayout(rdp::finalization_messages::MonitorLayoutPdu { monitors });

                debug!(message = ?monitor_layout, "Send");

                let share_data = wrap_share_data(monitor_layout, self.io_channel_id);

                let written =
                    util::encode_send_data_indication(self.user_channel_id, self.io_channel_id, &share_data, output)?;

                (
                    Written::from_size(written)?,
                    AcceptorState::CapabilitiesWaitConfirm { channels },
                )
            }

            AcceptorState::CapabilitiesWaitConfirm { ref channels } => {
                let message = decode::<X224<mcs::McsMessage<'_>>>(input)
                    .map_err(ConnectorError::decode)
                    .map(|p| p.0);
                let message = match message {
                    Ok(msg) => msg,
                    Err(e) => {
                        if self.reactivation {
                            debug!("Dropping unexpected PDU during reactivation");
                            self.state = prev_state;
                            return Ok(Written::Nothing);
                        } else {
                            return Err(e);
                        }
                    }
                };
                match message {
                    // EveryDesk (Q12): na reativação o cliente segue usando os canais virtuais (área de
                    // transferência, som); o dado vai ao backlog que o servidor processa depois da
                    // sequência. O publicado o descartava.
                    mcs::McsMessage::SendDataRequest(data) if data.channel_id != self.io_channel_id => {
                        self.channel_backlog.push(input)?;

                        (Written::Nothing, prev_state)
                    }

                    mcs::McsMessage::SendDataRequest(data) => {
                        let capabilities_confirm = decode::<rdp::headers::ShareControlHeader>(data.user_data.as_ref())
                            .map_err(ConnectorError::decode);
                        let capabilities_confirm = match capabilities_confirm {
                            Ok(capabilities_confirm) => capabilities_confirm,
                            Err(e) => {
                                if self.reactivation {
                                    debug!("Dropping unexpected PDU during reactivation");
                                    self.state = prev_state;
                                    return Ok(Written::Nothing);
                                } else {
                                    return Err(e);
                                }
                            }
                        };

                        debug!(message = ?capabilities_confirm, "Received");

                        let confirm = match capabilities_confirm.share_control_pdu {
                            ShareControlPdu::ClientConfirmActive(confirm) => confirm,
                            // EveryDesk (T-269): o que o cliente mandou antes de saber da reativação, como a pausa da
                            // imagem, vai ao mesmo backlog. O publicado encerrava a conexão, e o pedido de saída
                            // ainda a encerra.
                            ShareControlPdu::Data(data)
                                if self.reactivation
                                    && !matches!(data.share_data_pdu, rdp::headers::ShareDataPdu::ShutdownRequest) =>
                            {
                                self.channel_backlog.push(input)?;
                                self.state = prev_state;
                                return Ok(Written::Nothing);
                            }
                            _ => return Err(ConnectorError::general("expected client confirm active")),
                        };

                        (
                            Written::Nothing,
                            AcceptorState::ConnectionFinalization {
                                channels: channels.clone(),
                                finalization: FinalizationSequence::new(
                                    self.user_channel_id,
                                    self.io_channel_id,
                                    mem::take(&mut self.channel_backlog),
                                ),
                                client_capabilities: confirm.pdu.capability_sets,
                            },
                        )
                    }

                    mcs::McsMessage::DisconnectProviderUltimatum(ultimatum) => {
                        return Err(reason_err!("received disconnect ultimatum", "{:?}", ultimatum.reason));
                    }

                    _ => {
                        // EveryDesk (auditoria, 07/12/2026): só o nome. A mensagem inteira levava ao log, a cada
                        // PDU, de 3 a 5 vezes o que o cliente mandou, antes do PAM.
                        warn!(name = mcs::McsPdu::name(&message), "Unexpected MCS message received");

                        (Written::Nothing, prev_state)
                    }
                }
            }

            AcceptorState::ConnectionFinalization {
                mut finalization,
                channels,
                client_capabilities,
            } => {
                let written = finalization.step(input, output)?;

                let state = if finalization.is_done() {
                    // EveryDesk (Q12): na ordem em que chegaram, o que veio antes do Confirm Active primeiro.
                    AcceptorState::Accepted {
                        channels,
                        client_capabilities,
                        input_events: finalization.into_input_events(),
                    }
                } else {
                    AcceptorState::ConnectionFinalization {
                        finalization,
                        channels,
                        client_capabilities,
                    }
                };

                (written, state)
            }

            _ => unreachable!(),
        };

        self.state = next_state;
        Ok(written)
    }
}

fn create_gcc_blocks(
    io_channel: u16,
    channel_ids: Vec<u16>,
    requested: SecurityProtocol,
    skip_channel_join: bool,
    message_channel_id: Option<u16>,
) -> gcc::ServerGccBlocks {
    gcc::ServerGccBlocks {
        core: gcc::ServerCoreData {
            version: gcc::RdpVersion::V5_PLUS,
            optional_data: gcc::ServerCoreOptionalData {
                client_requested_protocols: Some(requested),
                early_capability_flags: skip_channel_join
                    .then_some(gcc::ServerEarlyCapabilityFlags::SKIP_CHANNELJOIN_SUPPORTED),
            },
        },
        security: gcc::ServerSecurityData::no_security(),
        network: gcc::ServerNetworkData {
            channel_ids,
            io_channel,
        },
        message_channel: message_channel_id.map(|id| gcc::ServerMessageChannelData {
            mcs_message_channel_id: id,
        }),
        multi_transport_channel: None,
    }
}

// EveryDesk (Q12)
#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::sync::{Arc, Mutex};

    use ironrdp_core::encode_vec;
    use pdu::gcc::{
        ClientCoreData, ClientCoreOptionalData, ClientEarlyCapabilityFlags, ClientGccBlocks, ClientSecurityData,
        ColorDepth, ConnectionType, HighColorDepth, KeyboardType, RdpVersion, SecureAccessSequence,
        SupportedColorDepths,
    };
    use pdu::rdp::capability_sets::{ClientConfirmActive, DemandActive};
    use pdu::rdp::finalization_messages::{ControlAction, ControlPdu, FontPdu, SynchronizePdu};
    use pdu::rdp::headers::{ShareControlHeader, ShareDataPdu};
    use pdu::rdp::suppress_output::SuppressOutputPdu;

    use super::*;

    const CLIPRDR_CHANNEL_ID: u16 = IO_CHANNEL_ID + 1;

    fn from_client(channel_id: u16, user_data: Vec<u8>) -> Vec<u8> {
        let request = mcs::SendDataRequest {
            initiator_id: USER_CHANNEL_ID,
            channel_id,
            user_data: Cow::Owned(user_data),
        };
        encode_vec(&X224(request)).expect("SendDataRequest")
    }

    fn share_data(pdu: ShareDataPdu) -> Vec<u8> {
        let header = wrap_share_data(pdu, USER_CHANNEL_ID);
        from_client(IO_CHANNEL_ID, encode_vec(&header).expect("Share Data"))
    }

    fn control(action: ControlAction) -> Vec<u8> {
        share_data(ShareDataPdu::Control(ControlPdu {
            action,
            grant_id: 0,
            control_id: 0,
        }))
    }

    fn confirm_active() -> Vec<u8> {
        let confirm = ShareControlHeader {
            share_control_pdu: ShareControlPdu::ClientConfirmActive(ClientConfirmActive {
                originator_id: 0x03EA,
                pdu: DemandActive {
                    source_descriptor: "MSTSC".to_owned(),
                    capability_sets: Vec::new(),
                },
            }),
            pdu_source: USER_CHANNEL_ID,
            share_id: 0,
        };
        from_client(IO_CHANNEL_ID, encode_vec(&confirm).expect("Confirm Active"))
    }

    fn waiting_confirm(reactivation: bool) -> Acceptor {
        let size = DesktopSize {
            width: 1024,
            height: 768,
        };
        let mut acceptor = Acceptor::new(SecurityProtocol::HYBRID, size, Vec::new(), None);
        acceptor.reactivation = reactivation;
        acceptor.state = AcceptorState::CapabilitiesWaitConfirm { channels: Vec::new() };
        acceptor
    }

    fn feed(acceptor: &mut Acceptor, inputs: &[Vec<u8>]) {
        let mut output = WriteBuf::new();
        for input in inputs {
            acceptor.step(input, &mut output).expect("PDU do cliente");
            while acceptor.next_pdu_hint().is_none() && !acceptor.state.is_terminal() {
                acceptor.step(&[], &mut output).expect("resposta do servidor");
            }
        }
    }

    fn client_finalization() -> [Vec<u8>; 4] {
        [
            share_data(ShareDataPdu::Synchronize(SynchronizePdu {
                target_user_id: USER_CHANNEL_ID,
            })),
            control(ControlAction::Cooperate),
            control(ControlAction::RequestControl),
            share_data(ShareDataPdu::FontList(FontPdu::default())),
        ]
    }

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<String>>);

    struct Fields<'a>(&'a mut String);

    impl tracing::field::Visit for Fields<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn core::fmt::Debug) {
            self.0.push_str(&format!("{}={value:?} ", field.name()));
        }
    }

    impl tracing::Subscriber for Log {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            event.record(&mut Fields(&mut self.0.lock().expect("log")));
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// Na reativação o cliente segue usando os canais virtuais: o que chega no meio da sequência sai no
    /// backlog, na ordem, e a sequência não perde o passo.
    #[test]
    fn channel_data_during_reactivation_goes_to_the_backlog() {
        let mut acceptor = waiting_confirm(true);
        let before_confirm = from_client(CLIPRDR_CHANNEL_ID, b"antes do Confirm Active".to_vec());
        let during_finalization = from_client(CLIPRDR_CHANNEL_ID, b"no meio da finalizacao".to_vec());
        let inputs = [
            before_confirm.clone(),
            confirm_active(),
            during_finalization.clone(),
            share_data(ShareDataPdu::Synchronize(SynchronizePdu {
                target_user_id: USER_CHANNEL_ID,
            })),
            control(ControlAction::Cooperate),
            control(ControlAction::RequestControl),
            share_data(ShareDataPdu::FontList(FontPdu::default())),
        ];
        feed(&mut acceptor, &inputs);

        let result = acceptor.get_result().expect("sequência concluída");
        assert_eq!(result.input_events, [before_confirm, during_finalization]);
    }

    /// EveryDesk (T-269): o que o cliente mandou antes de saber da reativação (aqui, a pausa da imagem do app que
    /// saiu da tela) vale depois dela. O pedido de saída ainda encerra a conexão, e na ativação inicial nada disso
    /// é esperado.
    #[test]
    fn share_data_sent_before_the_reactivation_goes_to_the_backlog() {
        let paused = share_data(ShareDataPdu::SuppressOutput(SuppressOutputPdu { desktop_rect: None }));
        let mut acceptor = waiting_confirm(true);
        feed(&mut acceptor, &[paused.clone(), confirm_active()]);
        feed(&mut acceptor, &client_finalization());
        let result = acceptor.get_result().expect("sequência concluída");
        assert_eq!(result.input_events, [paused.clone()]);

        let leaving = share_data(ShareDataPdu::ShutdownRequest);
        assert!(waiting_confirm(true).step(&leaving, &mut WriteBuf::new()).is_err());
        assert!(waiting_confirm(false).step(&paused, &mut WriteBuf::new()).is_err());
    }

    /// EveryDesk (auditoria, 07/12/2026): a espera do Confirm Active e a finalização dividem um teto. Até ele,
    /// a reativação termina com o backlog inteiro, na ordem de chegada; um PDU além encerra a sequência.
    #[test]
    fn backlog_before_and_during_finalization_share_one_cap() {
        let pdus: Vec<_> = (0..Backlog::MAX_PDUS)
            .map(|i| from_client(CLIPRDR_CHANNEL_ID, i.to_le_bytes().to_vec()))
            .collect();
        let (before_confirm, during_finalization) = pdus.split_at(Backlog::MAX_PDUS / 2);
        let up_to_the_cap = [before_confirm, &[confirm_active()], during_finalization].concat();

        let mut acceptor = waiting_confirm(true);
        feed(&mut acceptor, &up_to_the_cap);
        feed(&mut acceptor, &client_finalization());
        let result = acceptor.get_result().expect("chegou ao Accepted");
        assert_eq!(result.input_events, pdus);

        let mut acceptor = waiting_confirm(true);
        feed(&mut acceptor, &up_to_the_cap);
        let one_more = from_client(CLIPRDR_CHANNEL_ID, Vec::new());
        assert!(acceptor.step(&one_more, &mut WriteBuf::new()).is_err());
    }

    /// EveryDesk (auditoria, 07/12/2026): antes do PAM, quem não manda o Confirm Active não junta mais que o
    /// teto de PDUs nem o de bytes.
    #[test]
    fn channel_data_past_the_cap_ends_the_wait_for_the_confirm_active() {
        let short = from_client(CLIPRDR_CHANNEL_ID, Vec::new());
        let large = from_client(CLIPRDR_CHANNEL_ID, vec![0; 16 * 1024]);
        let large_fit = Backlog::MAX_BYTES / (large.len() + Backlog::ENTRY_OVERHEAD);
        assert!(large_fit < Backlog::MAX_PDUS, "o teto de bytes vem antes");

        for (pdu, fit) in [(short, Backlog::MAX_PDUS), (large, large_fit)] {
            let mut acceptor = waiting_confirm(false);
            feed(&mut acceptor, &vec![pdu.clone(); fit]);
            let past_the_cap = acceptor.step(&pdu, &mut WriteBuf::new());
            assert!(past_the_cap.is_err(), "{fit} PDUs de {} bytes", pdu.len());
        }
    }

    /// EveryDesk (auditoria, 07/12/2026): na espera do Font List, todo PDU que não é ele vai ao backlog, e o
    /// fast-path de 2 bytes era o jeito mais barato de encher a memória antes do PAM.
    #[test]
    fn short_pdus_past_the_cap_end_the_wait_for_the_font_list() {
        let mut acceptor = waiting_confirm(false);
        feed(&mut acceptor, &[confirm_active()]);
        feed(&mut acceptor, &client_finalization()[..3]);

        let short = vec![0x00, 0x02];
        feed(&mut acceptor, &vec![short.clone(); Backlog::MAX_PDUS]);
        assert!(acceptor.step(&short, &mut WriteBuf::new()).is_err());
    }

    /// EveryDesk (auditoria, 07/12/2026): a mensagem MCS fora de hora vai ao log só pelo nome, sem o dado que o
    /// cliente escolhe.
    #[test]
    fn unexpected_mcs_message_is_logged_by_name_only() {
        let indication = mcs::SendDataIndication {
            initiator_id: USER_CHANNEL_ID,
            channel_id: CLIPRDR_CHANNEL_ID,
            user_data: Cow::Owned(vec![0xff; 16 * 1024]),
        };
        let pdu = encode_vec(&X224(indication)).expect("SendDataIndication");
        let log = Log::default();
        let mut acceptor = waiting_confirm(false);
        tracing::subscriber::with_default(log.clone(), || feed(&mut acceptor, &[pdu]));

        let log = log.0.lock().expect("log");
        assert!(log.contains("SendDataIndication") && log.len() < 200, "{log}");
    }

    /// EveryDesk (T-195): na espera do Font List, o PDU sem tamanho (fast-path ou TPKT) casava com a dica,
    /// saía vazio sem consumir nada e era guardado como entrada, de novo e de novo, até acabar a memória.
    #[test]
    fn pdu_without_length_ends_the_wait_for_the_font_list() {
        let mut acceptor = waiting_confirm(false);
        let inputs = [
            confirm_active(),
            share_data(ShareDataPdu::Synchronize(SynchronizePdu {
                target_user_id: USER_CHANNEL_ID,
            })),
            control(ControlAction::Cooperate),
            control(ControlAction::RequestControl),
        ];
        feed(&mut acceptor, &inputs);

        let hint = acceptor.next_pdu_hint().expect("esperando o Font List");
        let font_list = share_data(ShareDataPdu::FontList(FontPdu::default()));
        assert_eq!(hint.find_size(&font_list).expect("Font List"), Some((true, font_list.len())));
        assert_eq!(hint.find_size(&[0x00, 0x02]).expect("fast-path com tamanho"), Some((true, 2)));
        for empty in [&[0x00, 0x00][..], &[0x00, 0x80, 0x00], &[0x03, 0x00, 0x00, 0x00]] {
            assert!(hint.find_size(empty).is_err(), "{empty:02x?}");
        }
    }

    /// EveryDesk (T-195): o Connect Initial cortado em qualquer ponto não derruba o servidor. Cortado logo
    /// depois do nome da conferência, o padding levava o cursor além do fim (correção na cópia do
    /// ironrdp-pdu).
    #[test]
    fn connect_initial_cut_anywhere_does_not_panic() {
        let blocks = ClientGccBlocks {
            core: ClientCoreData {
                version: RdpVersion::V5_PLUS,
                desktop_width: 1280,
                desktop_height: 720,
                color_depth: ColorDepth::Bpp8,
                sec_access_sequence: SecureAccessSequence::Del,
                keyboard_layout: 0x0416,
                client_build: 0,
                client_name: "cliente".to_owned(),
                keyboard_type: KeyboardType::IbmEnhanced,
                keyboard_subtype: 0,
                keyboard_functional_keys_count: 12,
                ime_file_name: String::new(),
                optional_data: ClientCoreOptionalData::default(),
            },
            security: ClientSecurityData::no_security(),
            network: None,
            cluster: None,
            monitor: None,
            message_channel: None,
            multi_transport_channel: None,
            monitor_extended: None,
        };
        let request = mcs::ConnectInitial::with_gcc_blocks(blocks).expect("blocos");
        let bytes = encode_vec(&request).expect("Connect Initial");
        decode::<mcs::ConnectInitial>(&bytes).expect("Connect Initial");
        for len in 0..bytes.len() {
            let _ = decode::<mcs::ConnectInitial>(&bytes[..len]);
        }
    }

    /// EveryDesk (T-195): o cliente escolhe onde o Client Core Data acaba. Os campos opcionais que vêm aos
    /// pares (largura e altura física, escala da área de trabalho e do dispositivo) eram lidos sem conferir
    /// o tamanho, e o servidor entrava em pânico com o bloco cortado no meio do par. A correção fica na
    /// cópia do ironrdp-pdu, que não roda os próprios testes fora do workspace dele.
    #[test]
    fn client_core_data_cut_in_a_pair_is_an_error() {
        let full = ClientCoreOptionalData {
            post_beta2_color_depth: Some(ColorDepth::Bpp8),
            client_product_id: Some(1),
            serial_number: Some(0),
            high_color_depth: Some(HighColorDepth::Bpp24),
            supported_color_depths: Some(SupportedColorDepths::all()),
            early_capability_flags: Some(ClientEarlyCapabilityFlags::empty()),
            dig_product_id: Some(String::new()),
            connection_type: Some(ConnectionType::Lan),
            server_selected_protocol: Some(SecurityProtocol::HYBRID),
            desktop_physical_width: Some(300),
            desktop_physical_height: Some(200),
            desktop_orientation: Some(0),
            desktop_scale_factor: Some(100),
            device_scale_factor: Some(100),
        };
        let bytes = encode_vec(&full).expect("bloco completo");
        assert_eq!(decode::<ClientCoreOptionalData>(&bytes).expect("bloco completo"), full);

        // A largura ou a escala da área de trabalho lida, e o segundo do par faltando ou pela metade.
        let pairs = [bytes.len() - 14..bytes.len() - 10, bytes.len() - 4..bytes.len()];
        for len in 0..bytes.len() {
            let decoded = decode::<ClientCoreOptionalData>(&bytes[..len]);
            if pairs.iter().any(|cut| cut.contains(&len)) {
                assert!(decoded.is_err(), "cortado no par em {len}: {decoded:?}");
            }
        }
    }

    /// EveryDesk (T-246): só o arranjo que cabe no desktop anunciado vai no Monitor Layout PDU.
    #[test]
    fn server_monitors_must_fit_the_desktop() {
        let size = DesktopSize { width: 3200, height: 1080 };
        let monitor =
            |left, right, bottom| gcc::Monitor { left, top: 0, right, bottom, flags: gcc::MonitorFlags::empty() };
        assert!(monitors_fit(&[monitor(0, 1919, 1079), monitor(1920, 3199, 1079)], size));
        assert!(!monitors_fit(&[monitor(0, 1919, 1079), monitor(1920, 3200, 1079)], size), "um pixel além da largura");
        assert!(!monitors_fit(&[monitor(0, 1919, 1080)], size), "um pixel além da altura");
        assert!(!monitors_fit(&[monitor(10, 5, 1079)], size), "monitor invertido");
        assert!(!monitors_fit(&[], size));
    }
}
