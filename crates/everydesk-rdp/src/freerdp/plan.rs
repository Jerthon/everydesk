//! Tradução pura do pedido de conexão para settings do FreeRDP, testável sem rede. Segredos
//! ficam numa lista separada para serem aplicados por último e nunca aparecerem em `Debug`.

use std::fmt;

use everydesk_core::profile::{CodecPreference, GatewayTransport, UdpPreference};
use freerdp_sys as sys;
use zeroize::Zeroizing;

use crate::{ConnectError, ConnectRequest, MonitorLayout};

/// Recursos do FreeRDP instalado, lidos uma vez em tempo de execução.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct BuildFeatures {
    /// Há decodificador H.264 utilizável (OpenH264 ou FFmpeg).
    pub h264: bool,
    /// O FFmpeg do build tem aceleração por hardware (VA-API etc.).
    pub hw_decode: bool,
    /// O build tem o túnel UDP (MS-RDPEUDP); sem ele o FreeRDP recusa UDP e segue em TCP.
    pub udp: bool,
}

impl BuildFeatures {
    /// Interpreta o texto de `freerdp_get_build_config()` (opções do CMake).
    pub fn from_build_config(config: &str, h264_probe: bool) -> Self {
        let on = |key: &str| {
            config.split_whitespace().any(|token| {
                token
                    .trim_start_matches("-D")
                    .strip_prefix(key)
                    .and_then(|rest| rest.strip_prefix('='))
                    .is_some_and(|value| matches!(value, "ON" | "TRUE" | "1"))
            })
        };
        Self {
            h264: h264_probe,
            hw_decode: h264_probe && on("WITH_FFMPEG_HWACCEL"),
            udp: on("WITH_RDPEUDP"),
        }
    }
}

pub(super) struct Plan {
    pub bools: Vec<(sys::FreeRDP_Settings_Keys_Bool, bool)>,
    pub u32s: Vec<(sys::FreeRDP_Settings_Keys_UInt32, u32)>,
    pub strings: Vec<(sys::FreeRDP_Settings_Keys_String, String)>,
    pub secrets: Vec<(sys::FreeRDP_Settings_Keys_String, Zeroizing<String>)>,
    pub static_channels: Vec<Vec<String>>,
    pub dynamic_channels: Vec<Vec<String>>,
    pub devices: Vec<Vec<String>>,
    pub monitors: Vec<sys::rdpMonitor>,
}

impl fmt::Debug for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plan")
            .field("bools", &self.bools.len())
            .field("u32s", &self.u32s.len())
            .field("strings", &self.strings.len())
            .field("secrets", &"<redigidos>")
            .field("monitors", &self.monitors.len())
            .finish_non_exhaustive()
    }
}

impl Plan {
    fn new() -> Self {
        Self {
            bools: Vec::new(),
            u32s: Vec::new(),
            strings: Vec::new(),
            secrets: Vec::new(),
            static_channels: Vec::new(),
            dynamic_channels: Vec::new(),
            devices: Vec::new(),
            monitors: Vec::new(),
        }
    }

    fn flag(&mut self, key: sys::FreeRDP_Settings_Keys_Bool, value: bool) {
        self.bools.push((key, value));
    }

    fn number(&mut self, key: sys::FreeRDP_Settings_Keys_UInt32, value: u32) {
        self.u32s.push((key, value));
    }

    fn text(&mut self, key: sys::FreeRDP_Settings_Keys_String, value: &str) {
        self.strings.push((key, value.to_owned()));
    }

    fn secret(&mut self, key: sys::FreeRDP_Settings_Keys_String, value: &Zeroizing<String>) {
        self.secrets.push((key, value.clone()));
    }

    #[cfg(test)]
    pub fn bool(&self, key: sys::FreeRDP_Settings_Keys_Bool) -> Option<bool> {
        self.bools
            .iter()
            .rev()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
    }

    #[cfg(test)]
    pub fn u32(&self, key: sys::FreeRDP_Settings_Keys_UInt32) -> Option<u32> {
        self.u32s
            .iter()
            .rev()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
    }

    #[cfg(test)]
    pub fn string(&self, key: sys::FreeRDP_Settings_Keys_String) -> Option<&str> {
        self.strings
            .iter()
            .rev()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.as_str())
    }
}

pub(super) fn bare_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

pub(super) fn build(req: &ConnectRequest, features: BuildFeatures) -> Result<Plan, ConnectError> {
    let host = bare_host(req.host.trim());
    if host.is_empty() {
        return Err(ConnectError::Resolve("host vazio".to_owned()));
    }
    let mut plan = Plan::new();
    security(&mut plan, req.allow_tls_login);
    identity(&mut plan, req, host)?;
    display(&mut plan, req);
    graphics(&mut plan, req, features);
    channels(&mut plan, req);
    network(&mut plan, req, features);
    Ok(plan)
}

/// NLA obrigatório e nada de cair para TLS/RDP sem NLA (SEC-11, ED-PROTO-002), salvo o perfil de login
/// pela senha da conta: aí o TLS também vale, com a credencial no Client Info (autologon), que só sai
/// depois do certificado aprovado. RDP Security legado nunca. A confiança no certificado é sempre decidida
/// pelo núcleo do cliente, nunca pelo armazenamento do FreeRDP.
fn security(plan: &mut Plan, allow_tls_login: bool) {
    plan.flag(sys::FreeRDP_NlaSecurity, true);
    plan.flag(sys::FreeRDP_TlsSecurity, allow_tls_login);
    plan.flag(sys::FreeRDP_AutoLogonEnabled, allow_tls_login);
    plan.flag(sys::FreeRDP_RdpSecurity, false);
    plan.flag(sys::FreeRDP_ExtSecurity, false);
    plan.flag(sys::FreeRDP_RdstlsSecurity, false);
    plan.flag(sys::FreeRDP_AadSecurity, false);
    plan.flag(sys::FreeRDP_UseRdpSecurityLayer, false);
    plan.flag(sys::FreeRDP_NegotiateSecurityLayer, true);
    plan.flag(sys::FreeRDP_RemoteCredentialGuard, false);
    plan.flag(sys::FreeRDP_RestrictedAdminModeRequired, false);
    plan.flag(sys::FreeRDP_ExternalCertificateManagement, true);
    plan.flag(sys::FreeRDP_CertificateCallbackPreferPEM, true);
    plan.flag(sys::FreeRDP_IgnoreCertificate, false);
    plan.flag(sys::FreeRDP_AutoAcceptCertificate, false);
    plan.flag(sys::FreeRDP_AutoDenyCertificate, false);
    // A reconexão é do núcleo do cliente, com orçamento e motivo próprios.
    plan.flag(sys::FreeRDP_AutoReconnectionEnabled, false);
}

fn identity(plan: &mut Plan, req: &ConnectRequest, host: &str) -> Result<(), ConnectError> {
    plan.text(sys::FreeRDP_ServerHostname, host);
    plan.number(sys::FreeRDP_ServerPort, u32::from(req.port));
    let (domain, user) = req.credentials.identity.rdp_fields();
    plan.text(sys::FreeRDP_Username, user);
    if let Some(domain) = domain {
        plan.text(sys::FreeRDP_Domain, domain);
    }
    plan.secret(sys::FreeRDP_Password, &req.credentials.password);
    plan.text(sys::FreeRDP_ClientHostname, &req.client_name);
    if let Some(mode) = req.mode {
        plan.text(sys::FreeRDP_ClientProductId, &mode.connection_request());
    }
    let (major, minor) = os_type();
    plan.number(sys::FreeRDP_OsMajorType, major);
    plan.number(sys::FreeRDP_OsMinorType, minor);

    if let Some(gateway) = &req.gateway {
        let gw_host = bare_host(gateway.host.trim());
        if gw_host.is_empty() {
            return Err(ConnectError::Gateway {
                code: everydesk_core::ReasonCode::GatewayRequired,
                detail: "gateway sem host".to_owned(),
            });
        }
        plan.flag(sys::FreeRDP_GatewayEnabled, true);
        plan.text(sys::FreeRDP_GatewayHostname, gw_host);
        plan.number(sys::FreeRDP_GatewayPort, u32::from(gateway.port));
        // Identidade do gateway separada da do host (SEC-12) e sem desvio para a rede
        // local: com gateway configurado, a rota é sempre por ele.
        plan.flag(sys::FreeRDP_GatewayUseSameCredentials, false);
        plan.number(sys::FreeRDP_GatewayUsageMethod, sys::TSC_PROXY_MODE_DIRECT);
        plan.flag(sys::FreeRDP_GatewayBypassLocal, false);
        let (gw_domain, gw_user) = gateway.credentials.identity.rdp_fields();
        plan.text(sys::FreeRDP_GatewayUsername, gw_user);
        if let Some(gw_domain) = gw_domain {
            plan.text(sys::FreeRDP_GatewayDomain, gw_domain);
        }
        plan.secret(sys::FreeRDP_GatewayPassword, &gateway.credentials.password);
        let (http, rpc, websockets) = match gateway.transport {
            GatewayTransport::Auto => (true, true, true),
            GatewayTransport::Http => (true, false, false),
            GatewayTransport::Websocket => (true, false, true),
        };
        plan.flag(sys::FreeRDP_GatewayHttpTransport, http);
        plan.flag(sys::FreeRDP_GatewayRpcTransport, rpc);
        plan.flag(sys::FreeRDP_GatewayHttpUseWebsockets, websockets);
    }
    Ok(())
}

const fn os_type() -> (u32, u32) {
    if cfg!(windows) {
        (sys::OSMAJORTYPE_WINDOWS, sys::OSMINORTYPE_UNSPECIFIED)
    } else if cfg!(target_os = "macos") {
        (sys::OSMAJORTYPE_MACINTOSH, sys::OSMINORTYPE_UNSPECIFIED)
    } else if cfg!(target_os = "ios") {
        (sys::OSMAJORTYPE_IOS, sys::OSMINORTYPE_UNSPECIFIED)
    } else if cfg!(target_os = "android") {
        (sys::OSMAJORTYPE_ANDROID, sys::OSMINORTYPE_UNSPECIFIED)
    } else {
        (sys::OSMAJORTYPE_UNIX, sys::OSMINORTYPE_NATIVE_XSERVER)
    }
}

/// Escalas aceitas pelo MS-RDPBCGR: desktop 100–500%, dispositivo 100/140/180%.
pub(super) fn scale_factors(scale_percent: u16) -> (u32, u32) {
    let desktop = u32::from(scale_percent.clamp(100, 500));
    let device = match scale_percent {
        0..=139 => 100,
        140..=179 => 140,
        _ => 180,
    };
    (desktop, device)
}

fn display(plan: &mut Plan, req: &ConnectRequest) {
    let (desktop_scale, device_scale) = scale_factors(req.desktop.scale_percent);
    plan.number(sys::FreeRDP_DesktopScaleFactor, desktop_scale);
    plan.number(sys::FreeRDP_DeviceScaleFactor, device_scale);
    let width = u32::from(req.desktop.width).clamp(200, 8192) & !1;
    let height = u32::from(req.desktop.height).clamp(200, 8192);
    match req.monitors.as_ref().map(monitor_defs) {
        Some((monitors, bounds)) if monitors.len() > 1 => {
            plan.flag(sys::FreeRDP_UseMultimon, true);
            plan.flag(sys::FreeRDP_HasMonitorAttributes, true);
            plan.number(sys::FreeRDP_DesktopWidth, bounds.0);
            plan.number(sys::FreeRDP_DesktopHeight, bounds.1);
            plan.monitors = monitors;
        }
        _ => {
            plan.flag(sys::FreeRDP_UseMultimon, false);
            plan.number(sys::FreeRDP_DesktopWidth, width);
            plan.number(sys::FreeRDP_DesktopHeight, height);
        }
    }
}

/// O MS-RDPBCGR exige o monitor primário na origem; o resto fica relativo a ele.
pub(super) fn monitor_defs(layout: &MonitorLayout) -> (Vec<sys::rdpMonitor>, (u32, u32)) {
    let Some(primary) = layout.primary() else {
        return (Vec::new(), (0, 0));
    };
    let (dx, dy) = (primary.left, primary.top);
    let mut right = 0i64;
    let mut bottom = 0i64;
    let mut left = 0i64;
    let mut top = 0i64;
    let monitors: Vec<sys::rdpMonitor> = layout
        .monitors
        .iter()
        .enumerate()
        .map(|(index, m)| {
            let x = m.left.saturating_sub(dx);
            let y = m.top.saturating_sub(dy);
            let width = i32::try_from(m.width.clamp(200, 8192)).unwrap_or(8192);
            let height = i32::try_from(m.height.clamp(200, 8192)).unwrap_or(8192);
            left = left.min(i64::from(x));
            top = top.min(i64::from(y));
            right = right.max(i64::from(x) + i64::from(width));
            bottom = bottom.max(i64::from(y) + i64::from(height));
            let (desktop, device) = scale_factors(m.scale_percent);
            sys::rdpMonitor {
                x,
                y,
                width,
                height,
                is_primary: u32::from(std::ptr::eq(m, primary)),
                orig_screen: u32::try_from(index).unwrap_or(0),
                attributes: sys::MONITOR_ATTRIBUTES {
                    physicalWidth: 0,
                    physicalHeight: 0,
                    orientation: 0,
                    desktopScaleFactor: desktop,
                    deviceScaleFactor: device,
                },
            }
        })
        .collect();
    let width = u32::try_from(right - left).unwrap_or(8192).min(32766);
    let height = u32::try_from(bottom - top).unwrap_or(8192).min(32766);
    (monitors, (width, height))
}

/// `ORIENTATION_LANDSCAPE` (settings_types.h); enum que o bindgen não expõe como constante.
const ORIENTATION_LANDSCAPE: u32 = 0;

/// Layout para o `disp` (MS-RDPEDISP 2.2.2.2.1): primário na origem, largura par, 200–8192.
pub(super) fn disp_layout(layout: &MonitorLayout) -> Vec<sys::DISPLAY_CONTROL_MONITOR_LAYOUT> {
    let Some(primary) = layout.primary() else {
        return Vec::new();
    };
    layout
        .monitors
        .iter()
        .map(|m| {
            let (desktop, device) = scale_factors(m.scale_percent);
            sys::DISPLAY_CONTROL_MONITOR_LAYOUT {
                Flags: if std::ptr::eq(m, primary) {
                    sys::DISPLAY_CONTROL_MONITOR_PRIMARY
                } else {
                    0
                },
                Left: m.left.saturating_sub(primary.left),
                Top: m.top.saturating_sub(primary.top),
                Width: m.width.clamp(200, 8192) & !1,
                Height: m.height.clamp(200, 8192),
                PhysicalWidth: 0,
                PhysicalHeight: 0,
                Orientation: ORIENTATION_LANDSCAPE,
                DesktopScaleFactor: desktop,
                DeviceScaleFactor: device,
            }
        })
        .collect()
}

fn graphics(plan: &mut Plan, req: &ConnectRequest, features: BuildFeatures) {
    let gfx = req.channels.rdpgfx;
    plan.flag(sys::FreeRDP_SupportGraphicsPipeline, gfx);
    // O pipeline gráfico só existe em 32 bpp; sem ele, o perfil decide (Economia usa 16).
    let depth = if gfx {
        32
    } else {
        u32::from(req.knobs.color_depth)
    };
    plan.number(sys::FreeRDP_ColorDepth, depth);
    let avc444 = matches!(
        req.knobs.codecs,
        CodecPreference::All | CodecPreference::Avc444First | CodecPreference::Avc420And444
    );
    plan.flag(sys::FreeRDP_GfxH264, gfx && features.h264);
    plan.flag(sys::FreeRDP_GfxAVC444, gfx && features.h264 && avc444);
    plan.flag(sys::FreeRDP_GfxAVC444v2, gfx && features.h264 && avc444);
    plan.flag(sys::FreeRDP_GfxProgressive, gfx);
    plan.flag(sys::FreeRDP_GfxProgressiveV2, gfx);
    plan.flag(sys::FreeRDP_RemoteFxCodec, true);
    plan.flag(sys::FreeRDP_GfxSmallCache, false);
    plan.flag(sys::FreeRDP_GfxThinClient, false);
    // Com SoftwareGdi desligado a GFX pede decodificação por hardware; só vale quando o build
    // tem FFmpeg com aceleração, e o FFmpeg cai para software se o dispositivo recusar.
    plan.flag(sys::FreeRDP_SoftwareGdi, !features.hw_decode);

    if let Some(disable) = req.knobs.disable_wallpaper {
        plan.flag(sys::FreeRDP_DisableWallpaper, disable);
    }
    if let Some(disable) = req.knobs.disable_animations {
        plan.flag(sys::FreeRDP_DisableFullWindowDrag, disable);
        plan.flag(sys::FreeRDP_DisableMenuAnims, disable);
    }
    plan.flag(sys::FreeRDP_AllowFontSmoothing, true);
    plan.flag(sys::FreeRDP_AllowDesktopComposition, true);
}

fn channels(plan: &mut Plan, req: &ConnectRequest) {
    let set = req.channels;
    plan.flag(sys::FreeRDP_SupportDisplayControl, set.disp);
    plan.flag(sys::FreeRDP_DynamicResolutionUpdate, set.disp);
    plan.flag(sys::FreeRDP_AudioPlayback, set.rdpsnd);
    if cfg!(feature = "testing") && set.rdpsnd {
        // Teste nunca toca no alto-falante da máquina. O subsistema `fake` negocia e confirma as ondas
        // sem tocar, e o FreeRDP não acrescenta o padrão a um canal que já tem pelo nome.
        let fake = vec!["rdpsnd".to_owned(), "sys:fake".to_owned()];
        plan.static_channels.push(fake.clone());
        plan.dynamic_channels.push(fake);
    }
    plan.flag(sys::FreeRDP_RemoteConsoleAudio, false);
    plan.flag(sys::FreeRDP_AudioCapture, set.audin);
    if set.audin {
        // Subsistema próprio: embrulha o nativo para o mudo enviar silêncio sem fechar o canal.
        plan.dynamic_channels.push(vec![
            "audin".to_owned(),
            format!("sys:{}", super::audio::SUBSYSTEM),
        ]);
    }
    if set.camera {
        // O FreeRDP do sistema vem sem o `rdpecam`; o provedor de addins entrega o nosso.
        plan.dynamic_channels
            .push(vec![super::camera::PLUGIN.to_owned()]);
    }
    plan.flag(sys::FreeRDP_RedirectClipboard, set.cliprdr);
    let mut mask = 0;
    if set.cliprdr && req.clipboard.client_to_host {
        mask |= sys::CLIPRDR_FLAG_LOCAL_TO_REMOTE;
    }
    if set.cliprdr && req.clipboard.host_to_client {
        mask |= sys::CLIPRDR_FLAG_REMOTE_TO_LOCAL;
    }
    // Arquivos pelo clipboard nunca: transferência só pela pasta de troca auditada (T-501).
    plan.number(sys::FreeRDP_ClipboardFeatureMask, mask);
    plan.flag(sys::FreeRDP_RedirectDrives, false);
    plan.flag(sys::FreeRDP_RedirectHomeDrive, false);
    plan.flag(sys::FreeRDP_RedirectPrinters, false);
    plan.flag(sys::FreeRDP_RedirectSmartCards, false);
    plan.flag(sys::FreeRDP_RedirectSerialPorts, false);
    plan.flag(sys::FreeRDP_RedirectParallelPorts, false);
    if let Some(drive) = &req.drive {
        plan.flag(sys::FreeRDP_DeviceRedirection, true);
        plan.devices.push(vec![
            "drive".to_owned(),
            drive.label.clone(),
            drive.path.to_string_lossy().into_owned(),
        ]);
    }
}

fn network(plan: &mut Plan, req: &ConnectRequest, features: BuildFeatures) {
    plan.number(
        sys::FreeRDP_TcpConnectTimeout,
        u32::try_from(req.connect_timeout.as_millis()).unwrap_or(u32::MAX),
    );
    // O servidor mede RTT e banda; o cliente usa isso no diagnóstico e na qualidade adaptativa.
    plan.flag(sys::FreeRDP_NetworkAutoDetect, true);
    plan.number(sys::FreeRDP_ConnectionType, sys::CONNECTION_TYPE_AUTODETECT);
    plan.flag(sys::FreeRDP_SupportHeartbeatPdu, true);
    // UDP só quando o build tem o túnel; sem ele o pedido do servidor é recusado e tudo segue
    // em TCP, que é o comportamento declarado (T-308).
    plan.flag(sys::FreeRDP_SupportMultitransport, features.udp);
    plan.flag(sys::FreeRDP_SupportMultitransportUdp, features.udp);
    let mut flags = 0;
    if features.udp {
        flags |= sys::TRANSPORT_TYPE_UDP_FECR;
        if req.knobs.udp == UdpPreference::Preferred {
            flags |= sys::TRANSPORT_TYPE_UDP_PREFERRED;
        }
    }
    plan.number(sys::FreeRDP_MultitransportFlags, flags);
}

#[cfg(test)]
mod tests {
    use everydesk_core::Identity;
    use everydesk_core::profile::NetworkProfile;

    use super::*;
    use crate::{
        ClipboardDirections, Credentials, DriveShare, GatewayRequest, Monitor, MonitorLayout,
    };

    const ALL: BuildFeatures = BuildFeatures {
        h264: true,
        hw_decode: false,
        udp: true,
    };

    fn request() -> ConnectRequest {
        let creds = Credentials::new(
            Identity::parse("CORP\\maria").unwrap(),
            Zeroizing::new("segredo-do-host".to_owned()),
        );
        ConnectRequest::new("[fd00::5]", 3390, creds)
    }

    #[test]
    fn account_login_profile_also_accepts_tls_but_never_rdp_security() {
        let mut req = request();
        req.allow_tls_login = true;
        let plan = build(&req, ALL).unwrap();
        assert_eq!(plan.bool(sys::FreeRDP_NlaSecurity), Some(true));
        assert_eq!(plan.bool(sys::FreeRDP_TlsSecurity), Some(true));
        assert_eq!(plan.bool(sys::FreeRDP_AutoLogonEnabled), Some(true));
        assert_eq!(plan.bool(sys::FreeRDP_RdpSecurity), Some(false));
        assert_eq!(
            plan.bool(sys::FreeRDP_ExternalCertificateManagement),
            Some(true)
        );
    }

    #[test]
    fn nla_only_and_certificate_decided_outside_freerdp() {
        let plan = build(&request(), ALL).unwrap();
        assert_eq!(plan.bool(sys::FreeRDP_NlaSecurity), Some(true));
        assert_eq!(plan.bool(sys::FreeRDP_TlsSecurity), Some(false));
        assert_eq!(plan.bool(sys::FreeRDP_AutoLogonEnabled), Some(false));
        assert_eq!(plan.bool(sys::FreeRDP_RdpSecurity), Some(false));
        assert_eq!(
            plan.bool(sys::FreeRDP_ExternalCertificateManagement),
            Some(true)
        );
        assert_eq!(plan.bool(sys::FreeRDP_IgnoreCertificate), Some(false));
        assert_eq!(plan.bool(sys::FreeRDP_AutoAcceptCertificate), Some(false));
        assert_eq!(plan.bool(sys::FreeRDP_AutoReconnectionEnabled), Some(false));
        assert_eq!(plan.string(sys::FreeRDP_ServerHostname), Some("fd00::5"));
        assert_eq!(plan.u32(sys::FreeRDP_ServerPort), Some(3390));
        assert_eq!(plan.string(sys::FreeRDP_Domain), Some("CORP"));
        assert_eq!(plan.string(sys::FreeRDP_Username), Some("maria"));
    }

    #[test]
    fn secrets_stay_out_of_plain_settings_and_debug() {
        let mut req = request();
        req.gateway = Some(GatewayRequest {
            host: "gw.example".to_owned(),
            port: 443,
            transport: GatewayTransport::Http,
            credentials: Credentials::new(
                Identity::parse("gwuser@corp.example").unwrap(),
                Zeroizing::new("segredo-do-gateway".to_owned()),
            ),
        });
        let plan = build(&req, ALL).unwrap();
        assert!(
            plan.strings.iter().all(|(_, v)| !v.contains("segredo")),
            "senha não pode ir para a lista comum"
        );
        assert_eq!(plan.secrets.len(), 2);
        let text = format!("{plan:?}");
        assert!(!text.contains("segredo"));
    }

    #[test]
    fn gateway_uses_its_own_identity_and_never_bypasses() {
        let mut req = request();
        req.gateway = Some(GatewayRequest {
            host: "gw.example".to_owned(),
            port: 8443,
            transport: GatewayTransport::Websocket,
            credentials: Credentials::new(
                Identity::parse("EXT\\portaria").unwrap(),
                Zeroizing::new("x".to_owned()),
            ),
        });
        let plan = build(&req, ALL).unwrap();
        assert_eq!(plan.bool(sys::FreeRDP_GatewayEnabled), Some(true));
        assert_eq!(
            plan.bool(sys::FreeRDP_GatewayUseSameCredentials),
            Some(false)
        );
        assert_eq!(plan.bool(sys::FreeRDP_GatewayBypassLocal), Some(false));
        assert_eq!(
            plan.u32(sys::FreeRDP_GatewayUsageMethod),
            Some(sys::TSC_PROXY_MODE_DIRECT)
        );
        assert_eq!(plan.string(sys::FreeRDP_GatewayUsername), Some("portaria"));
        assert_eq!(plan.string(sys::FreeRDP_GatewayDomain), Some("EXT"));
        assert_eq!(plan.u32(sys::FreeRDP_GatewayPort), Some(8443));
        assert_eq!(plan.bool(sys::FreeRDP_GatewayHttpUseWebsockets), Some(true));
        assert_eq!(plan.bool(sys::FreeRDP_GatewayRpcTransport), Some(false));
    }

    #[test]
    fn codecs_follow_profile_and_build() {
        let mut req = request();
        req.knobs = NetworkProfile::LowLatency.knobs();
        let plan = build(&req, ALL).unwrap();
        assert_eq!(plan.bool(sys::FreeRDP_GfxH264), Some(true));
        assert_eq!(plan.bool(sys::FreeRDP_GfxAVC444), Some(false));
        req.knobs = NetworkProfile::CrispText.knobs();
        let plan = build(&req, ALL).unwrap();
        assert_eq!(plan.bool(sys::FreeRDP_GfxAVC444v2), Some(true));
        let no_h264 = BuildFeatures { h264: false, ..ALL };
        let plan = build(&req, no_h264).unwrap();
        assert_eq!(plan.bool(sys::FreeRDP_GfxH264), Some(false));
        assert_eq!(plan.bool(sys::FreeRDP_GfxProgressive), Some(true));
        assert_eq!(plan.bool(sys::FreeRDP_SoftwareGdi), Some(true));
    }

    #[test]
    fn data_saver_keeps_32bpp_only_with_gfx() {
        let mut req = request();
        req.knobs = NetworkProfile::DataSaver.knobs();
        assert_eq!(
            build(&req, ALL).unwrap().u32(sys::FreeRDP_ColorDepth),
            Some(32)
        );
        req.channels.rdpgfx = false;
        assert_eq!(
            build(&req, ALL).unwrap().u32(sys::FreeRDP_ColorDepth),
            Some(16)
        );
        assert_eq!(
            build(&req, ALL)
                .unwrap()
                .bool(sys::FreeRDP_DisableWallpaper),
            Some(true)
        );
    }

    #[test]
    fn udp_only_when_build_supports_it() {
        let mut req = request();
        req.knobs = NetworkProfile::SmoothVideo.knobs();
        let plan = build(&req, ALL).unwrap();
        assert_eq!(plan.bool(sys::FreeRDP_SupportMultitransport), Some(true));
        assert_eq!(
            plan.u32(sys::FreeRDP_MultitransportFlags),
            Some(sys::TRANSPORT_TYPE_UDP_FECR | sys::TRANSPORT_TYPE_UDP_PREFERRED)
        );
        let tcp_only = BuildFeatures { udp: false, ..ALL };
        let plan = build(&req, tcp_only).unwrap();
        assert_eq!(plan.bool(sys::FreeRDP_SupportMultitransport), Some(false));
        assert_eq!(plan.u32(sys::FreeRDP_MultitransportFlags), Some(0));
    }

    #[test]
    fn clipboard_mask_follows_resolved_directions_and_never_files() {
        let mut req = request();
        req.channels.cliprdr = true;
        req.clipboard = ClipboardDirections {
            client_to_host: true,
            host_to_client: false,
        };
        let plan = build(&req, ALL).unwrap();
        assert_eq!(
            plan.u32(sys::FreeRDP_ClipboardFeatureMask),
            Some(sys::CLIPRDR_FLAG_LOCAL_TO_REMOTE)
        );
        req.clipboard.host_to_client = true;
        let mask = build(&req, ALL)
            .unwrap()
            .u32(sys::FreeRDP_ClipboardFeatureMask)
            .unwrap();
        assert_eq!(mask & sys::CLIPRDR_FLAG_LOCAL_TO_REMOTE_FILES, 0);
        assert_eq!(mask & sys::CLIPRDR_FLAG_REMOTE_TO_LOCAL_FILES, 0);
        req.channels.cliprdr = false;
        assert_eq!(
            build(&req, ALL)
                .unwrap()
                .u32(sys::FreeRDP_ClipboardFeatureMask),
            Some(0)
        );
    }

    #[test]
    fn audio_capture_uses_wrapped_subsystem() {
        let mut req = request();
        req.channels.audin = true;
        req.channels.rdpsnd = true;
        let plan = build(&req, ALL).unwrap();
        assert_eq!(plan.bool(sys::FreeRDP_AudioCapture), Some(true));
        assert_eq!(plan.bool(sys::FreeRDP_AudioPlayback), Some(true));
        assert!(plan.dynamic_channels.iter().any(
            |c| c[0] == "audin" && c[1] == format!("sys:{}", crate::freerdp::audio::SUBSYSTEM)
        ));
        if cfg!(feature = "testing") {
            let fake = vec!["rdpsnd".to_owned(), "sys:fake".to_owned()];
            assert_eq!(plan.static_channels, std::slice::from_ref(&fake));
            assert!(plan.dynamic_channels.contains(&fake));
        }
    }

    #[test]
    fn camera_loads_our_plugin_only_when_requested() {
        let camera = vec![crate::freerdp::camera::PLUGIN.to_owned()];
        let mut req = request();
        assert!(!build(&req, ALL).unwrap().dynamic_channels.contains(&camera));
        req.channels.camera = true;
        assert!(build(&req, ALL).unwrap().dynamic_channels.contains(&camera));
    }

    #[test]
    fn drive_only_when_share_given_and_home_never() {
        let mut req = request();
        let plan = build(&req, ALL).unwrap();
        assert!(plan.devices.is_empty());
        assert_eq!(plan.bool(sys::FreeRDP_RedirectHomeDrive), Some(false));
        req.drive = Some(DriveShare {
            label: "EveryDesk".to_owned(),
            path: "/tmp/troca".into(),
        });
        let plan = build(&req, ALL).unwrap();
        assert_eq!(plan.devices, vec![vec!["drive", "EveryDesk", "/tmp/troca"]]);
        assert_eq!(plan.bool(sys::FreeRDP_DeviceRedirection), Some(true));
    }

    #[test]
    fn scale_factors_are_clamped_to_protocol_values() {
        assert_eq!(scale_factors(100), (100, 100));
        assert_eq!(scale_factors(150), (150, 140));
        assert_eq!(scale_factors(200), (200, 180));
        assert_eq!(scale_factors(50), (100, 100));
        assert_eq!(scale_factors(900), (500, 180));
    }

    #[test]
    fn multimonitor_puts_primary_at_origin() {
        let layout = MonitorLayout {
            monitors: vec![
                Monitor {
                    left: -1920,
                    top: 0,
                    width: 1920,
                    height: 1080,
                    scale_percent: 100,
                    primary: false,
                },
                Monitor {
                    left: 0,
                    top: 0,
                    width: 2560,
                    height: 1440,
                    scale_percent: 150,
                    primary: true,
                },
            ],
        };
        let mut req = request();
        req.monitors = Some(layout);
        let plan = build(&req, ALL).unwrap();
        assert_eq!(plan.bool(sys::FreeRDP_UseMultimon), Some(true));
        assert_eq!(plan.monitors.len(), 2);
        let primary = plan.monitors.iter().find(|m| m.is_primary == 1).unwrap();
        assert_eq!((primary.x, primary.y), (0, 0));
        assert_eq!(primary.attributes.desktopScaleFactor, 150);
        assert_eq!(plan.monitors[0].x, -1920);
        assert_eq!(plan.u32(sys::FreeRDP_DesktopWidth), Some(1920 + 2560));
        assert_eq!(plan.u32(sys::FreeRDP_DesktopHeight), Some(1440));
    }

    #[test]
    fn disp_layout_normalizes_and_marks_primary() {
        let layout = MonitorLayout {
            monitors: vec![
                Monitor {
                    left: 100,
                    top: 50,
                    width: 1921,
                    height: 1080,
                    scale_percent: 200,
                    primary: true,
                },
                Monitor {
                    left: 2021,
                    top: 50,
                    width: 100,
                    height: 9000,
                    scale_percent: 100,
                    primary: false,
                },
            ],
        };
        let defs = disp_layout(&layout);
        assert_eq!(defs.len(), 2);
        assert_eq!(defs[0].Flags, sys::DISPLAY_CONTROL_MONITOR_PRIMARY);
        assert_eq!((defs[0].Left, defs[0].Top), (0, 0));
        assert_eq!(defs[0].Width, 1920);
        assert_eq!(defs[0].DeviceScaleFactor, 180);
        assert_eq!(
            (defs[1].Left, defs[1].Width, defs[1].Height),
            (1921, 200, 8192)
        );
        assert!(disp_layout(&MonitorLayout { monitors: vec![] }).is_empty());
    }

    #[test]
    fn build_config_parsing() {
        let cfg =
            "-DWITH_FFMPEG=OFF -DWITH_FFMPEG_HWACCEL=OFF -DWITH_OPENH264=TRUE -DWITH_RDPEUDP=ON";
        let features = BuildFeatures::from_build_config(cfg, true);
        assert_eq!(
            features,
            BuildFeatures {
                h264: true,
                hw_decode: false,
                udp: true
            }
        );
        let hw = BuildFeatures::from_build_config("WITH_FFMPEG_HWACCEL=ON", true);
        assert!(hw.hw_decode);
        assert!(!BuildFeatures::from_build_config("WITH_FFMPEG_HWACCEL=ON", false).hw_decode);
    }
}
