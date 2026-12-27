//! Contexto FreeRDP de uma sessão e os callbacks de C. Todo acesso a ponteiros do FreeRDP fica
//! aqui; os callbacks só copiam dados e sinalizam, sem chamar de volta o núcleo de forma bloqueante.

use std::cell::{Cell, RefCell};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use freerdp_sys as sys;
use zeroize::Zeroizing;

use super::input::RawInput;
use super::plan::{self, Plan};
use super::session::{Shared, lock};
use super::{audio, clipboard};
use crate::{ChannelId, ChannelState, ConnectError, DirtyRegion, EngineStage, FrameUpdate, Rect};

const TRUE: sys::BOOL = 1;
const FALSE: sys::BOOL = 0;
/// `WLOG_OFF` de `wLogLevel` (winpr/wlog.h); enum anônimo que o bindgen não expõe como constante.
const WLOG_OFF: sys::DWORD = 6;

/// Contexto do cliente com o ponteiro para o estado da sessão logo depois da parte do FreeRDP
/// (o FreeRDP aloca `ContextSize` bytes e só conhece o prefixo).
#[repr(C)]
struct EdContext {
    common: sys::rdpClientContext,
    shared: *const Shared,
}

/// Ponteiros originais do FreeRDP embrulhados pelo motor. São funções globais da biblioteca,
/// iguais para todos os contextos, por isso ficam em estáticos.
#[derive(Clone, Copy)]
struct IoOriginals {
    connect: sys::pTCPConnect,
    read: sys::pTransportRead,
}

#[derive(Clone, Copy)]
struct GfxOriginals {
    start: sys::pcRdpgfxStartFrame,
    end: sys::pcRdpgfxEndFrame,
    surface_command: sys::pcRdpgfxSurfaceCommand,
}

static IO_ORIGINALS: OnceLock<IoOriginals> = OnceLock::new();
static GFX_ORIGINALS: OnceLock<GfxOriginals> = OnceLock::new();

thread_local! {
    static PAINT_START: Cell<Option<Instant>> = const { Cell::new(None) };
    static GFX_FRAME_START: RefCell<Option<Instant>> = const { RefCell::new(None) };
}

pub(super) struct Context {
    raw: *mut sys::rdpContext,
    disconnected: Cell<bool>,
    freed: Cell<bool>,
}

impl Context {
    pub fn create(shared: &Arc<Shared>) -> Result<Self, ConnectError> {
        quiet_freerdp_logs();
        let entry = sys::RDP_CLIENT_ENTRY_POINTS {
            Size: size_u32::<sys::RDP_CLIENT_ENTRY_POINTS>(),
            Version: sys::RDP_CLIENT_INTERFACE_VERSION,
            ContextSize: size_u32::<EdContext>(),
            ClientNew: Some(client_new),
            ..Default::default()
        };
        // O registro do provedor de addins é global e o FreeRDP o sobrescreve a cada contexto;
        // a trava mantém criação e registro juntos entre sessões simultâneas.
        let _guard = audio::provider_lock();
        // SAFETY: `entry` vive durante a chamada e o FreeRDP copia o que precisa dele.
        let raw = unsafe { sys::freerdp_client_context_new(&entry) };
        if raw.is_null() {
            return Err(ConnectError::Protocol(
                "falha ao criar o contexto do FreeRDP".to_owned(),
            ));
        }
        audio::register_provider();
        // SAFETY: o contexto foi alocado com `ContextSize = size_of::<EdContext>()`.
        unsafe {
            (*raw.cast::<EdContext>()).shared = Arc::as_ptr(shared);
        }
        Ok(Self {
            raw,
            disconnected: Cell::new(false),
            freed: Cell::new(false),
        })
    }

    pub fn raw(&self) -> *mut sys::rdpContext {
        self.raw
    }

    fn instance(&self) -> *mut sys::freerdp {
        // SAFETY: contexto vivo até `free`.
        unsafe { (*self.raw).instance }
    }

    fn settings(&self) -> *mut sys::rdpSettings {
        // SAFETY: contexto vivo até `free`.
        unsafe { (*self.raw).settings }
    }

    pub fn apply(&self, plan: &Plan) -> Result<(), ConnectError> {
        let settings = self.settings();
        let fail = |what: &str| ConnectError::Protocol(format!("ajuste {what} recusado"));
        // SAFETY: `settings` pertence ao contexto vivo; as strings são cópias C válidas durante
        // cada chamada e o FreeRDP guarda cópia própria.
        unsafe {
            for (key, value) in &plan.bools {
                if sys::freerdp_settings_set_bool(settings, *key, sys::BOOL::from(*value)) == FALSE
                {
                    return Err(fail(&format!("bool {key}")));
                }
            }
            for (key, value) in &plan.u32s {
                if sys::freerdp_settings_set_uint32(settings, *key, *value) == FALSE {
                    return Err(fail(&format!("uint32 {key}")));
                }
            }
            for (key, value) in &plan.strings {
                let text = c_string(value)?;
                if sys::freerdp_settings_set_string(settings, *key, text.as_ptr()) == FALSE {
                    return Err(fail(&format!("texto {key}")));
                }
            }
            for (key, value) in &plan.secrets {
                let bytes = secret_c_text(value)?;
                if sys::freerdp_settings_set_string(settings, *key, bytes.as_ptr().cast()) == FALSE
                {
                    return Err(fail("de credencial"));
                }
            }
            if !plan.monitors.is_empty()
                && sys::freerdp_settings_set_monitor_def_array_sorted(
                    settings,
                    plan.monitors.as_ptr(),
                    plan.monitors.len(),
                ) == FALSE
            {
                return Err(fail("de monitores"));
            }
            for args in &plan.static_channels {
                let (_owned, ptrs) = c_argv(args)?;
                if sys::freerdp_client_add_static_channel(settings, ptrs.len(), ptrs.as_ptr())
                    == FALSE
                {
                    return Err(fail("de canal estático"));
                }
            }
            for args in &plan.dynamic_channels {
                let (_owned, ptrs) = c_argv(args)?;
                if sys::freerdp_client_add_dynamic_channel(settings, ptrs.len(), ptrs.as_ptr())
                    == FALSE
                {
                    return Err(fail("de canal dinâmico"));
                }
            }
            for args in &plan.devices {
                let (_owned, ptrs) = c_argv(args)?;
                if sys::freerdp_client_add_device_channel(settings, ptrs.len(), ptrs.as_ptr())
                    == FALSE
                {
                    return Err(fail("de dispositivo"));
                }
            }
        }
        Ok(())
    }

    pub fn connect(&self) -> bool {
        // SAFETY: instância viva; chamada bloqueante na thread dona do contexto.
        unsafe { sys::freerdp_connect(self.instance()) != FALSE }
    }

    pub fn disconnect(&self) {
        if self.disconnected.replace(true) {
            return;
        }
        // SAFETY: instância viva; desconectar uma conexão que falhou é o que o FreeRDP espera.
        unsafe {
            sys::freerdp_disconnect(self.instance());
        }
    }

    pub fn free(&self) {
        if self.freed.replace(true) {
            return;
        }
        // SAFETY: último uso do contexto; ninguém mais guarda o ponteiro (ver `clear_context`).
        unsafe {
            sys::freerdp_client_context_free(self.raw);
        }
    }

    pub fn shall_disconnect(&self) -> bool {
        // SAFETY: contexto vivo.
        unsafe { sys::freerdp_shall_disconnect_context(self.raw) != FALSE }
    }

    pub fn event_handles(&self, handles: &mut [sys::HANDLE]) -> usize {
        let len = u32::try_from(handles.len()).unwrap_or(0);
        // SAFETY: o FreeRDP escreve no máximo `len` handles no buffer.
        let count = unsafe { sys::freerdp_get_event_handles(self.raw, handles.as_mut_ptr(), len) };
        usize::try_from(count).unwrap_or(0).min(handles.len())
    }

    pub fn check_event_handles(&self) -> bool {
        // SAFETY: contexto vivo, thread dona.
        unsafe { sys::freerdp_check_event_handles(self.raw) != FALSE }
    }

    pub fn static_channel_joined(&self, name: &CStr) -> bool {
        // SAFETY: instância conectada e nome terminado em zero.
        unsafe { sys::freerdp_channels_get_id_by_name(self.instance(), name.as_ptr()) != 0 }
    }

    pub fn bytes_sent(&self) -> u64 {
        // SAFETY: contexto vivo.
        u64::from(unsafe { sys::freerdp_get_transport_sent(self.raw, FALSE) })
    }

    /// RTT medido pelo servidor (autodetect); só alguns servidores informam.
    pub fn server_rtt_ms(&self) -> Option<f32> {
        // SAFETY: o autodetect pertence ao contexto vivo; leitura de um campo inteiro.
        unsafe {
            let autodetect = (*self.raw).autodetect;
            if autodetect.is_null() || (*autodetect).netCharAverageRTT == 0 {
                return None;
            }
            Some((*autodetect).netCharAverageRTT as f32)
        }
    }

    pub fn surface_size(&self) -> (u16, u16) {
        // SAFETY: GDI criado no PostConnect e liberado no PostDisconnect, ambos nesta thread.
        unsafe {
            let gdi = (*self.raw).gdi;
            if gdi.is_null() {
                return (0, 0);
            }
            (
                u16::try_from((*gdi).width).unwrap_or(0),
                u16::try_from((*gdi).height).unwrap_or(0),
            )
        }
    }

    pub fn send_input(&self, raw: RawInput) {
        // SAFETY: entrada enviada só na thread dona do contexto, com a sessão conectada.
        unsafe {
            let input = (*self.raw).input;
            if input.is_null() {
                return;
            }
            match raw {
                RawInput::Key { down, code } => {
                    sys::freerdp_input_send_keyboard_event_ex(
                        input,
                        sys::BOOL::from(down),
                        FALSE,
                        code,
                    );
                }
                RawInput::Unicode { flags, code } => {
                    sys::freerdp_input_send_unicode_keyboard_event(input, flags, code);
                }
                RawInput::Mouse { flags, x, y } => {
                    sys::freerdp_input_send_mouse_event(input, flags, x, y);
                }
                RawInput::ExtendedMouse { flags, x, y } => {
                    sys::freerdp_input_send_extended_mouse_event(input, flags, x, y);
                }
            }
        }
    }

    /// Envia o layout pelo `disp`; falso quando o canal ainda não está pronto.
    pub fn send_monitor_layout(&self, shared: &Shared, layout: &crate::MonitorLayout) -> bool {
        let disp = {
            let handles = lock(&shared.channels);
            match (handles.disp, handles.disp_ready) {
                (Some(disp), true) => disp as *mut sys::DispClientContext,
                _ => return false,
            }
        };
        let mut defs = plan::disp_layout(layout);
        if defs.is_empty() {
            return true;
        }
        // SAFETY: o ponteiro do canal é válido até o evento de desconexão do canal, que só
        // chega pela thread dona (verificação de eventos), a mesma que executa este envio.
        unsafe {
            let Some(send) = (*disp).SendMonitorLayout else {
                return false;
            };
            send(
                disp,
                u32::try_from(defs.len()).unwrap_or(1),
                defs.as_mut_ptr(),
            ) == sys::CHANNEL_RC_OK
        }
    }
}

fn size_u32<T>() -> u32 {
    u32::try_from(std::mem::size_of::<T>()).unwrap_or(u32::MAX)
}

fn c_string(value: &str) -> Result<CString, ConnectError> {
    CString::new(value).map_err(|_| ConnectError::Protocol("texto com byte nulo".to_owned()))
}

fn c_argv(args: &[String]) -> Result<(Vec<CString>, Vec<*const c_char>), ConnectError> {
    let owned = args
        .iter()
        .map(|a| c_string(a))
        .collect::<Result<Vec<_>, _>>()?;
    let ptrs = owned.iter().map(|a| a.as_ptr()).collect();
    Ok((owned, ptrs))
}

/// O WLog do FreeRDP escreve no stdout e pode citar host e conta; sem pedido explícito do
/// usuário (`WLOG_LEVEL`), fica desligado e os erros chegam pelos códigos `ED-*`.
/// Já com espaço para o terminador: o `push(0)` num `Vec` cheio realocava e deixava a senha no
/// bloco antigo, liberado sem passar pelo `Zeroizing`.
fn secret_c_text(value: &str) -> Result<Zeroizing<Vec<u8>>, ConnectError> {
    if value.as_bytes().contains(&0) {
        return Err(ConnectError::Auth(everydesk_core::ReasonCode::AuthFailed));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(value.len() + 1));
    bytes.extend_from_slice(value.as_bytes());
    bytes.push(0);
    Ok(bytes)
}

fn quiet_freerdp_logs() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        if std::env::var_os("WLOG_LEVEL").is_none() {
            // SAFETY: a raiz do WLog é global e a troca de nível é segura a qualquer momento.
            unsafe {
                sys::WLog_SetLogLevel(sys::WLog_GetRoot(), WLOG_OFF);
            }
        }
    });
}

/// # Safety
/// `ctx` é nulo ou um contexto criado por [`Context::create`] ainda vivo.
pub(super) unsafe fn shared_of<'a>(ctx: *mut sys::rdpContext) -> Option<&'a Shared> {
    if ctx.is_null() {
        return None;
    }
    // SAFETY: garantido pelo chamador; o `Shared` vive mais que o contexto.
    unsafe { (*ctx.cast::<EdContext>()).shared.as_ref() }
}

unsafe fn shared_of_instance<'a>(instance: *mut sys::freerdp) -> Option<&'a Shared> {
    if instance.is_null() {
        return None;
    }
    // SAFETY: instância do FreeRDP viva durante o callback.
    unsafe { shared_of((*instance).context) }
}

unsafe extern "C" fn client_new(
    instance: *mut sys::freerdp,
    context: *mut sys::rdpContext,
) -> sys::BOOL {
    if instance.is_null() || context.is_null() {
        return FALSE;
    }
    // SAFETY: o FreeRDP chama `ClientNew` com instância e contexto recém-criados.
    unsafe {
        let instance = &mut *instance;
        instance.PreConnect = Some(pre_connect);
        instance.PostConnect = Some(post_connect);
        instance.PostDisconnect = Some(post_disconnect);
        instance.VerifyX509Certificate = Some(verify_x509);
        instance.LogonErrorInfo = Some(logon_error_info);
        instance.PresentGatewayMessage = Some(present_gateway_message);
        // Os padrões do cliente comum perguntam no terminal (senha, certificado, token); aqui
        // nada é perguntado fora do núcleo do cliente, e a ausência faz a conexão falhar.
        instance.AuthenticateEx = None;
        instance.VerifyCertificateEx = None;
        instance.VerifyChangedCertificateEx = None;
        instance.GetAccessToken = None;
        instance.RetryDialog = None;
        instance.ChooseSmartcard = None;
        let update = (*context).update;
        if !update.is_null() {
            // O padrão registra no log a conta do logon; não há motivo para guardá-la.
            (*update).SaveSessionInfo = Some(save_session_info);
        }
    }
    TRUE
}

unsafe extern "C" fn pre_connect(instance: *mut sys::freerdp) -> sys::BOOL {
    // SAFETY: callback do FreeRDP com instância e contexto vivos.
    unsafe {
        let context = (*instance).context;
        let pubsub = (*context).pubSub;
        let connected: unsafe extern "C" fn(*mut c_void, *const sys::wEventArgs) =
            on_channel_connected;
        let disconnected: unsafe extern "C" fn(*mut c_void, *const sys::wEventArgs) =
            on_channel_disconnected;
        if sys::PubSub_Subscribe(pubsub, c"ChannelConnected".as_ptr(), connected) < 0
            || sys::PubSub_Subscribe(pubsub, c"ChannelDisconnected".as_ptr(), disconnected) < 0
        {
            return FALSE;
        }
        install_io_wrappers(context);
    }
    TRUE
}

/// Embrulha a abertura do socket e a leitura para medir RTT (TCP_INFO) e bytes recebidos, sem
/// mudar o transporte. A camada TCP do FreeRDP abre todo socket por `TCPConnect`.
unsafe fn install_io_wrappers(context: *mut sys::rdpContext) {
    // SAFETY: os callbacks atuais pertencem ao contexto vivo; a cópia é aplicada de volta nele.
    unsafe {
        let current = sys::freerdp_get_io_callbacks(context);
        if current.is_null() {
            return;
        }
        let mut io = *current;
        let originals = IO_ORIGINALS.get_or_init(|| IoOriginals {
            connect: io.TCPConnect,
            read: io.ReadBytes,
        });
        if originals.connect.is_some() {
            io.TCPConnect = Some(io_tcp_connect);
        }
        if originals.read.is_some() {
            io.ReadBytes = Some(io_read_bytes);
        }
        let _ = sys::freerdp_set_io_callbacks(context, &io);
    }
}

unsafe extern "C" fn io_tcp_connect(
    context: *mut sys::rdpContext,
    settings: *mut sys::rdpSettings,
    hostname: *const c_char,
    port: c_int,
    timeout: sys::DWORD,
) -> c_int {
    // SAFETY: repassa os argumentos intactos à função original do FreeRDP.
    unsafe {
        let fd = match IO_ORIGINALS.get().and_then(|o| o.connect) {
            Some(original) => original(context, settings, hostname, port, timeout),
            None => return -1,
        };
        if fd >= 0
            && let Some(shared) = shared_of(context)
        {
            // O último socket aberto é o que carrega a sessão (com gateway, o do gateway).
            shared.tcp_fd.store(fd, Ordering::Relaxed);
        }
        fd
    }
}

unsafe extern "C" fn io_read_bytes(
    transport: *mut sys::rdpTransport,
    data: *mut sys::BYTE,
    bytes: usize,
) -> sys::SSIZE_T {
    // SAFETY: repassa os argumentos intactos à função original do FreeRDP.
    unsafe {
        let read = match IO_ORIGINALS.get().and_then(|o| o.read) {
            Some(original) => original(transport, data, bytes),
            None => return -1,
        };
        if read > 0
            && let Some(shared) = shared_of(sys::transport_get_context(transport))
        {
            shared
                .bytes_received
                .fetch_add(u64::try_from(read).unwrap_or(0), Ordering::Relaxed);
        }
        read
    }
}

unsafe extern "C" fn post_connect(instance: *mut sys::freerdp) -> sys::BOOL {
    // SAFETY: callback do FreeRDP na thread dona, com instância e contexto vivos.
    unsafe {
        let Some(shared) = shared_of_instance(instance) else {
            return FALSE;
        };
        let context = (*instance).context;
        let settings = (*context).settings;
        if let Err(detail) = crate::event::check_desktop_size(
            sys::freerdp_settings_get_uint32(settings, sys::FreeRDP_DesktopWidth),
            sys::freerdp_settings_get_uint32(settings, sys::FreeRDP_DesktopHeight),
        ) {
            shared.refuse_desktop(context, detail);
            return FALSE;
        }
        if sys::gdi_init(instance, sys::PIXEL_FORMAT_BGRA32) == FALSE {
            return FALSE;
        }
        let update = (*context).update;
        (*update).BeginPaint = Some(begin_paint);
        (*update).EndPaint = Some(end_paint);
        (*update).DesktopResize = Some(desktop_resize);
        super::pointer::register(context);
        // A senha só serve ao handshake; a reconexão volta ao cofre.
        scrub(context, sys::FreeRDP_Password);
        scrub(context, sys::FreeRDP_GatewayPassword);
        shared.post_connected.store(true, Ordering::SeqCst);
        shared.cb.on_stage(EngineStage::Nla);
    }
    TRUE
}

/// Zera a cópia da senha guardada pelo FreeRDP e a remove dos settings.
unsafe fn scrub(context: *mut sys::rdpContext, key: sys::FreeRDP_Settings_Keys_String) {
    // SAFETY: o buffer devolvido pertence aos settings do contexto vivo e tem `strlen` bytes.
    unsafe {
        let settings = (*context).settings;
        let ptr = sys::freerdp_settings_get_string_writable(settings, key);
        if !ptr.is_null() {
            let len = CStr::from_ptr(ptr).to_bytes().len();
            std::ptr::write_bytes(ptr, 0, len);
        }
        let _ = sys::freerdp_settings_set_string(settings, key, std::ptr::null());
    }
}

unsafe extern "C" fn post_disconnect(instance: *mut sys::freerdp) {
    // SAFETY: callback do FreeRDP na thread dona, antes de liberar canais e GDI.
    unsafe {
        let context = (*instance).context;
        let pubsub = (*context).pubSub;
        let connected: unsafe extern "C" fn(*mut c_void, *const sys::wEventArgs) =
            on_channel_connected;
        let disconnected: unsafe extern "C" fn(*mut c_void, *const sys::wEventArgs) =
            on_channel_disconnected;
        sys::PubSub_Unsubscribe(pubsub, c"ChannelConnected".as_ptr(), connected);
        sys::PubSub_Unsubscribe(pubsub, c"ChannelDisconnected".as_ptr(), disconnected);
        sys::gdi_free(instance);
    }
}

unsafe extern "C" fn verify_x509(
    instance: *mut sys::freerdp,
    data: *const sys::BYTE,
    length: usize,
    hostname: *const c_char,
    port: sys::UINT16,
    flags: sys::DWORD,
) -> c_int {
    // SAFETY: o FreeRDP entrega o PEM com `length` bytes e o nome terminado em zero.
    unsafe {
        let Some(shared) = shared_of_instance(instance) else {
            return 0;
        };
        if data.is_null() || length == 0 {
            return 0;
        }
        let pem = std::slice::from_raw_parts(data, length);
        let host = if hostname.is_null() {
            String::new()
        } else {
            CStr::from_ptr(hostname).to_string_lossy().into_owned()
        };
        let gateway = flags & sys::VERIFY_CERT_FLAG_GATEWAY != 0;
        c_int::from(shared.verify_certificate(pem, &host, port, gateway))
    }
}

unsafe extern "C" fn logon_error_info(
    instance: *mut sys::freerdp,
    data: sys::UINT32,
    kind: sys::UINT32,
) -> c_int {
    // SAFETY: instância viva durante o callback.
    if let Some(shared) = unsafe { shared_of_instance(instance) } {
        shared.record_logon_error(data, kind);
    }
    1
}

/// Mensagem do gateway: só exibição é aceita; consentimento obrigatório exige alguém que leia o
/// termo, e este motor não aceita termo em nome da pessoa.
unsafe extern "C" fn present_gateway_message(
    instance: *mut sys::freerdp,
    _kind: sys::UINT32,
    _display_mandatory: sys::BOOL,
    consent_mandatory: sys::BOOL,
    _length: usize,
    _message: *const sys::WCHAR,
) -> sys::BOOL {
    if consent_mandatory == FALSE {
        return TRUE;
    }
    // SAFETY: instância viva durante o callback.
    if let Some(shared) = unsafe { shared_of_instance(instance) } {
        shared.decline_gateway_consent();
    }
    FALSE
}

unsafe extern "C" fn save_session_info(
    _context: *mut sys::rdpContext,
    _kind: sys::UINT32,
    _data: *const c_void,
) -> sys::BOOL {
    TRUE
}

unsafe extern "C" fn begin_paint(context: *mut sys::rdpContext) -> sys::BOOL {
    // SAFETY: GDI vivo entre PostConnect e PostDisconnect; callback na thread de pintura.
    unsafe {
        if let Some(hwnd) = gdi_window(context) {
            let invalid = (*hwnd).invalid;
            if !invalid.is_null() {
                (*invalid).null = TRUE;
            }
            (*hwnd).ninvalid = 0;
        }
    }
    PAINT_START.with(|start| start.set(Some(Instant::now())));
    TRUE
}

unsafe fn gdi_window(context: *mut sys::rdpContext) -> Option<sys::HGDI_WND> {
    // SAFETY: cadeia de ponteiros do GDI do contexto vivo; cada elo é testado.
    unsafe {
        if context.is_null() {
            return None;
        }
        let gdi = (*context).gdi;
        if gdi.is_null() || (*gdi).primary.is_null() {
            return None;
        }
        let hdc = (*(*gdi).primary).hdc;
        if hdc.is_null() || (*hdc).hwnd.is_null() {
            return None;
        }
        Some((*hdc).hwnd)
    }
}

unsafe extern "C" fn end_paint(context: *mut sys::rdpContext) -> sys::BOOL {
    // SAFETY: GDI vivo durante o callback; o buffer primário tem `stride * height` bytes.
    unsafe {
        let Some(shared) = shared_of(context) else {
            return TRUE;
        };
        let Some(hwnd) = gdi_window(context) else {
            return TRUE;
        };
        let invalid = (*hwnd).invalid;
        if invalid.is_null() || (*invalid).null != FALSE {
            return TRUE;
        }
        let gdi = (*context).gdi;
        let width = (*gdi).width;
        let height = (*gdi).height;
        let stride = usize::try_from((*gdi).stride).unwrap_or(0);
        let buffer = (*gdi).primary_buffer;
        if buffer.is_null() || width <= 0 || height <= 0 || stride == 0 {
            return TRUE;
        }
        let total = stride * usize::try_from(height).unwrap_or(0);
        let pixels = std::slice::from_raw_parts(buffer, total);
        let count = usize::try_from((*hwnd).ninvalid).unwrap_or(0);
        let mut rects = Vec::with_capacity(count.max(1));
        if count > 0 && count <= 64 && !(*hwnd).cinvalid.is_null() {
            for i in 0..count {
                let r = &*(*hwnd).cinvalid.add(i);
                rects.push((r.x, r.y, r.w, r.h));
            }
        } else {
            rects.push(((*invalid).x, (*invalid).y, (*invalid).w, (*invalid).h));
        }
        (*hwnd).ninvalid = 0;
        let regions: Vec<DirtyRegion> = rects
            .into_iter()
            .filter_map(|r| clip_rect(r, width, height))
            .map(|rect| copy_region(pixels, stride, rect))
            .collect();
        if !shared.gfx_active.load(Ordering::Relaxed)
            && let Some(start) = PAINT_START.with(Cell::take)
        {
            record_decode(shared, start);
        }
        if regions.is_empty() {
            return TRUE;
        }
        let seq = shared.frame_seq.fetch_add(1, Ordering::Relaxed) + 1;
        shared.frames_window.fetch_add(1, Ordering::Relaxed);
        shared.frames_total.fetch_add(1, Ordering::Relaxed);
        shared.cb.on_frame(FrameUpdate {
            seq,
            surface_width: u16::try_from(width).unwrap_or(u16::MAX),
            surface_height: u16::try_from(height).unwrap_or(u16::MAX),
            regions,
        });
    }
    TRUE
}

fn record_decode(shared: &Shared, start: Instant) {
    let nanos = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
    shared.paint_nanos.fetch_add(nanos, Ordering::Relaxed);
    shared.paint_max_nanos.fetch_max(nanos, Ordering::Relaxed);
    shared.paint_count.fetch_add(1, Ordering::Relaxed);
}

/// Recorta o retângulo inválido à superfície; `None` quando não sobra área.
pub(super) fn clip_rect(
    (x, y, w, h): (i32, i32, i32, i32),
    width: i32,
    height: i32,
) -> Option<Rect> {
    let left = x.clamp(0, width);
    let top = y.clamp(0, height);
    let right = x.saturating_add(w).clamp(0, width);
    let bottom = y.saturating_add(h).clamp(0, height);
    if right <= left || bottom <= top {
        return None;
    }
    Some(Rect {
        x: u16::try_from(left).ok()?,
        y: u16::try_from(top).ok()?,
        width: u16::try_from(right - left).ok()?,
        height: u16::try_from(bottom - top).ok()?,
    })
}

/// Copia a região em linhas contíguas BGRA com alfa 255 (o GDI deixa o alfa indefinido em
/// alguns caminhos legados).
pub(super) fn copy_region(pixels: &[u8], stride: usize, rect: Rect) -> DirtyRegion {
    let row_bytes = usize::from(rect.width) * 4;
    let mut out = Vec::with_capacity(row_bytes * usize::from(rect.height));
    for row in 0..usize::from(rect.height) {
        let start = (usize::from(rect.y) + row) * stride + usize::from(rect.x) * 4;
        match pixels.get(start..start + row_bytes) {
            Some(line) => out.extend_from_slice(line),
            None => out.resize(out.len() + row_bytes, 0),
        }
    }
    for pixel in out.as_chunks_mut::<4>().0 {
        pixel[3] = 0xFF;
    }
    DirtyRegion { rect, pixels: out }
}

unsafe extern "C" fn desktop_resize(context: *mut sys::rdpContext) -> sys::BOOL {
    // SAFETY: GDI e settings do contexto vivo, na thread dona.
    unsafe {
        let gdi = (*context).gdi;
        let settings = (*context).settings;
        if gdi.is_null() {
            return FALSE;
        }
        let width = sys::freerdp_settings_get_uint32(settings, sys::FreeRDP_DesktopWidth);
        let height = sys::freerdp_settings_get_uint32(settings, sys::FreeRDP_DesktopHeight);
        if let Err(detail) = crate::event::check_desktop_size(width, height) {
            if let Some(shared) = shared_of(context) {
                shared.refuse_desktop(context, detail);
            }
            return FALSE;
        }
        sys::gdi_resize(gdi, width, height)
    }
}

unsafe extern "C" fn on_channel_connected(context: *mut c_void, event: *const sys::wEventArgs) {
    // SAFETY: o FreeRDP publica o evento com o contexto da sessão e args do tipo certo.
    unsafe {
        let ctx = context.cast::<sys::rdpContext>();
        let Some(shared) = shared_of(ctx) else {
            return;
        };
        let event = event.cast::<sys::ChannelConnectedEventArgs>();
        if event.is_null() || (*event).name.is_null() {
            return;
        }
        let name = CStr::from_ptr((*event).name).to_bytes_with_nul();
        let iface = (*event).pInterface;
        if name == sys::DISP_DVC_CHANNEL_NAME && !iface.is_null() {
            let disp = iface.cast::<sys::DispClientContext>();
            (*disp).custom = context;
            (*disp).DisplayControlCaps = Some(disp_caps);
            lock(&shared.channels).disp = Some(disp as usize);
        } else if name == sys::RDPGFX_DVC_CHANNEL_NAME {
            sys::freerdp_client_OnChannelConnectedEventHandler(context, event);
            if !iface.is_null() {
                wrap_gfx(iface.cast::<sys::RdpgfxClientContext>());
            }
            shared.gfx_active.store(true, Ordering::Relaxed);
            shared.set_channel_state(ChannelId::Rdpgfx, ChannelState::Negotiated);
        } else if name == sys::CLIPRDR_SVC_CHANNEL_NAME {
            if !iface.is_null() {
                clipboard::attach(shared, context, iface.cast::<sys::CliprdrClientContext>());
            }
        } else if name == sys::AUDIN_DVC_CHANNEL_NAME {
            shared.set_channel_state(ChannelId::Audin, ChannelState::Negotiated);
        } else if name == b"AUDIO_PLAYBACK_DVC\0" || name == b"AUDIO_PLAYBACK_LOSSY_DVC\0" {
            shared.set_channel_state(ChannelId::Rdpsnd, ChannelState::Negotiated);
        } else if name != b"rdpsnd\0" {
            sys::freerdp_client_OnChannelConnectedEventHandler(context, event);
        }
    }
}

unsafe extern "C" fn on_channel_disconnected(context: *mut c_void, event: *const sys::wEventArgs) {
    // SAFETY: mesmo contrato de `on_channel_connected`.
    unsafe {
        let ctx = context.cast::<sys::rdpContext>();
        let Some(shared) = shared_of(ctx) else {
            return;
        };
        let event = event.cast::<sys::ChannelDisconnectedEventArgs>();
        if event.is_null() || (*event).name.is_null() {
            return;
        }
        let name = CStr::from_ptr((*event).name).to_bytes_with_nul();
        if name == sys::DISP_DVC_CHANNEL_NAME {
            let mut handles = lock(&shared.channels);
            handles.disp = None;
            handles.disp_ready = false;
        } else if name == sys::RDPGFX_DVC_CHANNEL_NAME {
            shared.gfx_active.store(false, Ordering::Relaxed);
            sys::freerdp_client_OnChannelDisconnectedEventHandler(context, event);
        } else if name == sys::CLIPRDR_SVC_CHANNEL_NAME {
            clipboard::detach(shared);
        } else if name == sys::AUDIN_DVC_CHANNEL_NAME {
            // O programa do host parou de gravar: o microfone fechou e espera o próximo.
            shared.set_channel_state(ChannelId::Audin, ChannelState::Negotiating);
        } else if name != b"rdpsnd\0"
            && name != b"AUDIO_PLAYBACK_DVC\0"
            && name != b"AUDIO_PLAYBACK_LOSSY_DVC\0"
        {
            sys::freerdp_client_OnChannelDisconnectedEventHandler(context, event);
        }
    }
}

unsafe extern "C" fn disp_caps(
    disp: *mut sys::DispClientContext,
    max_monitors: sys::UINT32,
    _area_a: sys::UINT32,
    _area_b: sys::UINT32,
) -> sys::UINT {
    // SAFETY: `custom` recebeu o contexto da sessão no evento de conexão do canal.
    unsafe {
        if let Some(shared) = shared_of((*disp).custom.cast()) {
            {
                let mut handles = lock(&shared.channels);
                handles.disp_ready = true;
                handles.disp_max_monitors = max_monitors;
            }
            shared.set_channel_state(ChannelId::Disp, ChannelState::Negotiated);
        }
    }
    sys::CHANNEL_RC_OK
}

/// Mede o tempo de decodificação de cada quadro GFX (StartFrame → EndFrame), que é onde o
/// H.264/Progressive é decodificado; o GDI só compõe depois.
unsafe fn wrap_gfx(gfx: *mut sys::RdpgfxClientContext) {
    // SAFETY: `gdi_graphics_pipeline_init` acabou de preencher os ponteiros do contexto GFX.
    unsafe {
        let originals = GFX_ORIGINALS.get_or_init(|| GfxOriginals {
            start: (*gfx).StartFrame,
            end: (*gfx).EndFrame,
            surface_command: (*gfx).SurfaceCommand,
        });
        if originals.start.is_some() && originals.end.is_some() {
            (*gfx).StartFrame = Some(gfx_start_frame);
            (*gfx).EndFrame = Some(gfx_end_frame);
        }
        if originals.surface_command.is_some() {
            (*gfx).SurfaceCommand = Some(gfx_surface_command);
        }
    }
}

/// O KRdp declara a região H.264 com o tamanho da tela, mas o quadro 4:2:0 sempre sai com largura
/// e altura pares: numa tela ímpar (VM que acompanha o tamanho da janela, ex. 1413×1002) o FreeRDP
/// 3.33 descarta todo quadro (`avc420_decompress` -1015) e a sessão fica sem imagem. A coluna ou
/// linha ímpar fica de fora; o decodificador continua recebendo todos os quadros.
unsafe extern "C" fn gfx_surface_command(
    gfx: *mut sys::RdpgfxClientContext,
    cmd: *const sys::RDPGFX_SURFACE_COMMAND,
) -> sys::UINT {
    // SAFETY: nos comandos AVC o rdpgfx aponta `extra` para o fluxo que montou para esta chamada,
    // com regiões alocadas por ele e liberadas só depois do retorno.
    unsafe {
        if let Some(cmd) = cmd.as_ref()
            && !cmd.extra.is_null()
        {
            let (right, bottom) = (cmd.right, cmd.bottom);
            if cmd.codecId == sys::RDPGFX_CODECID_AVC420 {
                let stream = &mut *cmd.extra.cast::<sys::RDPGFX_AVC420_BITMAP_STREAM>();
                trim_avc_regions(&mut stream.meta, right, bottom);
            } else if cmd.codecId == sys::RDPGFX_CODECID_AVC444
                || cmd.codecId == sys::RDPGFX_CODECID_AVC444v2
            {
                let stream = &mut *cmd.extra.cast::<sys::RDPGFX_AVC444_BITMAP_STREAM>();
                for part in &mut stream.bitstream {
                    trim_avc_regions(&mut part.meta, right, bottom);
                }
            }
        }
        match GFX_ORIGINALS.get().and_then(|o| o.surface_command) {
            Some(original) => original(gfx, cmd),
            None => sys::CHANNEL_RC_OK,
        }
    }
}

unsafe fn trim_avc_regions(meta: &mut sys::RDPGFX_H264_METABLOCK, right: u32, bottom: u32) {
    if (right.is_multiple_of(2) && bottom.is_multiple_of(2)) || meta.regionRects.is_null() {
        return;
    }
    let count = meta.numRegionRects as usize;
    // SAFETY: o rdpgfx aloca `numRegionRects` entradas em cada lista do metabloco.
    let kept = unsafe {
        let rects = std::slice::from_raw_parts_mut(meta.regionRects, count);
        let quality = (!meta.quantQualityVals.is_null())
            .then(|| std::slice::from_raw_parts_mut(meta.quantQualityVals, count));
        trim_to_even_edges(rects, quality, right, bottom)
    };
    meta.numRegionRects = u32::try_from(kept).unwrap_or(meta.numRegionRects);
}

/// Corta as regiões na última coluna/linha par quando a borda do destino é ímpar e tira da lista
/// (com a qualidade correspondente) as que ficam vazias. Devolve quantas sobraram.
fn trim_to_even_edges<Q: Copy>(
    rects: &mut [sys::RECTANGLE_16],
    mut quality: Option<&mut [Q]>,
    right: u32,
    bottom: u32,
) -> usize {
    let limit = |edge: u32| {
        if edge.is_multiple_of(2) {
            u32::MAX
        } else {
            edge - 1
        }
    };
    let clamp = |value: u16, max: u32| u16::try_from(u32::from(value).min(max)).unwrap_or(value);
    let (max_right, max_bottom) = (limit(right), limit(bottom));
    let mut kept = 0;
    for i in 0..rects.len() {
        let mut rect = rects[i];
        rect.right = clamp(rect.right, max_right);
        rect.bottom = clamp(rect.bottom, max_bottom);
        if rect.left < rect.right && rect.top < rect.bottom {
            rects[kept] = rect;
            if let Some(quality) = quality.as_deref_mut() {
                quality[kept] = quality[i];
            }
            kept += 1;
        }
    }
    kept
}

unsafe fn shared_of_gfx<'a>(gfx: *mut sys::RdpgfxClientContext) -> Option<&'a Shared> {
    // SAFETY: o GDI guarda a si mesmo em `custom` ao iniciar o pipeline gráfico.
    unsafe {
        let gdi = (*gfx).custom.cast::<sys::rdpGdi>();
        if gdi.is_null() {
            return None;
        }
        shared_of((*gdi).context)
    }
}

unsafe extern "C" fn gfx_start_frame(
    gfx: *mut sys::RdpgfxClientContext,
    pdu: *const sys::RDPGFX_START_FRAME_PDU,
) -> sys::UINT {
    GFX_FRAME_START.with(|start| *start.borrow_mut() = Some(Instant::now()));
    // SAFETY: repassa os argumentos intactos à função original do GDI.
    unsafe {
        match GFX_ORIGINALS.get().and_then(|o| o.start) {
            Some(original) => original(gfx, pdu),
            None => sys::CHANNEL_RC_OK,
        }
    }
}

unsafe extern "C" fn gfx_end_frame(
    gfx: *mut sys::RdpgfxClientContext,
    pdu: *const sys::RDPGFX_END_FRAME_PDU,
) -> sys::UINT {
    // SAFETY: repassa os argumentos intactos à função original do GDI.
    let rc = unsafe {
        match GFX_ORIGINALS.get().and_then(|o| o.end) {
            Some(original) => original(gfx, pdu),
            None => sys::CHANNEL_RC_OK,
        }
    };
    if let Some(start) = GFX_FRAME_START.with(|s| s.borrow_mut().take())
        && let Some(shared) = unsafe { shared_of_gfx(gfx) }
    {
        record_decode(shared, start);
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_becomes_c_text_without_a_stray_copy() {
        let bytes = secret_c_text("segredo-do-host").unwrap();
        assert_eq!(&bytes[..], b"segredo-do-host\0");
        // Capacidade exata: nenhum `push` mudou o buffer de lugar deixando a senha no bloco antigo.
        assert_eq!(bytes.capacity(), "segredo-do-host".len() + 1);
        assert!(secret_c_text("a\0b").is_err());
    }

    #[test]
    fn clip_discards_empty_and_out_of_bounds() {
        assert_eq!(clip_rect((10, 10, 0, 5), 100, 100), None);
        assert_eq!(clip_rect((200, 10, 5, 5), 100, 100), None);
        assert_eq!(
            clip_rect((-5, 90, 20, 50), 100, 100),
            Some(Rect {
                x: 0,
                y: 90,
                width: 15,
                height: 10
            })
        );
    }

    fn rect16(left: u16, top: u16, right: u16, bottom: u16) -> sys::RECTANGLE_16 {
        sys::RECTANGLE_16 {
            left,
            top,
            right,
            bottom,
        }
    }

    #[test]
    fn odd_screen_regions_end_at_the_even_h264_frame() {
        // KRdp numa VM em 1413×1002: destino e região com a largura da tela, quadro com 1412.
        let mut rects = [rect16(0, 0, 1413, 1002)];
        assert_eq!(trim_to_even_edges::<u8>(&mut rects, None, 1413, 1002), 1);
        assert_eq!((rects[0].right, rects[0].bottom), (1412, 1002));

        let mut rects = [
            rect16(0, 0, 701, 9),
            rect16(1412, 0, 1413, 9),
            rect16(0, 0, 1413, 1001),
        ];
        let mut quality = [1u8, 2, 3];
        let kept = trim_to_even_edges(&mut rects, Some(&mut quality), 1413, 1001);
        assert_eq!(kept, 2, "a região só na coluna ímpar sai da lista");
        assert_eq!((rects[0].right, rects[0].bottom), (701, 9));
        assert_eq!((rects[1].right, rects[1].bottom), (1412, 1000));
        assert_eq!(quality[..kept], [1, 3]);
    }

    #[test]
    fn even_screen_regions_are_untouched() {
        let mut rects = [rect16(0, 0, 1412, 1002), rect16(10, 10, 21, 33)];
        assert_eq!(trim_to_even_edges::<u8>(&mut rects, None, 1412, 1002), 2);
        assert_eq!((rects[1].right, rects[1].bottom), (21, 33));
    }

    #[test]
    fn copy_region_is_contiguous_with_opaque_alpha() {
        // Superfície 4x2, stride com folga de 8 bytes por linha.
        let stride = 4 * 4 + 8;
        let mut pixels = vec![0u8; stride * 2];
        for (i, byte) in pixels.iter_mut().enumerate() {
            *byte = u8::try_from(i % 251).unwrap();
        }
        let rect = Rect {
            x: 1,
            y: 1,
            width: 2,
            height: 1,
        };
        let region = copy_region(&pixels, stride, rect);
        assert_eq!(region.pixels.len(), 8);
        assert_eq!(&region.pixels[..3], &pixels[stride + 4..stride + 7]);
        assert!(region.pixels.chunks(4).all(|p| p[3] == 0xFF));
    }
}
