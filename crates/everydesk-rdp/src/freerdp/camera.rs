//! Plugin de canal dinâmico do MS-RDPECAM (T-243). O FreeRDP do sistema vem sem o `rdpecam`, e o
//! provedor de addins (`audio::provider`) entrega este no lugar. O protocolo fica em `crate::camera`;
//! aqui só a ligação com os canais: o de enumeração anuncia a câmera do perfil, e o canal dela responde
//! ao servidor. Os callbacks vêm da thread do `drdynvc`; os quadros saem da thread da câmera, e o
//! `Write` do FreeRDP aceita isso (o `rdpecam` do próprio FreeRDP faz igual).

use std::cell::Cell;
use std::ffi::CStr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use freerdp_sys as sys;

use super::context::shared_of;
use super::session::{Shared, lock};
use crate::camera::{self, Device, Enumerator, Source, Wire};
use crate::{ChannelId, ChannelState};

pub(crate) const PLUGIN: &str = "everydesk-camera";
pub(super) const PLUGIN_C: &CStr = c"everydesk-camera";
const ENUMERATOR_C: &CStr = c"RDCamera_Device_Enumerator";
const DEVICE_C: &CStr = c"RDCamera_Device_0";
const OK: sys::UINT = sys::CHANNEL_RC_OK;
const FAILED: sys::UINT = sys::CHANNEL_RC_INITIALIZATION_ERROR;

thread_local! {
    /// Canal em que esta thread está no meio de um `Write`. O FreeRDP fecha o canal de dentro do
    /// `Write` que falha, na thread que escrevia, e o `OnClose` aí não pode esperar a trava que a
    /// própria thread segura.
    static WRITING: Cell<*const ChannelWire> = const { Cell::new(std::ptr::null()) };
}

/// O plugin; `iface` vem primeiro, que é o que o FreeRDP conhece. Só a thread do `drdynvc` mexe nele.
#[repr(C)]
struct Plugin {
    iface: sys::IWTSPlugin,
    manager: *mut sys::IWTSVirtualChannelManager,
    /// Nulo fora de uma sessão nossa; quando não, vive mais que o contexto e que este plugin.
    shared: *const Shared,
    enumerator: *mut Listener,
    device: *mut Listener,
    /// Versão combinada no canal de enumeração, em que o canal da câmera fala.
    version: u8,
    /// A câmera anunciada, que o canal dela usa sem abrir de novo.
    announced: Option<Box<dyn Source>>,
    /// Um canal de câmera por vez; o canal desfeito devolve a vez sem tocar no plugin.
    device_open: Arc<AtomicBool>,
}

impl Plugin {
    fn report(&self, state: ChannelState) {
        // SAFETY: invariante de `shared`.
        if let Some(shared) = unsafe { self.shared.as_ref() } {
            shared.set_channel_state(ChannelId::Camera, state);
        }
    }

    fn open_camera(&self) -> Option<Box<dyn Source>> {
        // SAFETY: invariante de `shared`.
        let shared = unsafe { self.shared.as_ref() };
        camera::open(shared.and_then(|s| s.camera.as_ref()).map(|c| c.0.as_str()))
    }
}

#[repr(C)]
struct Listener {
    iface: sys::IWTSListenerCallback,
    plugin: *mut Plugin,
    device: bool,
}

/// Um canal aberto. O `iface` vem primeiro: é o ponteiro que o FreeRDP guarda e devolve nos
/// callbacks, e ele vale uma referência do `Arc`. Cada callback segura outra enquanto roda, e um
/// canal fechado de dentro de um `Write` só se desfaz quando o callback que escrevia termina.
#[repr(C)]
struct Channel {
    iface: sys::IWTSVirtualChannelCallback,
    plugin: *mut Plugin,
    wire: Arc<ChannelWire>,
    role: Mutex<Role>,
}

// SAFETY: o `plugin` só é usado na thread do `drdynvc`, e o `iface` só é lido; o resto já é
// `Send + Sync`. Outra thread no máximo desfaz o canal (ver `on_close`), sem tocar no plugin.
unsafe impl Send for Channel {}
// SAFETY: idem.
unsafe impl Sync for Channel {}

enum Role {
    Enumerator(Enumerator),
    /// Os campos saem na ordem: a câmera desliga antes de a vez voltar.
    Device {
        device: Device,
        _turn: Turn,
    },
}

/// A vez do único canal de câmera.
struct Turn(Arc<AtomicBool>);

impl Turn {
    fn take(flag: &Arc<AtomicBool>) -> Option<Self> {
        (!flag.swap(true, Ordering::AcqRel)).then(|| Self(Arc::clone(flag)))
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[derive(Clone, Copy)]
struct ChannelPtr(*mut sys::IWTSVirtualChannel);

// SAFETY: o ponteiro só é usado sob a trava do `ChannelWire`, e o FreeRDP aceita `Write` de outra
// thread até o `OnClose`, que tira o ponteiro dali antes de voltar.
unsafe impl Send for ChannelPtr {}

struct ChannelWire {
    channel: Mutex<Option<ChannelPtr>>,
    closed: AtomicBool,
}

impl ChannelWire {
    fn new(channel: *mut sys::IWTSVirtualChannel) -> Self {
        Self {
            channel: Mutex::new(Some(ChannelPtr(channel))),
            closed: AtomicBool::new(false),
        }
    }

    /// Depois disto nenhum `Write` usa o canal, que o FreeRDP libera na volta do `OnClose`.
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        if WRITING.get() != std::ptr::from_ref(self) {
            // Espera o `Write` que outra thread tenha em curso.
            lock(&self.channel).take();
        }
        // Senão o fechamento veio de dentro do `Write` desta thread, e o `send` solta o canal na volta.
    }
}

impl Wire for ChannelWire {
    fn send(&self, bytes: &[u8]) -> bool {
        let mut guard = lock(&self.channel);
        let Some(ChannelPtr(channel)) = *guard else {
            return false;
        };
        let Ok(size) = sys::ULONG::try_from(bytes.len()) else {
            return false;
        };
        // SAFETY: canal vivo enquanto o ponteiro está aqui (ver `close`).
        let Some(write) = (unsafe { (*channel).Write }) else {
            return false;
        };
        let outer = WRITING.replace(std::ptr::from_ref(self));
        // SAFETY: como acima; o FreeRDP copia os bytes antes de voltar.
        let rc = unsafe { write(channel, size, bytes.as_ptr(), std::ptr::null_mut()) };
        WRITING.set(outer);
        if self.closed.load(Ordering::Acquire) {
            guard.take();
        }
        rc == OK
    }
}

/// Pânico não atravessa para o C: vira o código de erro do callback.
fn guarded(fallback: sys::UINT, f: impl FnOnce() -> sys::UINT) -> sys::UINT {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| {
        tracing::error!("falha interna no plugin da câmera");
        fallback
    })
}

/// `DVCPluginEntry`, que o provedor de addins devolve ao `drdynvc`.
pub(super) unsafe extern "C" fn entry(points: *mut sys::IDRDYNVC_ENTRY_POINTS) -> sys::UINT {
    // SAFETY: o `drdynvc` passa os pontos de entrada válidos durante a chamada.
    guarded(FAILED, || unsafe {
        let Some(api) = points.as_ref() else {
            return FAILED;
        };
        let (Some(get_plugin), Some(register), Some(context)) =
            (api.GetPlugin, api.RegisterPlugin, api.GetRdpContext)
        else {
            return FAILED;
        };
        if !get_plugin(points, PLUGIN_C.as_ptr()).is_null() {
            return sys::CHANNEL_RC_ALREADY_INITIALIZED;
        }
        let plugin = Box::into_raw(Box::new(Plugin {
            iface: sys::IWTSPlugin {
                Initialize: Some(initialize),
                Connected: Some(nothing),
                Disconnected: Some(disconnected),
                Terminated: Some(terminated),
                Attached: Some(nothing),
                Detached: Some(nothing),
                pInterface: std::ptr::null_mut(),
            },
            manager: std::ptr::null_mut(),
            shared: shared_of(context(points)).map_or(std::ptr::null(), std::ptr::from_ref),
            enumerator: std::ptr::null_mut(),
            device: std::ptr::null_mut(),
            version: everydesk_rdpecam::MAX_VERSION,
            announced: None,
            device_open: Arc::new(AtomicBool::new(false)),
        }));
        let rc = register(points, PLUGIN_C.as_ptr(), plugin.cast());
        if rc != OK {
            drop(Box::from_raw(plugin));
        }
        rc
    })
}

unsafe extern "C" fn nothing(_plugin: *mut sys::IWTSPlugin) -> sys::UINT {
    OK
}

unsafe extern "C" fn disconnected(_plugin: *mut sys::IWTSPlugin, _code: sys::DWORD) -> sys::UINT {
    OK
}

/// # Safety
/// `plugin` vivo, entre `Initialize` e `Terminated`, já com o gerenciador.
unsafe fn listen(plugin: *mut Plugin, name: &CStr, device: bool) -> Option<*mut Listener> {
    // SAFETY: garantido pelo chamador; o gerenciador é o que o `drdynvc` deu no `Initialize`.
    unsafe {
        let manager = (*plugin).manager;
        let create = manager.as_ref()?.CreateListener?;
        let listener = Box::into_raw(Box::new(Listener {
            iface: sys::IWTSListenerCallback {
                OnNewChannelConnection: Some(new_channel),
                pInterface: std::ptr::null_mut(),
            },
            plugin,
            device,
        }));
        let mut handle = std::ptr::null_mut();
        if create(
            manager,
            name.as_ptr(),
            0,
            &raw mut (*listener).iface,
            &raw mut handle,
        ) != OK
        {
            drop(Box::from_raw(listener));
            return None;
        }
        Some(listener)
    }
}

unsafe extern "C" fn initialize(
    plugin: *mut sys::IWTSPlugin,
    manager: *mut sys::IWTSVirtualChannelManager,
) -> sys::UINT {
    // SAFETY: `plugin` é o `Plugin` registrado em `entry`.
    guarded(FAILED, || unsafe {
        let plugin = plugin.cast::<Plugin>();
        (*plugin).manager = manager;
        match listen(plugin, ENUMERATOR_C, false) {
            Some(listener) => {
                (*plugin).enumerator = listener;
                OK
            }
            None => FAILED,
        }
    })
}

unsafe extern "C" fn terminated(plugin: *mut sys::IWTSPlugin) -> sys::UINT {
    // SAFETY: o `drdynvc` encerra o plugin uma vez, depois de fechar os canais; os listeners dele não
    // chamam mais nada.
    guarded(OK, || unsafe {
        let plugin = Box::from_raw(plugin.cast::<Plugin>());
        for listener in [plugin.enumerator, plugin.device] {
            if !listener.is_null() {
                drop(Box::from_raw(listener));
            }
        }
        OK
    })
}

unsafe extern "C" fn new_channel(
    callback: *mut sys::IWTSListenerCallback,
    channel: *mut sys::IWTSVirtualChannel,
    _data: *mut sys::BYTE,
    accept: *mut sys::BOOL,
    result: *mut *mut sys::IWTSVirtualChannelCallback,
) -> sys::UINT {
    // SAFETY: `callback` é um `Listener` deste plugin; `accept` e `result` são graváveis.
    guarded(FAILED, || unsafe {
        *accept = 0;
        let listener = &*callback.cast::<Listener>();
        let plugin = &mut *listener.plugin;
        let wire = Arc::new(ChannelWire::new(channel));
        let role = if listener.device {
            let Some(turn) = Turn::take(&plugin.device_open) else {
                return OK;
            };
            // A anunciada; num canal reaberto, de novo a do perfil, que pode ter mudado de lugar.
            let Some(source) = plugin.announced.take().or_else(|| plugin.open_camera()) else {
                tracing::warn!("a câmera anunciada ao host não abriu");
                return OK;
            };
            let device = Device::new(plugin.version, source, Arc::clone(&wire) as Arc<dyn Wire>);
            Role::Device {
                device,
                _turn: turn,
            }
        } else {
            // O servidor abrir a enumeração é o aceite dele à câmera.
            plugin.report(ChannelState::Negotiated);
            Role::Enumerator(Enumerator::default())
        };
        let state = Arc::new(Channel {
            iface: sys::IWTSVirtualChannelCallback {
                OnDataReceived: Some(on_data),
                OnOpen: Some(on_open),
                OnClose: Some(on_close),
                pInterface: std::ptr::null_mut(),
            },
            plugin: listener.plugin,
            wire,
            role: Mutex::new(role),
        });
        *result = Arc::into_raw(state).cast_mut().cast();
        *accept = 1;
        OK
    })
}

/// # Safety
/// `callback` é um `Channel` de `new_channel` ainda sem `OnClose`.
unsafe fn channel_of(callback: *mut sys::IWTSVirtualChannelCallback) -> Arc<Channel> {
    let channel = callback.cast::<Channel>().cast_const();
    // SAFETY: garantido pelo chamador; a referência a mais é a do callback.
    unsafe {
        Arc::increment_strong_count(channel);
        Arc::from_raw(channel)
    }
}

/// A mensagem vai do cursor ao fim do stream.
///
/// # Safety
/// `data` é nulo ou um stream do `drdynvc` válido durante o callback.
unsafe fn payload<'a>(data: *mut sys::wStream) -> Option<&'a [u8]> {
    // SAFETY: garantido pelo chamador.
    let stream = unsafe { data.as_ref() }?;
    let start = stream.pointer.addr().checked_sub(stream.buffer.addr())?;
    let size = stream.length.checked_sub(start)?;
    if stream.pointer.is_null() {
        return None;
    }
    // SAFETY: `pointer..pointer+size` fica dentro do buffer do stream.
    Some(unsafe { std::slice::from_raw_parts(stream.pointer, size) })
}

unsafe extern "C" fn on_open(callback: *mut sys::IWTSVirtualChannelCallback) -> sys::UINT {
    // SAFETY: `callback` de `new_channel`, antes do `OnClose`.
    guarded(OK, || unsafe {
        let channel = channel_of(callback);
        if matches!(*lock(&channel.role), Role::Enumerator(_)) {
            Enumerator::hello(channel.wire.as_ref());
        }
        OK
    })
}

unsafe extern "C" fn on_data(
    callback: *mut sys::IWTSVirtualChannelCallback,
    data: *mut sys::wStream,
) -> sys::UINT {
    // SAFETY: `callback` como em `on_open`; o plugin vive enquanto houver canal dele.
    guarded(OK, || unsafe {
        let channel = channel_of(callback);
        let Some(payload) = payload(data) else {
            return OK;
        };
        let mut role = lock(&channel.role);
        match &mut *role {
            Role::Enumerator(enumerator) => {
                if let Some(version) = enumerator.on_data(payload) {
                    announce(&mut *channel.plugin, &channel.wire, version);
                }
            }
            Role::Device { device, .. } => device.on_data(payload),
        }
        OK
    })
}

/// Versão combinada: o canal da câmera passa a existir, e ela é anunciada com o nome que tem aqui.
fn announce(plugin: &mut Plugin, wire: &ChannelWire, version: u8) {
    plugin.version = version;
    let Some(source) = plugin.open_camera() else {
        tracing::warn!("nenhuma câmera disponível para o host");
        plugin.report(ChannelState::Failed {
            detail: "nenhuma câmera disponível".to_owned(),
        });
        return;
    };
    if plugin.device.is_null() {
        // SAFETY: plugin vivo e inicializado, num callback de canal dele.
        match unsafe { listen(plugin, DEVICE_C, true) } {
            Some(listener) => plugin.device = listener,
            None => {
                tracing::warn!("o FreeRDP recusou o canal da câmera");
                return;
            }
        }
    }
    Enumerator::announce(wire, version, &source.name());
    plugin.announced = Some(source);
    tracing::info!(version, "câmera anunciada ao host");
}

unsafe extern "C" fn on_close(callback: *mut sys::IWTSVirtualChannelCallback) -> sys::UINT {
    // SAFETY: último callback do canal: a referência do FreeRDP volta e sai aqui. Se o fechamento veio
    // de dentro de um `Write` noutro callback, a referência dele segura o canal até lá.
    guarded(OK, || unsafe {
        let channel = Arc::from_raw(callback.cast::<Channel>().cast_const());
        // Primeiro o canal, que nenhum quadro passe dele; a câmera desliga quando o `Channel` se desfaz.
        channel.wire.close();
        OK
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_names_match_the_protocol() {
        assert_eq!(
            ENUMERATOR_C.to_str(),
            Ok(everydesk_rdpecam::ENUMERATOR_CHANNEL)
        );
        assert_eq!(DEVICE_C.to_str(), Ok(camera::DEVICE_CHANNEL));
        assert_eq!(PLUGIN_C.to_str(), Ok(PLUGIN));
    }

    thread_local! {
        static CLOSING: Cell<*const ChannelWire> = const { Cell::new(std::ptr::null()) };
    }

    /// Como o FreeRDP quando o envio falha: fecha o canal de dentro do `Write`.
    unsafe extern "C" fn write_and_close(
        _channel: *mut sys::IWTSVirtualChannel,
        _size: sys::ULONG,
        _bytes: *const sys::BYTE,
        _reserved: *mut std::ffi::c_void,
    ) -> sys::UINT {
        // SAFETY: o teste aponta `CLOSING` para o canal vivo que está escrevendo.
        unsafe { (*CLOSING.get()).close() };
        sys::CHANNEL_RC_BAD_CHANNEL
    }

    #[test]
    fn a_channel_closed_inside_its_own_write_lets_go_without_waiting() {
        let mut iface = sys::IWTSVirtualChannel {
            Write: Some(write_and_close),
            Close: None,
        };
        let wire = ChannelWire::new(&raw mut iface);
        CLOSING.set(&raw const wire);
        assert!(!wire.send(b"quadro"));
        assert!(lock(&wire.channel).is_none());
        assert!(!wire.send(b"quadro"));
    }

    #[test]
    fn only_one_camera_channel_at_a_time() {
        let flag = Arc::new(AtomicBool::new(false));
        let turn = Turn::take(&flag).expect("primeira vez");
        assert!(Turn::take(&flag).is_none());
        drop(turn);
        assert!(Turn::take(&flag).is_some());
    }

    #[test]
    fn the_payload_starts_at_the_cursor() {
        let mut bytes = *b"cabecalho+mensagem";
        let buffer = bytes.as_mut_ptr();
        let mut stream = sys::wStream {
            buffer,
            pointer: buffer.wrapping_add(10),
            length: bytes.len(),
            ..Default::default()
        };
        // SAFETY: stream montado sobre `bytes`, vivo no teste.
        assert_eq!(unsafe { payload(&raw mut stream) }, Some(&b"mensagem"[..]));
        stream.length = 4;
        // SAFETY: idem; o cursor além do fim não vira leitura.
        assert_eq!(unsafe { payload(&raw mut stream) }, None);
        // SAFETY: nulo é aceito.
        assert_eq!(unsafe { payload(std::ptr::null_mut()) }, None);
    }

    #[test]
    fn panics_become_error_codes() {
        assert_eq!(guarded(FAILED, || panic!("teste")), FAILED);
    }
}
