//! Microfone com mudo que não fecha o canal (T-107). O `audin` carrega o subsistema
//! `everydesk`, que embrulha o subsistema nativo (PulseAudio, ALSA...) e troca os pacotes por
//! silêncio enquanto a sessão está muda: o host continua vendo o dispositivo aberto e os
//! aplicativos de chamada não quebram, mas nada do microfone sai da máquina.

#[cfg(not(feature = "testing"))]
use std::cell::Cell;
use std::ffi::{CStr, c_char, c_void};
use std::sync::atomic::Ordering;
use std::sync::{Mutex, MutexGuard, PoisonError};

use freerdp_sys as sys;

use super::context::shared_of;
use super::session::Shared;

pub(crate) const SUBSYSTEM: &str = "everydesk";
const SUBSYSTEM_C: &CStr = c"everydesk";
#[cfg(not(feature = "testing"))]
const NATIVE: [&CStr; 4] = [c"pulse", c"alsa", c"oss", c"sndio"];

static PROVIDER_LOCK: Mutex<()> = Mutex::new(());

pub(super) fn provider_lock() -> MutexGuard<'static, ()> {
    PROVIDER_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// O provedor de addins do FreeRDP é global e cada contexto novo reinstala o padrão; por isso o
/// registro acontece logo depois de cada criação de contexto, sob [`provider_lock`].
pub(super) fn register_provider() {
    // SAFETY: troca o ponteiro global de provedor; o nosso delega todo o resto ao padrão.
    unsafe {
        sys::freerdp_register_addin_provider(Some(provider), 0);
    }
}

unsafe extern "C" fn provider(
    name: sys::LPCSTR,
    subsystem: sys::LPCSTR,
    kind: sys::LPCSTR,
    flags: sys::DWORD,
) -> sys::PVIRTUALCHANNELENTRY {
    // SAFETY: nomes são strings C do FreeRDP (ou nulos) válidas durante a chamada.
    unsafe {
        if is(name, c"audin") && is(subsystem, SUBSYSTEM_C) {
            let entry: unsafe extern "C" fn(sys::PFREERDP_AUDIN_DEVICE_ENTRY_POINTS) -> sys::UINT =
                audin_entry;
            // O FreeRDP converte o ponteiro genérico de volta para o tipo do subsistema do audin.
            return std::mem::transmute::<
                unsafe extern "C" fn(sys::PFREERDP_AUDIN_DEVICE_ENTRY_POINTS) -> sys::UINT,
                sys::PVIRTUALCHANNELENTRY,
            >(entry);
        }
        // Só a pedido do `drdynvc`: num carregador estático a assinatura seria outra.
        if is(name, super::camera::PLUGIN_C)
            && subsystem.is_null()
            && flags & sys::FREERDP_ADDIN_CHANNEL_DYNAMIC != 0
        {
            let entry: unsafe extern "C" fn(*mut sys::IDRDYNVC_ENTRY_POINTS) -> sys::UINT =
                super::camera::entry;
            // O `drdynvc` converte o ponteiro genérico de volta para `PDVC_PLUGIN_ENTRY`.
            return std::mem::transmute::<
                unsafe extern "C" fn(*mut sys::IDRDYNVC_ENTRY_POINTS) -> sys::UINT,
                sys::PVIRTUALCHANNELENTRY,
            >(entry);
        }
        sys::freerdp_channels_load_static_addin_entry(name, subsystem, kind, flags)
    }
}

unsafe fn is(value: *const c_char, expected: &CStr) -> bool {
    // SAFETY: string C válida ou nula, garantido pelo chamador.
    !value.is_null() && unsafe { CStr::from_ptr(value) } == expected
}

#[cfg(not(feature = "testing"))]
thread_local! {
    static CAPTURED: Cell<*mut sys::IAudinDevice> = const { Cell::new(std::ptr::null_mut()) };
}

/// Dispositivo que embrulha o nativo. `iface` vem primeiro: o FreeRDP só conhece esse prefixo.
#[repr(C)]
struct MuteDevice {
    iface: sys::IAudinDevice,
    inner: *mut sys::IAudinDevice,
    receive: sys::AudinReceive,
    user_data: *mut c_void,
    shared: *const Shared,
    silence: Vec<u8>,
}

unsafe extern "C" fn audin_entry(points: sys::PFREERDP_AUDIN_DEVICE_ENTRY_POINTS) -> sys::UINT {
    // SAFETY: o audin passa os pontos de entrada válidos durante a chamada.
    unsafe {
        let points = &*points;
        let Some(register) = points.pRegisterAudinDevice else {
            return sys::CHANNEL_RC_INITIALIZATION_ERROR;
        };
        let shared = shared_of(points.rdpcontext).map_or(std::ptr::null(), |s| s as *const Shared);
        let Some(inner) = inner_device(points) else {
            return sys::CHANNEL_RC_INITIALIZATION_ERROR;
        };
        let device = Box::into_raw(Box::new(MuteDevice {
            iface: sys::IAudinDevice {
                Open: Some(device_open),
                FormatSupported: Some(device_format_supported),
                SetFormat: Some(device_set_format),
                Close: Some(device_close),
                Free: Some(device_free),
            },
            inner,
            receive: None,
            user_data: std::ptr::null_mut(),
            shared,
            silence: Vec::new(),
        }));
        let rc = register(points.plugin, device.cast());
        if rc != sys::CHANNEL_RC_OK {
            device_free(device.cast());
        }
        rc
    }
}

/// O primeiro subsistema nativo que carregar.
#[cfg(not(feature = "testing"))]
unsafe fn inner_device(
    points: &sys::FREERDP_AUDIN_DEVICE_ENTRY_POINTS,
) -> Option<*mut sys::IAudinDevice> {
    // SAFETY: pontos de entrada válidos durante a chamada, garantido pelo chamador.
    NATIVE
        .into_iter()
        .find_map(|native| unsafe { load_native(points, native) })
}

/// Teste nunca abre o microfone da máquina: no lugar do nativo, um tom (`tone`).
#[cfg(feature = "testing")]
unsafe fn inner_device(
    _: &sys::FREERDP_AUDIN_DEVICE_ENTRY_POINTS,
) -> Option<*mut sys::IAudinDevice> {
    Some(tone::device())
}

/// Carrega o subsistema nativo e captura o dispositivo que ele registraria no audin.
#[cfg(not(feature = "testing"))]
unsafe fn load_native(
    points: &sys::FREERDP_AUDIN_DEVICE_ENTRY_POINTS,
    native: &CStr,
) -> Option<*mut sys::IAudinDevice> {
    // SAFETY: o ponteiro genérico devolvido para ("audin", nativo) é a entrada de um
    // subsistema do audin, com a assinatura de `PFREERDP_AUDIN_DEVICE_ENTRY`.
    unsafe {
        let generic = sys::freerdp_channels_load_static_addin_entry(
            c"audin".as_ptr(),
            native.as_ptr(),
            std::ptr::null(),
            0,
        )?;
        let entry = std::mem::transmute::<
            unsafe extern "C" fn(sys::PCHANNEL_ENTRY_POINTS) -> sys::BOOL,
            unsafe extern "C" fn(sys::PFREERDP_AUDIN_DEVICE_ENTRY_POINTS) -> sys::UINT,
        >(generic);
        let mut inner_points = *points;
        inner_points.pRegisterAudinDevice = Some(capture_device);
        CAPTURED.with(|c| c.set(std::ptr::null_mut()));
        let rc = entry(&mut inner_points);
        let device = CAPTURED.with(|c| c.replace(std::ptr::null_mut()));
        if rc != sys::CHANNEL_RC_OK || device.is_null() {
            if !device.is_null()
                && let Some(free) = (*device).Free
            {
                free(device);
            }
            return None;
        }
        Some(device)
    }
}

#[cfg(not(feature = "testing"))]
unsafe extern "C" fn capture_device(
    _plugin: *mut sys::IWTSPlugin,
    device: *mut sys::IAudinDevice,
) -> sys::UINT {
    CAPTURED.with(|c| c.set(device));
    sys::CHANNEL_RC_OK
}

unsafe extern "C" fn device_open(
    device: *mut sys::IAudinDevice,
    receive: sys::AudinReceive,
    user_data: *mut c_void,
) -> sys::UINT {
    // SAFETY: `device` é o `MuteDevice` registrado em `audin_entry`.
    unsafe {
        let mute = &mut *device.cast::<MuteDevice>();
        mute.receive = receive;
        mute.user_data = user_data;
        match (*mute.inner).Open {
            Some(open) => open(mute.inner, Some(filter_receive), device.cast()),
            None => sys::CHANNEL_RC_INITIALIZATION_ERROR,
        }
    }
}

/// Pacote do dispositivo nativo: repassa como veio ou, no mudo, como silêncio do mesmo tamanho.
unsafe extern "C" fn filter_receive(
    format: *const sys::AUDIO_FORMAT,
    data: *const sys::BYTE,
    size: usize,
    user_data: *mut c_void,
) -> sys::UINT {
    // SAFETY: `user_data` é o `MuteDevice` passado em `device_open`; o pacote tem `size` bytes.
    unsafe {
        let mute = &mut *user_data.cast::<MuteDevice>();
        let Some(receive) = mute.receive else {
            return sys::CHANNEL_RC_OK;
        };
        let enabled = mute
            .shared
            .as_ref()
            .is_none_or(|s| s.mic_enabled.load(Ordering::Relaxed));
        if enabled {
            return receive(format, data, size, mute.user_data);
        }
        // PCM de 8 bits é sem sinal: o silêncio é 0x80; nos demais tamanhos, zero.
        let fill = if !format.is_null() && (*format).wBitsPerSample == 8 {
            0x80
        } else {
            0
        };
        mute.silence.clear();
        mute.silence.resize(size, fill);
        receive(format, mute.silence.as_ptr(), size, mute.user_data)
    }
}

unsafe extern "C" fn device_format_supported(
    device: *mut sys::IAudinDevice,
    format: *const sys::AUDIO_FORMAT,
) -> sys::BOOL {
    // SAFETY: delega ao dispositivo nativo embrulhado.
    unsafe {
        let mute = &*device.cast::<MuteDevice>();
        match (*mute.inner).FormatSupported {
            Some(supported) => supported(mute.inner, format),
            None => 0,
        }
    }
}

unsafe extern "C" fn device_set_format(
    device: *mut sys::IAudinDevice,
    format: *const sys::AUDIO_FORMAT,
    frames: sys::UINT32,
) -> sys::UINT {
    // SAFETY: delega ao dispositivo nativo embrulhado.
    unsafe {
        let mute = &*device.cast::<MuteDevice>();
        match (*mute.inner).SetFormat {
            Some(set) => set(mute.inner, format, frames),
            None => sys::CHANNEL_RC_INITIALIZATION_ERROR,
        }
    }
}

unsafe extern "C" fn device_close(device: *mut sys::IAudinDevice) -> sys::UINT {
    // SAFETY: delega ao dispositivo nativo embrulhado.
    unsafe {
        let mute = &*device.cast::<MuteDevice>();
        match (*mute.inner).Close {
            Some(close) => close(mute.inner),
            None => sys::CHANNEL_RC_OK,
        }
    }
}

unsafe extern "C" fn device_free(device: *mut sys::IAudinDevice) -> sys::UINT {
    // SAFETY: último uso: libera o nativo e devolve a caixa criada em `audin_entry`.
    unsafe {
        let mute = Box::from_raw(device.cast::<MuteDevice>());
        if !mute.inner.is_null()
            && let Some(free) = (*mute.inner).Free
        {
            free(mute.inner);
        }
    }
    sys::CHANNEL_RC_OK
}

/// Dispositivo do build de teste: tom de 1 kHz em meia escala, no ritmo do relógio e no formato que o
/// audin pedir. O servidor de teste confere o tom do outro lado (SPEC §6.18).
#[cfg(feature = "testing")]
mod tone {
    use std::f32::consts::TAU;
    use std::ffi::c_void;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use freerdp_sys as sys;

    const WAVE_FORMAT_PCM: u16 = 0x0001;
    const HZ: f32 = 1000.0;
    const PEAK: f32 = 16384.0;

    type Receive = unsafe extern "C" fn(
        *const sys::AUDIO_FORMAT,
        *const sys::BYTE,
        usize,
        *mut c_void,
    ) -> sys::UINT;

    #[repr(C)]
    struct Tone {
        iface: sys::IAudinDevice,
        format: sys::AUDIO_FORMAT,
        frames: u32,
        playing: Option<(Arc<AtomicBool>, JoinHandle<()>)>,
    }

    pub(super) fn device() -> *mut sys::IAudinDevice {
        Box::into_raw(Box::new(Tone {
            iface: sys::IAudinDevice {
                Open: Some(open),
                FormatSupported: Some(supported),
                SetFormat: Some(set_format),
                Close: Some(close),
                Free: Some(free),
            },
            format: sys::AUDIO_FORMAT::default(),
            frames: 0,
            playing: None,
        }))
        .cast()
    }

    unsafe extern "C" fn supported(
        _: *mut sys::IAudinDevice,
        format: *const sys::AUDIO_FORMAT,
    ) -> sys::BOOL {
        // SAFETY: formato válido durante a chamada.
        let format = unsafe { &*format };
        sys::BOOL::from(
            format.wFormatTag == WAVE_FORMAT_PCM
                && format.wBitsPerSample == 16
                && matches!(format.nChannels, 1 | 2),
        )
    }

    unsafe extern "C" fn set_format(
        device: *mut sys::IAudinDevice,
        format: *const sys::AUDIO_FORMAT,
        frames: sys::UINT32,
    ) -> sys::UINT {
        // SAFETY: `device` é o `Tone` de `device()`; o formato vale durante a chamada.
        let tone = unsafe { &mut *device.cast::<Tone>() };
        tone.format = unsafe { *format };
        // PCM não tem dados extras, e o ponteiro do audin não vale depois da chamada.
        tone.format.cbSize = 0;
        tone.format.data = std::ptr::null_mut();
        tone.frames = frames;
        sys::CHANNEL_RC_OK
    }

    /// Para onde vai o tom: o `receive` e o contexto que o audin passou no `Open`.
    struct Target {
        receive: Receive,
        user_data: *mut c_void,
        format: sys::AUDIO_FORMAT,
    }

    // SAFETY: o audin aceita o `receive` de outra thread, como a do PulseAudio, e o `Close` espera esta
    // thread acabar antes de o contexto sumir.
    unsafe impl Send for Target {}

    unsafe extern "C" fn open(
        device: *mut sys::IAudinDevice,
        receive: sys::AudinReceive,
        user_data: *mut c_void,
    ) -> sys::UINT {
        // SAFETY: `device` é o `Tone` de `device()`.
        let tone = unsafe { &mut *device.cast::<Tone>() };
        let Some(receive) = receive else {
            return sys::CHANNEL_RC_INITIALIZATION_ERROR;
        };
        stop(tone);
        let playing = Arc::new(AtomicBool::new(true));
        let target = Target {
            receive,
            user_data,
            format: tone.format,
        };
        let frames = tone.frames;
        let thread = std::thread::Builder::new()
            .name("tom-do-microfone".into())
            .spawn({
                let playing = Arc::clone(&playing);
                move || play(&target, frames, &playing)
            });
        match thread {
            Ok(thread) => {
                tone.playing = Some((playing, thread));
                sys::CHANNEL_RC_OK
            }
            Err(_) => sys::CHANNEL_RC_INITIALIZATION_ERROR,
        }
    }

    fn play(target: &Target, frames: u32, playing: &AtomicBool) {
        let rate = target.format.nSamplesPerSec;
        let channels = usize::from(target.format.nChannels);
        let period = Duration::from_secs_f64(f64::from(frames) / f64::from(rate));
        let step = TAU * HZ / rate as f32;
        let mut phase = 0.0_f32;
        let mut pcm = Vec::with_capacity(frames as usize * channels * 2);
        let mut next = Instant::now();
        while playing.load(Ordering::Acquire) {
            pcm.clear();
            for _ in 0..frames {
                let sample = ((phase.sin() * PEAK) as i16).to_le_bytes();
                phase = (phase + step) % TAU;
                for _ in 0..channels {
                    pcm.extend_from_slice(&sample);
                }
            }
            // SAFETY: ver `Target`.
            let rc = unsafe {
                (target.receive)(&target.format, pcm.as_ptr(), pcm.len(), target.user_data)
            };
            if rc != sys::CHANNEL_RC_OK {
                return;
            }
            next += period;
            if let Some(wait) = next.checked_duration_since(Instant::now()) {
                std::thread::sleep(wait);
            }
        }
    }

    fn stop(tone: &mut Tone) {
        if let Some((playing, thread)) = tone.playing.take() {
            playing.store(false, Ordering::Release);
            let _ = thread.join();
        }
    }

    unsafe extern "C" fn close(device: *mut sys::IAudinDevice) -> sys::UINT {
        // SAFETY: `device` é o `Tone` de `device()`.
        stop(unsafe { &mut *device.cast::<Tone>() });
        sys::CHANNEL_RC_OK
    }

    unsafe extern "C" fn free(device: *mut sys::IAudinDevice) -> sys::UINT {
        // SAFETY: último uso: devolve a caixa criada em `device()`.
        let mut tone = unsafe { Box::from_raw(device.cast::<Tone>()) };
        stop(&mut tone);
        sys::CHANNEL_RC_OK
    }
}
