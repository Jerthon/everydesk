//! ABI C mínima consumida pelo Dart (`dart:ffi`) e pelos runners nativos (ADR-006, T-112).
//!
//! Comandos entram e saem como JSON por uma única função (`ed_call`), então o contrato com o Dart
//! cresce sem mexer na ABI e sem gerador de código com versão acoplada dos dois lados. Quadros de
//! vídeo nunca passam por JSON: os runners leem os buffers da textura direto pelas funções
//! `ed_texture_*`. Este é o único módulo com `unsafe`, porque fronteira C exige ponteiros crus.
#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use crate::api::{self, FfiError, FfiMouseButton};

/// Muda quando alguma assinatura `extern "C"` muda; o Dart recusa biblioteca de outra versão.
pub const ABI_VERSION: u32 = 1;

/// Quadro RGBA emprestado ao runner; `data` vale até a próxima aquisição ou `ed_texture_close`.
#[repr(C)]
#[derive(Debug)]
pub struct EdPixelBuffer {
    pub data: *const u8,
    pub width: u32,
    pub height: u32,
    pub seq: u64,
}

#[repr(C)]
#[derive(Debug)]
pub struct EdFrameInfo {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub seq: u64,
}

#[unsafe(no_mangle)]
pub extern "C" fn ed_abi_version() -> u32 {
    ABI_VERSION
}

/// Executa `{"method": ..., "args": {...}}` e devolve `{"ok": ...}` ou `{"error": {...}}`.
///
/// # Safety
/// `request` deve ser nulo ou apontar para uma string C UTF-8 terminada em zero. A string devolvida
/// deve ser liberada com [`ed_string_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ed_call(request: *const c_char) -> *mut c_char {
    let response = if request.is_null() {
        error_value(&FfiError::invalid("requisição nula"))
    } else {
        // SAFETY: contrato da função: ponteiro não nulo para string C válida durante a chamada.
        let text = unsafe { CStr::from_ptr(request) };
        match text.to_str() {
            Ok(text) => guarded(|| handle(text)),
            Err(_) => error_value(&FfiError::invalid("requisição não é UTF-8")),
        }
    };
    into_c_string(&response)
}

/// Bloqueia até `timeout_ms` esperando eventos; chamar de um isolate dedicado, nunca da UI.
#[unsafe(no_mangle)]
pub extern "C" fn ed_poll_events(max: u32, timeout_ms: u32) -> *mut c_char {
    let response = guarded(|| match api::poll_events(max, timeout_ms) {
        Ok(events) => ok_value(json!(events)),
        Err(e) => error_value(&e),
    });
    into_c_string(&response)
}

/// # Safety
/// `value` deve ser nulo ou ter vindo de [`ed_call`]/[`ed_poll_events`], e ser liberado uma vez.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ed_string_free(value: *mut c_char) {
    if !value.is_null() {
        // SAFETY: contrato da função: ponteiro criado por `CString::into_raw` neste módulo.
        let mut owned = unsafe { CString::from_raw(value) }.into_bytes();
        // Respostas podem carregar dados de perfil; zera antes de devolver ao alocador.
        owned.zeroize();
    }
}

/// Prepara os buffers da textura da conexão; 0 quando a biblioteca não foi inicializada.
#[unsafe(no_mangle)]
pub extern "C" fn ed_texture_open(connection_id: u64) -> i32 {
    guarded_int(|| {
        api::core().map_or(0, |core| {
            core.texture_open(connection_id);
            1
        })
    })
}

/// Entrega o quadro mais recente em RGBA; 1 quando há quadro, 0 quando ainda não há.
///
/// # Safety
/// `out` deve apontar para um `EdPixelBuffer` gravável. O buffer devolvido não pode ser usado
/// depois da próxima chamada para a mesma conexão nem depois de [`ed_texture_close`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ed_texture_acquire(connection_id: u64, out: *mut EdPixelBuffer) -> i32 {
    if out.is_null() {
        return 0;
    }
    let acquired = catch_unwind(|| {
        api::core()
            .ok()
            .and_then(|core| core.texture_acquire(connection_id))
    })
    .ok()
    .flatten();
    let Some(frame) = acquired else {
        return 0;
    };
    // SAFETY: `out` não é nulo e o contrato garante que aponta para memória gravável.
    unsafe {
        out.write(EdPixelBuffer {
            data: frame.data,
            width: frame.width,
            height: frame.height,
            seq: frame.seq,
        });
    }
    1
}

/// O motor gráfico terminou de usar o último buffer entregue; ele pode voltar a ser escrito.
#[unsafe(no_mangle)]
pub extern "C" fn ed_texture_release(connection_id: u64) {
    let _ = catch_unwind(|| {
        if let Ok(core) = api::core() {
            core.texture_release(connection_id);
        }
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn ed_texture_close(connection_id: u64) {
    let _ = catch_unwind(|| {
        if let Ok(core) = api::core() {
            core.texture_close(connection_id);
        }
    });
}

/// Caminho lento para plataformas sem textura nativa (o celular): copia a superfície BGRA inteira.
/// Devolve 1 com quadro copiado, 0 sem quadro e -1 quando `dst` é nulo ou `dst_len` é pequeno, com o
/// tamanho em `info`: a primeira chamada ainda não sabe o tamanho e passa nulo.
///
/// # Safety
/// `dst`, se não for nulo, deve apontar para `dst_len` bytes graváveis, e `info` para um `EdFrameInfo`
/// gravável.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ed_frame_copy(
    connection_id: u64,
    dst: *mut u8,
    dst_len: usize,
    info: *mut EdFrameInfo,
) -> i32 {
    if info.is_null() {
        return 0;
    }
    let snapshot = catch_unwind(|| api::frame_snapshot(connection_id).ok().flatten())
        .ok()
        .flatten();
    // SAFETY: o mesmo contrato desta função.
    unsafe { copy_frame(snapshot, dst, dst_len, info) }
}

/// # Safety
/// O contrato de `ed_frame_copy`, com `info` não nulo.
unsafe fn copy_frame(
    frame: Option<api::FfiFrame>,
    dst: *mut u8,
    dst_len: usize,
    info: *mut EdFrameInfo,
) -> i32 {
    let Some(frame) = frame else {
        return 0;
    };
    // SAFETY: `info` não é nulo e o contrato garante memória gravável.
    unsafe {
        info.write(EdFrameInfo {
            width: frame.width,
            height: frame.height,
            stride: frame.stride,
            seq: frame.seq,
        });
    }
    if dst.is_null() || frame.bgra.len() > dst_len {
        return -1;
    }
    // SAFETY: `dst` tem `dst_len >= bgra.len()` bytes graváveis e não se sobrepõe ao Vec local.
    unsafe {
        std::ptr::copy_nonoverlapping(frame.bgra.as_ptr(), dst, frame.bgra.len());
    }
    1
}

fn guarded(f: impl FnOnce() -> Value) -> Value {
    catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|_| error_value(&FfiError::internal("falha interna na biblioteca")))
}

fn guarded_int(f: impl FnOnce() -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(0)
}

fn into_c_string(value: &Value) -> *mut c_char {
    // `serde_json` escapa NUL dentro de strings, então o texto nunca tem zero interno.
    CString::new(value.to_string())
        .unwrap_or_else(|_| {
            CString::from(c"{\"error\":{\"code\":null,\"message\":\"resposta inválida\"}}")
        })
        .into_raw()
}

fn ok_value(value: Value) -> Value {
    json!({ "ok": value })
}

fn error_value(error: &FfiError) -> Value {
    json!({ "error": error })
}

fn handle(text: &str) -> Value {
    let request: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => return error_value(&FfiError::invalid(format!("JSON inválido: {e}"))),
    };
    let Some(method) = request
        .get("method")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return error_value(&FfiError::invalid("campo 'method' ausente"));
    };
    let args = match request {
        Value::Object(mut map) => map.remove("args").unwrap_or(Value::Null),
        _ => Value::Null,
    };
    match dispatch(&method, args) {
        Ok(value) => ok_value(value),
        Err(e) => error_value(&e),
    }
}

fn arg<T: DeserializeOwned>(args: &Value, name: &str) -> Result<T, FfiError> {
    let value = args.get(name).cloned().unwrap_or(Value::Null);
    serde_json::from_value(value)
        .map_err(|e| FfiError::invalid(format!("argumento '{name}' inválido: {e}")))
}

/// Aceita o documento como string JSON ou como objeto já montado pelo Dart.
fn json_arg(args: &Value, name: &str) -> Result<String, FfiError> {
    match args.get(name) {
        Some(Value::String(text)) => Ok(text.clone()),
        Some(value @ (Value::Object(_) | Value::Array(_))) => Ok(value.to_string()),
        _ => Err(FfiError::invalid(format!("argumento '{name}' ausente"))),
    }
}

/// Segredo opcional tirado da árvore JSON sem cópia (senha, chave privada, passphrase).
fn take_secret(args: &mut Value, name: &str) -> Result<Option<Zeroizing<String>>, FfiError> {
    match args.get_mut(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(Zeroizing::new(std::mem::take(text)))),
        Some(_) => Err(FfiError::invalid(format!(
            "argumento '{name}' deve ser texto"
        ))),
    }
}

fn parsed(text: String) -> Result<Value, FfiError> {
    serde_json::from_str(&text).map_err(|e| FfiError::internal(e.to_string()))
}

fn unit(result: Result<(), FfiError>) -> Result<Value, FfiError> {
    result.map(|()| Value::Null)
}

fn dispatch(method: &str, mut args: Value) -> Result<Value, FfiError> {
    let a = &args;
    match method {
        "init" => unit(api::init(arg(a, "config_dir")?)),
        "abi_version" => Ok(json!(ABI_VERSION)),
        "engine_name" => api::engine_name().map(Value::from),
        "list_cameras" => api::list_cameras().map(|c| json!(c)),
        "reason_catalog" => Ok(json!(api::reason_catalog())),
        "list_profiles" => api::list_profiles().map(|p| json!(p)),
        "get_profile_json" => parsed(api::get_profile_json(arg(a, "profile_id")?)?),
        "save_profile_json" => api::save_profile_json(json_arg(a, "json")?).map(Value::from),
        "new_profile_json" => parsed(api::new_profile_json(arg(a, "name")?, arg(a, "host")?)?),
        "validate_profile_json" => unit(api::validate_profile_json(json_arg(a, "json")?)),
        "import_profile_json" => api::import_profile_json(json_arg(a, "json")?).map(Value::from),
        "export_profile" => api::export_profile(arg(a, "profile_id")?).map(Value::from),
        "create_profile" => api::create_profile(
            arg(a, "name")?,
            arg(a, "host")?,
            arg(a, "port")?,
            arg(a, "username")?,
        )
        .map(Value::from),
        "delete_profile" => unit(api::delete_profile(arg(a, "profile_id")?)),
        "parse_identity" => api::parse_identity(arg(a, "text")?).map(|i| json!(i)),
        "pin_certificate" => unit(api::pin_certificate(
            arg(a, "profile_id")?,
            arg(a, "sha256")?,
            arg(a, "gateway")?,
        )),
        "forget_credentials" => unit(api::forget_credentials(
            arg(a, "profile_id")?,
            arg(a, "namespace")?,
        )),
        "get_settings_json" => parsed(api::get_settings_json()?),
        "save_settings_json" => unit(api::save_settings_json(json_arg(a, "json")?)),
        "tray_set" => api::tray_set(json_arg(a, "model")?).map(Value::from),
        "tray_remove" => unit(api::tray_remove()),
        "get_ui_prefs" => parsed(api::get_ui_prefs()?),
        "set_ui_prefs" => unit(api::set_ui_prefs(json_arg(a, "json")?)),
        "history_json" => parsed(api::history_json(arg(a, "limit")?)?),
        "clear_history" => unit(api::clear_history()),
        "connect" => {
            let controls = match a.get("controls") {
                None | Some(Value::Null) => None,
                Some(_) => Some(json_arg(a, "controls")?),
            };
            api::connect(
                arg(a, "profile_id")?,
                arg(a, "mic_permission_granted")?,
                controls,
                arg(a, "desktop")?,
                arg(a, "mode")?,
            )
            .map(Value::from)
        }
        "set_view_only" => unit(api::set_view_only(arg(a, "connection_id")?, arg(a, "on")?)),
        "session_controls_json" => parsed(api::session_controls_json(arg(a, "connection_id")?)?),
        "session_features_json" => parsed(api::session_features_json(arg(a, "connection_id")?)?),
        "send_clipboard_text" => unit(api::send_clipboard_text(
            arg(a, "connection_id")?,
            arg(a, "text")?,
        )),
        "send_file" => parsed(api::send_file(arg(a, "connection_id")?, arg(a, "path")?)?),
        "file_transfer_defaults_json" => parsed(api::file_transfer_defaults_json()?),
        "disconnect" => unit(api::disconnect(arg(a, "connection_id")?)),
        "reconnect" => unit(api::reconnect(arg(a, "connection_id")?)),
        "send_key" => unit(api::send_key(
            arg(a, "connection_id")?,
            arg(a, "scancode")?,
            arg(a, "pressed")?,
        )),
        "send_key_usb" => api::send_key_usb(
            arg(a, "connection_id")?,
            arg(a, "usb_hid_usage")?,
            arg(a, "pressed")?,
        )
        .map(Value::from),
        "send_unicode" => unit(api::send_unicode(
            arg(a, "connection_id")?,
            arg(a, "codepoint")?,
            arg(a, "pressed")?,
        )),
        "send_mouse_move" => unit(api::send_mouse_move(
            arg(a, "connection_id")?,
            arg(a, "x")?,
            arg(a, "y")?,
        )),
        "send_mouse_button" => unit(api::send_mouse_button(
            arg(a, "connection_id")?,
            arg::<FfiMouseButton>(a, "button")?,
            arg(a, "pressed")?,
        )),
        "send_wheel" => unit(api::send_wheel(
            arg(a, "connection_id")?,
            arg(a, "vertical")?,
            arg(a, "delta")?,
        )),
        "send_ctrl_alt_del" => unit(api::send_ctrl_alt_del(arg(a, "connection_id")?)),
        "release_all_input" => unit(api::release_all_input(arg(a, "connection_id")?)),
        "frame_info" => api::frame_info(arg(a, "connection_id")?).map(|i| json!(i)),
        "resize" => unit(api::resize(
            arg(a, "connection_id")?,
            arg(a, "width")?,
            arg(a, "height")?,
            arg(a, "scale_percent")?,
        )),
        "set_mic_muted" => unit(api::set_mic_muted(
            arg(a, "connection_id")?,
            arg(a, "muted")?,
        )),
        "enable_microphone" => unit(api::enable_microphone(
            arg(a, "connection_id")?,
            arg(a, "permission_granted")?,
        )),
        "set_sound_volume" => unit(api::set_sound_volume(
            arg(a, "connection_id")?,
            arg(a, "percent")?,
        )),
        "set_visible" => unit(api::set_visible(
            arg(a, "connection_id")?,
            arg(a, "visible")?,
        )),
        "answer_credential_prompt" => {
            let prompt_id = arg(a, "prompt_id")?;
            let username = arg(a, "username")?;
            let remember = arg(a, "remember")?;
            // Tira a senha da árvore JSON em vez de cloná-la, para sobrar uma cópia a menos.
            let password = match args.get_mut("password") {
                Some(Value::String(text)) => std::mem::take(text),
                _ => return Err(FfiError::invalid("argumento 'password' ausente")),
            };
            unit(api::answer_credential_prompt(
                prompt_id, username, password, remember,
            ))
        }
        "cancel_credential_prompt" => unit(api::cancel_credential_prompt(arg(a, "prompt_id")?)),
        "cp_status" => api::cp_status().map(|s| json!(s)),
        "cp_enroll" => {
            let url = arg(a, "url")?;
            let device_name = arg(a, "device_name")?;
            // Token de uso único: sai da árvore JSON sem cópia e vira Zeroizing.
            let token = match args.get_mut("token") {
                Some(Value::String(text)) => zeroize::Zeroizing::new(std::mem::take(text)),
                _ => return Err(FfiError::invalid("argumento 'token' ausente")),
            };
            api::cp_enroll(url, token, device_name).map(|s| json!(s))
        }
        "cp_start_login" => api::cp_start_login().map(|l| json!(l)),
        "cp_cancel_login" => unit(api::cp_cancel_login()),
        "cp_logout" => unit(api::cp_logout()),
        "cp_hosts_json" => parsed(api::cp_hosts_json()?),
        "cp_connect" => api::cp_connect(
            arg(a, "host_id")?,
            arg(a, "endpoint_id")?,
            arg(a, "name")?,
            arg(a, "mode")?,
        )
        .map(|c| json!(c)),
        "cp_session" => api::cp_session(arg(a, "session_id")?).map(|s| json!(s)),
        "cp_share" => api::cp_share(arg(a, "session_id")?, arg(a, "scope")?, arg(a, "minutes")?)
            .map(|s| json!(s)),
        "cp_stop_share" => unit(api::cp_stop_share(arg(a, "session_id")?)),
        "ssh_list_profiles_json" => parsed(api::ssh_list_profiles_json()?),
        "ssh_new_profile_json" => parsed(api::ssh_new_profile_json(
            arg(a, "name")?,
            arg(a, "host")?,
            arg(a, "username")?,
            arg(a, "auth")?,
        )?),
        "ssh_save_profile_json" => {
            api::ssh_save_profile_json(json_arg(a, "json")?).map(Value::from)
        }
        "ssh_delete_profile" => unit(api::ssh_delete_profile(arg(a, "profile_id")?)),
        "ssh_store_password" => {
            let profile_id = arg(a, "profile_id")?;
            let password = take_secret(&mut args, "password")?
                .ok_or_else(|| FfiError::invalid("argumento 'password' ausente"))?;
            unit(api::ssh_store_password(profile_id, password))
        }
        "ssh_import_key" => {
            let profile_id = arg(a, "profile_id")?;
            let pem = take_secret(&mut args, "pem")?
                .ok_or_else(|| FfiError::invalid("argumento 'pem' ausente"))?;
            let passphrase = take_secret(&mut args, "passphrase")?;
            api::ssh_import_key(profile_id, pem, passphrase).map(Value::from)
        }
        "ssh_generate_key" => api::ssh_generate_key(arg(a, "profile_id")?).map(Value::from),
        "ssh_forget_secret" => unit(api::ssh_forget_secret(arg(a, "profile_id")?)),
        "ssh_connect" => api::ssh_connect(arg(a, "profile_id")?, arg(a, "cols")?, arg(a, "rows")?)
            .map(Value::from),
        "ssh_write" => unit(api::ssh_write(arg(a, "terminal_id")?, arg(a, "data")?)),
        "ssh_resize" => unit(api::ssh_resize(
            arg(a, "terminal_id")?,
            arg(a, "cols")?,
            arg(a, "rows")?,
        )),
        "ssh_close" => unit(api::ssh_close(arg(a, "terminal_id")?)),
        "ssh_answer_host_key" => unit(api::ssh_answer_host_key(
            arg(a, "prompt_id")?,
            arg(a, "accept")?,
        )),
        "ssh_answer_password" => {
            let prompt_id = arg(a, "prompt_id")?;
            let remember = arg::<Option<bool>>(a, "remember")?.unwrap_or(false);
            let password = take_secret(&mut args, "password")?;
            unit(api::ssh_answer_password(prompt_id, password, remember))
        }
        "sftp_list_json" => parsed(api::sftp_list_json(
            arg(a, "terminal_id")?,
            arg(a, "path")?,
        )?),
        "sftp_download" => {
            api::sftp_download(arg(a, "terminal_id")?, arg(a, "remote")?, arg(a, "local")?)
        }
        "sftp_upload" => {
            api::sftp_upload(arg(a, "terminal_id")?, arg(a, "local")?, arg(a, "remote")?)
        }
        "answer_certificate_pin" => unit(api::answer_certificate_pin(
            arg(a, "prompt_id")?,
            arg(a, "pin")?,
        )),
        other => Err(FfiError::invalid(format!("método desconhecido: {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(request: &str) -> Value {
        let request = CString::new(request).unwrap();
        // SAFETY: string C válida; a resposta é liberada logo abaixo.
        let raw = unsafe { ed_call(request.as_ptr()) };
        // SAFETY: `raw` veio de `ed_call` e é liberado uma única vez.
        let text = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_owned();
        unsafe { ed_string_free(raw) };
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn catalog_and_identity_work_without_init() {
        let catalog = call(r#"{"method":"reason_catalog"}"#);
        let entries = catalog["ok"].as_array().unwrap();
        assert!(entries.iter().any(|e| e["code"] == "ED-PRIV-001"));
        let identity = call(r#"{"method":"parse_identity","args":{"text":"CORP\\maria"}}"#);
        assert_eq!(identity["ok"]["rdp_domain"], "CORP");
        assert_eq!(identity["ok"]["rdp_username"], "maria");
        let bad = call(r#"{"method":"parse_identity","args":{"text":"a\\b@c"}}"#);
        assert!(
            bad["error"]["message"]
                .as_str()
                .unwrap()
                .contains("ambíguo")
        );
    }

    #[test]
    fn connect_refuses_an_impossible_screen() {
        for desktop in [
            json!({"width": 100, "height": 2400, "scale_percent": 150}),
            json!({"width": 1080, "height": 9000, "scale_percent": 150}),
            json!({"width": 1080, "height": 2400, "scale_percent": 50}),
        ] {
            let request = json!({"method": "connect", "args": {
                "profile_id": "00000000-0000-0000-0000-000000000000",
                "mic_permission_granted": false,
                "desktop": desktop,
            }});
            let reply = call(&request.to_string());
            let message = reply["error"]["message"].as_str().unwrap();
            assert!(message.contains("tela inválida"), "{message}");
        }
    }

    #[test]
    fn connect_refuses_an_unknown_mode() {
        let request = json!({"method": "connect", "args": {
            "profile_id": "00000000-0000-0000-0000-000000000000",
            "mic_permission_granted": false,
            "mode": "QUALQUER",
        }});
        let message = call(&request.to_string())["error"]["message"].clone();
        assert!(message.as_str().unwrap().contains("QUALQUER"), "{message}");
    }

    #[test]
    fn profile_json_round_trip_and_validation() {
        let profile =
            call(r#"{"method":"new_profile_json","args":{"name":"Casa","host":"pc.lan"}}"#);
        let mut doc = profile["ok"].clone();
        assert_eq!(doc["target"]["port"], 3389);
        let request = json!({"method": "validate_profile_json", "args": {"json": doc.clone()}});
        assert_eq!(call(&request.to_string())["ok"], Value::Null);
        doc["target"]["host"] = json!("rdp://x");
        let request = json!({"method": "validate_profile_json", "args": {"json": doc}});
        assert!(call(&request.to_string())["error"]["message"].is_string());
    }

    #[test]
    fn malformed_requests_are_rejected_at_the_border() {
        assert!(call("não é json")["error"].is_object());
        assert!(
            call(r#"{"args":{}}"#)["error"]["message"]
                .as_str()
                .unwrap()
                .contains("method")
        );
        assert!(
            call(r#"{"method":"explodir"}"#)["error"]["message"]
                .as_str()
                .unwrap()
                .contains("desconhecido")
        );
        assert!(call(r#"{"method":"send_key","args":{"connection_id":"x"}}"#)["error"].is_object());
        // SAFETY: ponteiro nulo é aceito explicitamente pelo contrato.
        let raw = unsafe { ed_call(std::ptr::null()) };
        let text = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_owned();
        unsafe { ed_string_free(raw) };
        assert!(text.contains("nula"));
        assert_eq!(ed_abi_version(), ABI_VERSION);
    }

    /// O app do celular começa sem buffer: a primeira chamada só descobre o tamanho do quadro.
    #[test]
    fn frame_copy_reports_the_size_before_copying() {
        let frame = || {
            Some(api::FfiFrame {
                width: 2,
                height: 1,
                stride: 8,
                seq: 7,
                dirty: None,
                bgra: vec![1, 2, 3, 4, 5, 6, 7, 8],
            })
        };
        let mut info = EdFrameInfo {
            width: 0,
            height: 0,
            stride: 0,
            seq: 0,
        };
        let mut small = [0_u8; 4];
        let mut dst = [0_u8; 8];
        // SAFETY: `info` e os destinos são locais e graváveis, com os tamanhos passados.
        unsafe {
            assert_eq!(
                copy_frame(frame(), std::ptr::null_mut(), 0, &raw mut info),
                -1
            );
            assert_eq!(
                (info.width, info.height, info.stride, info.seq),
                (2, 1, 8, 7)
            );
            assert_eq!(
                copy_frame(frame(), small.as_mut_ptr(), small.len(), &raw mut info),
                -1
            );
            assert_eq!(
                copy_frame(frame(), dst.as_mut_ptr(), dst.len(), &raw mut info),
                1
            );
            assert_eq!(
                copy_frame(None, dst.as_mut_ptr(), dst.len(), &raw mut info),
                0
            );
        }
        assert_eq!(dst, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(small, [0; 4]);
    }

    #[test]
    fn header_matches_abi() {
        let header = include_str!("../include/everydesk_ffi.h");
        assert!(header.contains(&format!("#define ED_ABI_VERSION {ABI_VERSION}")));
        let source = include_str!("capi.rs");
        let exported: Vec<&str> = source
            .lines()
            .filter_map(|l| l.split("extern \"C\" fn ").nth(1))
            .filter_map(|rest| rest.split('(').next())
            .collect();
        assert!(exported.len() >= 9, "{exported:?}");
        for name in exported {
            assert!(
                header.contains(&format!(" {name}(")),
                "{name} ausente do header"
            );
        }
    }

    /// O pacote Dart compartilhado pelos apps repete o catálogo do core; qualquer divergência
    /// (código novo, texto alterado, tradução faltando) pede `tool/generate.py`.
    #[test]
    fn dart_catalog_matches_core() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../apps/packages/everydesk_catalog/lib/everydesk_catalog.dart");
        let dart = std::fs::read_to_string(&path).expect("catálogo Dart dos apps");
        let (pt, en) = dart
            .split_once("const Map<String, (String, String?)> reasonCatalogEn")
            .expect("seções pt e en no catálogo Dart");
        let es = std::fs::read_to_string(path.with_file_name("reason_es.dart"))
            .expect("catálogo Dart em espanhol");
        let escape = |s: &str| {
            s.replace('\\', "\\\\")
                .replace('\'', "\\'")
                .replace('$', "\\$")
        };
        let mut problems = Vec::new();
        for code in everydesk_core::ReasonCode::ALL {
            let key = format!("'{}': (", code.code());
            let expected = format!("{key}'{}'", escape(code.message()));
            if !pt.contains(&expected) {
                problems.push(format!("{} (português diverge)", code.code()));
            }
            if !en.contains(&key) {
                problems.push(format!("{} (sem inglês)", code.code()));
            }
            if !es.contains(&key) {
                problems.push(format!("{} (sem espanhol em reason_es.dart)", code.code()));
            }
        }
        assert!(
            problems.is_empty(),
            "rode apps/packages/everydesk_catalog/tool/generate.py: {problems:?}"
        );
    }

    #[test]
    fn texture_calls_are_safe_before_init() {
        let mut out = EdPixelBuffer {
            data: std::ptr::null(),
            width: 0,
            height: 0,
            seq: 0,
        };
        // SAFETY: `out` aponta para memória gravável válida.
        assert_eq!(unsafe { ed_texture_acquire(1, &mut out) }, 0);
        assert_eq!(unsafe { ed_texture_acquire(1, std::ptr::null_mut()) }, 0);
        ed_texture_release(1);
        ed_texture_close(1);
    }
}
