//! Ponte com o Android. A `MainActivity` carrega a biblioteca e chama `NativeBridge.init` antes de o
//! Dart rodar: daí vêm o diretório privado do app, o verificador TLS da plataforma (sem ele o
//! `reqwest` do Control Plane para na primeira conexão) e o Keystore que sela o cofre.

use std::path::PathBuf;
use std::sync::OnceLock;

use everydesk_client_core::{Sealer, VaultError};
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{Global, JByteArray, JClass, JObject, JString, JValue};
use jni::strings::JNIStr;
use jni::{EnvUnowned, JavaVM, jni_mangle, jni_sig, jni_str};
use zeroize::Zeroizing;

struct Bridge {
    vm: JavaVM,
    sealer: Global<JClass<'static>>,
    files_dir: PathBuf,
}

static BRIDGE: OnceLock<Bridge> = OnceLock::new();

/// `Context.getFilesDir()`, depois de `NativeBridge.init`.
pub(crate) fn files_dir() -> Option<PathBuf> {
    BRIDGE.get().map(|bridge| bridge.files_dir.clone())
}

pub(crate) fn ready() -> bool {
    BRIDGE.get().is_some()
}

#[jni_mangle("org.everydesk.client.NativeBridge")]
pub fn init<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    context: JObject<'caller>,
    files_dir: JString<'caller>,
) {
    unowned_env
        .with_env(|env| -> Result<(), jni::errors::Error> {
            if BRIDGE.get().is_some() {
                return Ok(());
            }
            let files_dir = files_dir.try_to_string(env)?;
            // Daqui o FindClass usa o carregador do app; numa thread nativa só veria o do sistema.
            let sealer = env.find_class(jni_str!("org/everydesk/client/KeystoreSealer"))?;
            let sealer = env.new_global_ref(sealer)?;
            let vm = env.get_java_vm()?;
            rustls_platform_verifier::android::init_with_env(env, context)?;
            let _ = BRIDGE.set(Bridge {
                vm,
                sealer,
                files_dir: files_dir.into(),
            });
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();
}

/// AES-256-GCM com a chave não exportável do Android Keystore (`KeystoreSealer.kt`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct KeystoreSealer;

impl KeystoreSealer {
    fn call(
        method: &'static JNIStr,
        aad: &[u8],
        data: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let bridge = BRIDGE
            .get()
            .ok_or_else(|| "Keystore do Android não inicializado".to_owned())?;
        bridge
            .vm
            .attach_current_thread(|env| -> Result<Zeroizing<Vec<u8>>, jni::errors::Error> {
                let aad = env.byte_array_from_slice(aad)?;
                let data = env.byte_array_from_slice(data)?;
                let result = env.call_static_method(
                    &bridge.sealer,
                    method,
                    jni_sig!("([B[B)[B"),
                    &[JValue::Object(&aad), JValue::Object(&data)],
                );
                // Com a exceção do Keystore pendente o JNI recusa outras chamadas, e a cópia do segredo
                // no heap do Java ficaria sem zerar.
                let caught = env.exception_catch();
                wipe(env, &data)?;
                caught?;
                let out = env.cast_local::<JByteArray>(result?.l()?)?;
                let bytes = Zeroizing::new(env.convert_byte_array(&out)?);
                wipe(env, &out)?;
                Ok(bytes)
            })
            .map_err(|e| match e {
                jni::errors::Error::CaughtJavaException { name, msg, .. } => {
                    format!("{name}: {msg}")
                }
                e => e.to_string(),
            })
    }
}

fn wipe(env: &mut jni::Env<'_>, array: &JByteArray<'_>) -> Result<(), jni::errors::Error> {
    let zeros = vec![0i8; array.len(env)?];
    array.set_region(env, 0, &zeros)
}

impl Sealer for KeystoreSealer {
    fn seal(&self, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, VaultError> {
        Self::call(jni_str!("seal"), aad, plain)
            .map(|sealed| sealed.to_vec())
            .map_err(VaultError::Backend)
    }

    fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        // Chave trocada (app reinstalado com backup) ou arquivo alterado: o item fica ilegível e a
        // senha é pedida de novo.
        Self::call(jni_str!("open"), aad, sealed).map_err(|_| VaultError::Corrupted)
    }
}
