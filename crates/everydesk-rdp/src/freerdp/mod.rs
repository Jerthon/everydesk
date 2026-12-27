//! Motor FreeRDP 3 (ADR-002; séries 3.33 e 3.34) sobre `freerdp-sys`. O FreeRDP roda numa thread dedicada por
//! sessão (a API é síncrona e não é reentrante); a thread do núcleo do cliente só troca comandos
//! e eventos com ela. Os callbacks de C nunca bloqueiam o runtime: a única espera longa é a
//! decisão de certificado, que roda como tarefa no runtime enquanto a thread do FreeRDP aguarda.
//!
//! Mapeamento: `VerifyX509Certificate` (com `ExternalCertificateManagement`) →
//! `verify_certificate`, sempre antes do NLA; `EndPaint` → `on_frame` (BGRA32); ponteiros do
//! cache gráfico → `on_cursor`; eventos de canal → `on_channel_state`; `Gateway*` com
//! `GatewayUseSameCredentials=false`.
// FFI com o FreeRDP não existe sem unsafe; ele fica restrito a este módulo, cada bloco com o
// invariante que o justifica.
#![allow(unsafe_code)]

pub(crate) mod audio;
mod camera;
mod clipboard;
mod context;
mod errors;
mod input;
mod net;
mod plan;
mod pointer;
mod session;

use std::ffi::CStr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use freerdp_sys as sys;

use crate::{ConnectError, ConnectRequest, EngineCallbacks, RdpEngine, SessionHandle};
use plan::BuildFeatures;
use session::{Abort, Shared};

/// Motor do produto. Sem estado próprio: cada conexão tem sua thread e seu contexto FreeRDP.
#[derive(Debug, Default, Clone, Copy)]
pub struct FreeRdpEngine;

impl FreeRdpEngine {
    pub fn new() -> Self {
        Self
    }

    /// Versão da libfreerdp carregada, para diagnóstico.
    pub fn library_version() -> String {
        // SAFETY: a função devolve uma string estática do FreeRDP, válida pelo processo todo.
        unsafe { cstr_lossy(sys::freerdp_get_version_string()) }
    }

    /// Uma atualização do sistema pode trocar a libfreerdp por outra série depois do build; com o
    /// layout de structs e callbacks de outra série, o motor leria memória errada.
    fn ensure_supported_library() -> Result<(), ConnectError> {
        let version = Self::library_version();
        if series_supported(&version) {
            Ok(())
        } else {
            Err(ConnectError::Unsupported(format!(
                "libfreerdp {version} carregada; este build exige a série {}",
                sys::FREERDP_SERIES
            )))
        }
    }

    /// Recursos do build instalado (H.264, decodificação por hardware, UDP) para diagnóstico.
    pub fn capabilities() -> EngineCapabilities {
        let features = build_features();
        EngineCapabilities {
            h264: features.h264,
            hardware_decode: features.hw_decode,
            udp: features.udp,
        }
    }
}

fn series_supported(version: &str) -> bool {
    version
        .strip_prefix(sys::FREERDP_SERIES)
        .is_some_and(|rest| rest.starts_with('.'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineCapabilities {
    pub h264: bool,
    pub hardware_decode: bool,
    pub udp: bool,
}

#[async_trait]
impl RdpEngine for FreeRdpEngine {
    fn name(&self) -> &'static str {
        "freerdp"
    }

    fn supports_clipboard(&self) -> bool {
        true
    }

    fn supports_drive(&self) -> bool {
        true
    }

    fn supports_camera(&self) -> bool {
        true
    }

    async fn connect(
        &self,
        req: ConnectRequest,
        cb: Arc<dyn EngineCallbacks>,
    ) -> Result<Box<dyn SessionHandle>, ConnectError> {
        Self::ensure_supported_library()?;
        let features = build_features();
        let plan = plan::build(&req, features)?;
        let limit = req.connect_timeout;
        let shared = Arc::new(Shared::new(
            &req,
            cb,
            tokio::runtime::Handle::current(),
            features,
        ));
        let (ready_tx, mut ready_rx) = tokio::sync::oneshot::channel();
        let thread_shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("everydesk-freerdp".to_owned())
            .spawn(move || session::run(plan, thread_shared, ready_tx))
            .map_err(|e| ConnectError::Protocol(format!("thread do FreeRDP: {e}")))?;

        // Se quem chamou desistir (timeout externo, cancelamento), a tentativa é abortada.
        let mut guard = AbortOnDrop(Some(Arc::clone(&shared)));
        let result = loop {
            tokio::select! {
                result = &mut ready_rx => {
                    break result.unwrap_or_else(|_| Err(ConnectError::Protocol(
                        "a thread do FreeRDP terminou sem responder".to_owned(),
                    )));
                }
                () = tokio::time::sleep(Duration::from_millis(100)) => {
                    // O prazo é de rede: a espera pela decisão do usuário não conta.
                    if shared.network_time() > limit {
                        shared.abort(Abort::Timeout);
                    }
                }
            }
        };
        guard.0 = None;
        result.map(|()| Box::new(session::FreeRdpSession::new(shared)) as Box<dyn SessionHandle>)
    }
}

struct AbortOnDrop(Option<Arc<Shared>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(shared) = self.0.take() {
            shared.abort(Abort::Cancelled);
        }
    }
}

fn build_features() -> BuildFeatures {
    static FEATURES: OnceLock<BuildFeatures> = OnceLock::new();
    *FEATURES.get_or_init(|| {
        // SAFETY: string estática do FreeRDP com as opções de build.
        let config = unsafe { cstr_lossy(sys::freerdp_get_build_config()) };
        BuildFeatures::from_build_config(&config, probe_h264())
    })
}

/// O build pode declarar H.264 e não conseguir decodificar (OpenH264 ausente em tempo de
/// execução); anunciar AVC sem decodificador derrubaria a sessão no primeiro quadro.
fn probe_h264() -> bool {
    // SAFETY: cria e libera um contexto de decodificação sem compartilhá-lo.
    unsafe {
        let ctx = sys::h264_context_new(0);
        if ctx.is_null() {
            return false;
        }
        sys::h264_context_free(ctx);
        true
    }
}

/// # Safety
/// `ptr` é nulo ou aponta para uma string C terminada em zero válida durante a chamada.
unsafe fn cstr_lossy(ptr: *const std::os::raw::c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: garantido pelo chamador.
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_built_series_is_accepted() {
        let series = sys::FREERDP_SERIES;
        let other = if series == "3.33" { "3.34.0" } else { "3.33.1" };
        assert!(series_supported(&format!("{series}.1")));
        assert!(series_supported(&FreeRdpEngine::library_version()));
        assert!(!series_supported(other));
        assert!(!series_supported(&format!("{series}1.0")));
        assert!(!series_supported(series));
        assert!(!series_supported("3.3.0"));
        assert!(!series_supported(""));
    }
}
