//! Serviço `EveryDeskAgent`: registra heartbeat com os códigos do diagnóstico em log local.
//! Não captura a tela, não abre portas e não altera configurações de segurança.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::Duration;

use tracing_appender::rolling::{Builder, Rotation};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};

use crate::diagnosis;

pub const SERVICE_NAME: &str = "EveryDeskAgent";
const COMPONENT: &str = "everydesk-agent-win";
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);
const LOG_FILES_KEPT: usize = 14;
/// Código específico do serviço registrado pelo SCM no log de Sistema quando não há onde gravar.
const EXIT_LOG_UNAVAILABLE: u32 = 1;

pub fn run() -> windows_service::Result<()> {
    entry::start()
}

// O macro do windows-service expande para um bloco `unsafe` (conversão dos argumentos do SCM).
#[allow(unsafe_code)]
mod entry {
    use super::service_main;

    windows_service::define_windows_service!(ffi_service_main, service_main);

    pub(super) fn start() -> windows_service::Result<()> {
        windows_service::service_dispatcher::start(super::SERVICE_NAME, ffi_service_main)
    }
}

fn service_main(_arguments: Vec<OsString>) {
    let (stop_tx, stop_rx) = mpsc::channel();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop_tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register(SERVICE_NAME, handler) else {
        return;
    };

    let exit_code = match init_logging() {
        Ok(()) => {
            let _ = set_state(&status, ServiceState::Running, ServiceExitCode::NO_ERROR);
            heartbeat_loop(&stop_rx);
            ServiceExitCode::NO_ERROR
        }
        Err(_) => ServiceExitCode::ServiceSpecific(EXIT_LOG_UNAVAILABLE),
    };
    let _ = set_state(&status, ServiceState::Stopped, exit_code);
}

fn heartbeat_loop(stop: &Receiver<()>) {
    tracing::info!(
        event = "agent.started",
        component = COMPONENT,
        version = env!("CARGO_PKG_VERSION")
    );
    loop {
        let report = diagnosis::evaluate(&super::collect(None));
        // Só códigos: o log não leva nomes de processos, caminhos nem impressões de certificado.
        let codes: Vec<&str> = report.findings.iter().map(|finding| finding.code).collect();
        tracing::info!(event = "agent.heartbeat", component = COMPONENT, findings = ?codes);
        match stop.recv_timeout(HEARTBEAT_INTERVAL) {
            Err(RecvTimeoutError::Timeout) => continue,
            Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    tracing::info!(event = "agent.stopped", component = COMPONENT);
}

fn log_dir() -> PathBuf {
    // ProgramData é variável de sistema e também existe para contas virtuais de serviço.
    std::env::var_os("ProgramData")
        .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from)
        .join(r"EveryDesk\Agent\logs")
}

fn init_logging() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let appender = Builder::new()
        .rotation(Rotation::DAILY)
        .filename_prefix("agent")
        .filename_suffix("log")
        .max_log_files(LOG_FILES_KEPT)
        .build(log_dir())?;
    tracing_subscriber::fmt()
        .json()
        .with_writer(appender)
        .try_init()
}

fn set_state(
    handle: &ServiceStatusHandle,
    state: ServiceState,
    exit_code: ServiceExitCode,
) -> windows_service::Result<()> {
    let controls_accepted = if state == ServiceState::Running {
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
    } else {
        ServiceControlAccept::empty()
    };
    handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted,
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })
}
