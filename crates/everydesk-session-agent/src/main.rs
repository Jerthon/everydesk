//! everydesk-session-agent: roda como o próprio usuário dentro da sessão gráfica.
//! Aplica o áudio privado, executa comandos dos backends por usuário (KRdp, o perfil headless do GRD e
//! o servidor próprio) e reporta ao agente de sistema.

mod audio;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use everydesk_backend_grd::GrdUserCommand;
use everydesk_backend_grd::user::GrdHeadlessControl;
use everydesk_backend_krdp::KrdpCommand;
use everydesk_backend_krdp::user::KrdpUserControl;
use everydesk_backend_rdpd::RdpdCommand;
use everydesk_backend_rdpd::user::RdpdUserControl;
use everydesk_probe::agent_api::{self, Agent1Proxy};
use everydesk_probe::exec::{CommandRunner, SystemRunner};
use everydesk_probe::logind::Logind;
use futures_util::StreamExt;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::prelude::*;
use zbus::Connection;

use crate::audio::AudioRouter;

const REPORT_INTERVAL: Duration = Duration::from_secs(2);

fn init_tracing() {
    let filter =
        EnvFilter::try_from_env("EVERYDESK_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    let registry = tracing_subscriber::registry().with(filter);
    match tracing_journald::layer() {
        Ok(journald) => registry.with(journald).init(),
        Err(_) => registry.with(tracing_subscriber::fmt::layer()).init(),
    }
}

/// O WirePlumber persiste o mudo dos dispositivos entre sessões; o plano precisa sobreviver ao logout,
/// senão uma sessão encerrada em modo privado deixaria os alto-falantes mudos para sempre.
fn state_dir() -> PathBuf {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", nix::unistd::getuid().as_raw())))
        .join("everydesk")
}

/// Sessão em uso local (sem envolvimento remoto) não deve ficar com o roteamento privado de outra sessão.
async fn restore_if_local(agent: &Agent1Proxy<'_>, router: &AudioRouter, session_id: &str) {
    if let Ok((_, privacy, _, _)) = agent.get_state(session_id).await
        && matches!(privacy.as_str(), "LOCAL_ONLY" | "UNSUPPORTED")
        && let Err(e) = router.restore().await
    {
        tracing::warn!(error = %e, "falha ao restaurar áudio de sessão anterior");
    }
}

/// Devolve `false` se o SIGTERM chegar antes do registro. O systemd para o serviço também com o agente de
/// sistema fora do ar (troca ou remoção do pacote), e esperar por ele segurava a parada até o SIGABRT.
async fn register(agent: &Agent1Proxy<'_>, session_id: &str, term: &mut Signal) -> bool {
    let mut delay = Duration::from_secs(1);
    loop {
        let attempt = tokio::select! {
            result = agent.register_session_agent(session_id) => result,
            _ = term.recv() => return false,
        };
        match attempt {
            Ok(_) => {
                tracing::info!(session = session_id, "registrado no agente de sistema");
                return true;
            }
            Err(e) => {
                tracing::warn!(error = %e, "agente de sistema indisponível; nova tentativa");
                tokio::select! {
                    () = tokio::time::sleep(delay) => {}
                    _ = term.recv() => return false,
                }
                delay = (delay * 2).min(Duration::from_secs(30));
            }
        }
    }
}

async fn report(
    agent: &Agent1Proxy<'_>,
    router: &AudioRouter,
    session_id: &str,
) -> zbus::Result<()> {
    // Sem leitura do PipeWire não há o que afirmar: o agente de sistema trata o dado ausente como desconhecido.
    let Ok((nodes, _)) = router.snapshot().await else {
        return Ok(());
    };
    let (running, capture) = router.assess(&nodes);
    agent.report_audio(session_id, running, capture).await
}

/// Backends servidos no contexto do usuário; as tags dos comandos não colidem entre eles.
struct UserBackends {
    krdp: KrdpUserControl,
    grd: GrdHeadlessControl,
    rdpd: RdpdUserControl,
}

async fn handle_command(
    agent: &Agent1Proxy<'_>,
    backends: &UserBackends,
    request_id: u64,
    json: &str,
) {
    let (ok, detail) = if let Ok(command) = serde_json::from_str::<KrdpCommand>(json) {
        match backends.krdp.execute(&command).await {
            Ok(fingerprint) => (true, fingerprint.unwrap_or_default()),
            Err(e) => (false, e.to_string()),
        }
    } else if let Ok(command) = serde_json::from_str::<RdpdCommand>(json) {
        match backends.rdpd.execute(&command).await {
            Ok(fingerprint) => (true, fingerprint.unwrap_or_default()),
            Err(e) => (false, e.to_string()),
        }
    } else {
        match serde_json::from_str::<GrdUserCommand>(json) {
            Ok(command) => match backends.grd.execute(&command).await {
                Ok(()) => (true, String::new()),
                Err(e) => (false, e.to_string()),
            },
            // Nunca ecoar o JSON: o comando do GRD carrega chave e credencial.
            Err(_) => (false, "comando desconhecido".to_owned()),
        }
    };
    if let Err(e) = agent.report_backend_result(request_id, ok, &detail).await {
        tracing::error!(error = %e, request_id, "falha ao reportar resultado ao agente de sistema");
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    init_tracing();
    let uid = nix::unistd::getuid().as_raw();
    let system = Connection::system()
        .await
        .context("sem barramento de sistema")?;
    let logind = Logind::from_connection(system.clone());
    let session_id = loop {
        match agent_api::own_graphical_session(&logind, uid).await {
            Some(id) => break id,
            None => tokio::time::sleep(Duration::from_secs(2)).await,
        }
    };
    let runner: Arc<dyn CommandRunner> = Arc::new(SystemRunner);
    let router = AudioRouter::new(runner.clone(), state_dir().join("audio-restore.json"));
    let backends = UserBackends {
        krdp: KrdpUserControl::for_current_user(runner.clone())?,
        grd: GrdHeadlessControl::for_current_user(runner.clone())?,
        rdpd: RdpdUserControl::for_current_user(runner.clone())?,
    };
    let agent = Agent1Proxy::new(&system).await?;
    let mut audio_policy = agent.receive_audio_policy().await?;
    let mut commands = agent.receive_backend_command().await?;
    let dbus = zbus::fdo::DBusProxy::new(&system).await?;
    // Só o nome do agente: sem o filtro, toda troca de dono do barramento de sistema entra na fila, que
    // ninguém consome enquanto `register` espera o agente; cheia (64), o zbus para de ler o socket e a
    // resposta do registro nunca chega.
    let mut owner_changes = dbus
        .receive_name_owner_changed_with_args(&[(0, agent_api::BUS_NAME)])
        .await?;
    let mut term = signal(SignalKind::terminate())?;
    if !register(&agent, &session_id, &mut term).await {
        return Ok(());
    }
    restore_if_local(&agent, &router, &session_id).await;

    let mut ticker = tokio::time::interval(REPORT_INTERVAL);
    loop {
        tokio::select! {
            Some(signal) = audio_policy.next() => {
                let Ok(args) = signal.args() else { continue };
                if args.session_id != session_id {
                    continue;
                }
                let result = if args.private { router.apply_private().await } else { router.restore().await };
                if let Err(e) = result {
                    tracing::error!(error = %e, private = args.private, "falha ao aplicar política de áudio");
                }
                let _ = report(&agent, &router, &session_id).await;
            }
            Some(signal) = commands.next() => {
                let Ok(args) = signal.args() else { continue };
                if args.uid == uid {
                    handle_command(&agent, &backends, args.request_id, &args.command_json).await;
                }
            }
            Some(change) = owner_changes.next() => {
                // Agente de sistema reiniciado: o registro anterior se perdeu com ele.
                if let Ok(args) = change.args()
                    && args.new_owner.is_some()
                    && !register(&agent, &session_id, &mut term).await
                {
                    break;
                }
            }
            _ = ticker.tick() => {
                if let Err(e) = report(&agent, &router, &session_id).await {
                    tracing::debug!(error = %e, "relatório de áudio recusado; registrando de novo");
                    if !register(&agent, &session_id, &mut term).await {
                        break;
                    }
                }
            }
            _ = term.recv() => break,
        }
    }
    Ok(())
}
