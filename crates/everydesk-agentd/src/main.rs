//! everydesk-agentd: agente de sistema do host Linux. Roda como usuário `everydesk` com polkit
//! para as poucas operações privilegiadas e CAP_KILL apenas para encerrar servidores RDP no fail-closed.

mod config;
mod cp;
mod dbus;
mod effects;
mod enroll_dropin;
mod firewall;
mod kerberos;
mod login_notice;
mod matrix_update;
mod media;
mod metrics;
mod ntlm;
mod observer;
mod reclaim;
mod sse;
mod state;

#[cfg(test)]
mod itest;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::Context as _;
use everydesk_audit::{AuditConfig, AuditEvent, AuditLog, Severity};
use everydesk_backend_grd::GrdBackend;
use everydesk_backend_krdp::KrdpBackend;
use everydesk_backend_rdpd::RdpdBackend;
use everydesk_backend_xrdp::XrdpBackend;
use everydesk_broker::{Broker, BrokerConfig, BrokerInput, Inputs};
use everydesk_core::backend::SessionBackend;
use everydesk_core::mode::BackendId;
use everydesk_probe::ProbeContext;
use everydesk_probe::exec::{CommandRunner, SystemRunner};
use everydesk_probe::logind::Logind;
use futures_util::StreamExt;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::prelude::*;

use crate::config::AgentConfig;
use crate::effects::{AgentEffects, Backends};
use crate::state::{AgentState, SessionRegistry};

fn init_tracing() {
    let filter =
        EnvFilter::try_from_env("EVERYDESK_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    let registry = tracing_subscriber::registry().with(filter);
    match tracing_journald::layer() {
        Ok(journald) => registry.with(journald).init(),
        Err(_) => registry
            .with(tracing_subscriber::fmt::layer().json())
            .init(),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_tracing();
    let config_path = std::env::args()
        .skip_while(|a| a != "--config")
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/everydesk/agent.toml"));
    let config = AgentConfig::load(&config_path).context("configuração do agente inválida")?;
    if config.legacy_lab_mode.is_some() {
        tracing::info!(
            "lab_mode no agent.toml não tem mais efeito: os modos saem das sondas dos backends"
        );
    }
    let mut policy = config.load_policy().context("política inválida")?;
    // Host registrado no Control Plane usa a última política assinada por ele, reverificada no boot.
    if let Some((cp_policy, _)) = cp::cached_policy(&cp::CpPaths::new(&config.state_dir)) {
        policy = cp_policy;
    }
    let unattended = config::load_unattended(&config.unattended_path())
        .context("acesso não assistido inválido")?;
    let mut endpoints =
        config::load_endpoints(&config.endpoints_path()).context("endpoints inválidos")?;

    let audit = Arc::new(
        AuditLog::open(AuditConfig::new(
            config.audit_path(),
            policy.audit_retention_days,
        ))
        .context("não foi possível abrir a auditoria")?,
    );
    let runner: Arc<dyn CommandRunner> = Arc::new(SystemRunner);
    let conn_cell: Arc<OnceLock<zbus::Connection>> = Arc::new(OnceLock::new());
    let registry = Arc::new(SessionRegistry::default());
    let bridge = Arc::new(dbus::DbusBridge::new(conn_cell.clone(), registry.clone()));

    let mut backends: Backends = HashMap::new();
    backends.insert(
        BackendId::Grd,
        Arc::new(GrdBackend::new(runner.clone(), PathBuf::from("/")).with_bridge(bridge.clone()))
            as Arc<dyn SessionBackend>,
    );
    backends.insert(
        BackendId::Xrdp,
        Arc::new(XrdpBackend::new(
            runner.clone(),
            PathBuf::from("/"),
            config.state_dir.join("xrdp"),
        )) as Arc<dyn SessionBackend>,
    );
    backends.insert(
        BackendId::Krdp,
        Arc::new(KrdpBackend::new(
            runner.clone(),
            PathBuf::from("/"),
            bridge.clone(),
        )) as Arc<dyn SessionBackend>,
    );
    let rdpd = Arc::new(RdpdBackend::new(
        PathBuf::from("/"),
        bridge.clone(),
        bridge.clone(),
    ));
    backends.insert(
        BackendId::Everydesk,
        rdpd.clone() as Arc<dyn SessionBackend>,
    );

    let logind = Logind::system()
        .await
        .context("sem acesso ao systemd-logind")?;
    let sessions = logind.sessions().await.unwrap_or_default();
    let idle = logind.idle_action().await.ok();
    let report = everydesk_probe::collect(
        &ProbeContext::system(runner.as_ref()),
        state::reference_session(&sessions),
        idle,
    )
    .await;
    // Maior série verificada entre a matriz do pacote e a do canal.
    let active = matrix_update::load_active(&config);
    let (matrix, matrix_error) = (active.matrix, active.error);
    if let Some(err) = &matrix_error {
        tracing::warn!(error = %err, "matriz de compatibilidade indisponível; valem só as sondas dos backends");
    }
    let capabilities = state::evaluate_capabilities(&matrix, &backends, &report).await;

    // Endpoints que perderam a capacidade desde a última execução nunca são reabertos (fail-closed).
    for (id, reason) in endpoints.revalidate(&capabilities) {
        endpoints.set_enabled(&id, false);
        let _ = audit.record(
            AuditEvent::new(
                "agentd",
                "endpoint_closed_capability_lost",
                Severity::Critical,
            )
            .code(reason)
            .field("endpoint", id.as_str()),
        );
    }
    let _ = config::write_toml(&config.endpoints_path(), &endpoints);

    let inputs = Inputs {
        capabilities,
        policy,
        unattended,
        endpoints,
        grants: Vec::new(),
    };
    let effects = Arc::new(AgentEffects::new(
        backends.clone(),
        logind.clone(),
        audit.clone(),
        conn_cell.clone(),
        login_notice::LoginNotice::new(login_notice::DEFAULT_PATH),
    ));
    let observer = Arc::new(observer::SystemObserver::new(logind.clone()));
    let (broker, handle, rx) = Broker::new(
        BrokerConfig::new(config.sessions_dir()),
        effects,
        observer,
        inputs.clone(),
    );

    let sealer = ntlm::Sealer::detect();
    let state = Arc::new(AgentState {
        config: config.clone(),
        broker: handle.clone(),
        backends: backends.clone(),
        audit: audit.clone(),
        logind: logind.clone(),
        runner: runner.clone(),
        inputs: Mutex::new(inputs.clone()),
        report: Mutex::new(report),
        matrix: std::sync::RwLock::new(matrix),
        matrix_error: std::sync::RwLock::new(matrix_error.map(|e| e.to_string())),
        registry,
        bridge,
        cp_status: Mutex::new(Default::default()),
        firewall: Arc::new(firewall::FirewallManager::new(
            Box::new(firewall::Firewalld::new(logind.connection().clone())),
            config.firewall_ledger_path(),
        )),
        reprobe_lock: Default::default(),
        ntlm: ntlm::NtlmStore::new(config.ntlm_dir(), sealer.clone()),
        ntlm_pacing: Default::default(),
        kerberos: kerberos::KeytabStore::new(config.kerberos_dir(), sealer),
        media: media::MediaStore::load(config.media_path()),
        passwd: ntlm::PASSWD.into(),
        root: PathBuf::from("/"),
        rdpd,
        user_endpoint_runs: Default::default(),
    });

    let conn = zbus::connection::Builder::system()
        .name(dbus::BUS_NAME)
        .serve_at(
            dbus::OBJECT_PATH,
            dbus::Agent1 {
                state: state.clone(),
            },
        )
        .build()
        .await
        .context("não foi possível publicar org.everydesk.Agent1 no barramento de sistema")?;
    let _ = conn_cell.set(conn.clone());

    tokio::spawn(broker.run(rx));
    if cp::start(state.clone(), conn.clone()) {
        tracing::info!("cliente do Control Plane ativo");
    }
    enroll_dropin::spawn(state.clone(), conn.clone());

    for spec in inputs
        .endpoints
        .iter()
        .filter(|e| e.enabled && !e.backend.is_per_user() && !inputs.endpoints.is_shadowed(&e.id))
    {
        if let Some(backend) = backends.get(&spec.backend)
            && let Err(e) = backend.set_enabled(spec, true).await
        {
            tracing::error!(endpoint = %spec.id, error = %e, "falha ao habilitar endpoint");
        }
    }
    for backend in backends.values() {
        let id = backend.id();
        let mut events = backend.subscribe();
        let tx = handle.sender();
        tokio::spawn(async move {
            while let Some(event) = events.next().await {
                if tx
                    .send(BrokerInput::Backend { backend: id, event })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
    }

    spawn_firewall_tasks(state.clone(), logind.connection().clone());
    matrix_update::spawn(state.clone(), conn.clone());
    // Só recebe chamadas se o administrador ativar o pam_everydesk; sem ele o socket fica ocioso.
    reclaim::spawn(state.clone(), PathBuf::from(reclaim::DEFAULT_SOCKET));
    if let Some(listen) = config.metrics_listen {
        match metrics::install(listen) {
            Ok(()) => {
                let tap = Arc::new(metrics::MetricsTap::default());
                state.audit.add_tap(Box::new(move |e| tap.observe(e)));
                tracing::info!(%listen, "exporter de métricas ativo");
            }
            Err(e) => tracing::error!(error = %e, "exporter de métricas não iniciado"),
        }
    }

    let reprobe_state = state.clone();
    let reprobe_conn = conn.clone();
    let interval = Duration::from_secs(config.reprobe_interval_secs.max(10));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            if reprobe_state.reprobe().await {
                let _ = dbus::emit_capabilities_changed(&reprobe_conn).await;
            }
            let _ = reprobe_state
                .audit
                .purge_expired(std::time::SystemTime::now());
            // A origem que parou de mandar também tem o excedente contado.
            let _ = reprobe_state.audit.flush_suppressed();
        }
    });

    // O watchdog só é alimentado enquanto o broker responde: travamento do ator vira reinício pelo systemd.
    let watchdog_handle = handle.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(4));
        loop {
            ticker.tick().await;
            if watchdog_handle.send(BrokerInput::Tick).await {
                let _ = sd_notify::notify(&[sd_notify::NotifyState::Watchdog]);
            }
        }
    });

    let _ = audit.record(
        AuditEvent::new("agentd", "agent_started", Severity::Info)
            .field("version", env!("CARGO_PKG_VERSION")),
    );
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);
    tracing::info!(
        sealed = state.ntlm.is_sealed(),
        tpm = state.ntlm.is_sealed_with_tpm(),
        "everydesk-agentd pronto"
    );

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = term.recv() => {},
        _ = tokio::signal::ctrl_c() => {},
    }
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Stopping]);
    let _ = audit.record(AuditEvent::new("agentd", "agent_stopped", Severity::Info));
    Ok(())
}

/// Reconciliação inicial completa, ciclo de 30 s (janela de horário, grants vencidos) e reaplicação total
/// quando o firewalld recarrega ou reinicia, porque os dois descartam as regras de runtime.
fn spawn_firewall_tasks(state: Arc<AgentState>, system: zbus::Connection) {
    let periodic = state.clone();
    tokio::spawn(async move {
        periodic.reconcile_firewall(true).await;
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        ticker.tick().await;
        let mut n: u32 = 0;
        loop {
            ticker.tick().await;
            n = n.wrapping_add(1);
            periodic.gc_grants().await;
            // Reaplicar tudo de tempos em tempos cobre reinício do firewalld sem sinal observado.
            periodic.reconcile_firewall(n.is_multiple_of(10)).await;
        }
    });
    tokio::spawn(async move {
        let Ok(fw) = everydesk_probe::firewall::FirewallDProxy::new(&system).await else {
            return;
        };
        let Ok(dbus) = zbus::fdo::DBusProxy::new(&system).await else {
            return;
        };
        let (Ok(mut reloaded), Ok(mut owners)) = (
            fw.receive_reloaded().await,
            dbus.receive_name_owner_changed_with_args(&[(0, "org.fedoraproject.FirewallD1")])
                .await,
        ) else {
            tracing::warn!(
                "sem assinatura de sinais do firewalld; só o ciclo periódico reaplica regras"
            );
            return;
        };
        loop {
            tokio::select! {
                Some(_) = reloaded.next() => {}
                Some(_) = owners.next() => {}
                else => break,
            }
            state.firewall.forget_runtime().await;
            state.reconcile_firewall(true).await;
        }
    });
}
