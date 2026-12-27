//! Canal da matriz de compatibilidade no agente (ADR-021). A matriz do pacote é o piso; o canal
//! só instala matriz assinada por chave confiável e com série maior que a vigente.

use std::sync::Arc;
use std::time::Duration;

use everydesk_audit::{AuditEvent, Severity};
use everydesk_core::matrix::{Matrix, MatrixError};
use everydesk_update::UpdateError;
use everydesk_update::matrix_channel::{
    ChannelOutcome, ChannelState, ChannelStore, MatrixChannel, RollbackOutcome, load_pair,
};
use serde::Serialize;

use crate::config::AgentConfig;
use crate::state::AgentState;

/// Menor intervalo aceito: o canal é um arquivo estático, consultar mais que isso só gera carga.
const MIN_INTERVAL: Duration = Duration::from_secs(300);

/// Laço periódico e chamadas D-Bus podem coincidir; a troca de symlinks do canal não é reentrante.
static CHANNEL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatrixOrigin {
    Package,
    Channel,
    /// Nenhuma matriz válida: sem limitações conhecidas, valem só as sondas dos backends.
    Empty,
}

#[derive(Debug)]
pub struct ActiveMatrix {
    pub matrix: Matrix,
    pub error: Option<MatrixError>,
    pub serial: u64,
    pub origin: MatrixOrigin,
}

#[derive(Debug, Serialize)]
pub struct MatrixStatus {
    pub channel_url: Option<String>,
    pub active_serial: u64,
    pub origin: MatrixOrigin,
    pub entries: usize,
    pub error: Option<String>,
    pub channel: ChannelState,
}

pub fn store(config: &AgentConfig) -> ChannelStore {
    ChannelStore::new(config.state_dir.join("matrix"))
}

/// Matriz vigente: a de maior série entre pacote e canal, ambas verificadas a cada carga. Empate fica
/// com a do pacote; matriz inválida nunca vence.
pub fn load_active(config: &AgentConfig) -> ActiveMatrix {
    let keys = config.trusted_keys();
    let package = load_pair(&config.matrix_path, &keys);
    let channel = match store(config).load_current(&keys) {
        Some(Ok(verified)) => Some(verified),
        Some(Err(e)) => {
            tracing::error!(error = %e, "matriz do canal inválida no disco; ignorada");
            None
        }
        None => None,
    };
    match (package, channel) {
        (Ok(package), Some(channel)) if channel.serial > package.serial => ActiveMatrix {
            matrix: channel.matrix,
            error: None,
            serial: channel.serial,
            origin: MatrixOrigin::Channel,
        },
        (Ok(package), _) => ActiveMatrix {
            matrix: package.matrix,
            error: None,
            serial: package.serial,
            origin: MatrixOrigin::Package,
        },
        (Err(e), Some(channel)) => {
            tracing::warn!(error = %e, "matriz do pacote inválida; vale a do canal");
            ActiveMatrix {
                matrix: channel.matrix,
                error: None,
                serial: channel.serial,
                origin: MatrixOrigin::Channel,
            }
        }
        (Err(e), None) => ActiveMatrix {
            matrix: Matrix {
                schema_version: Matrix::SCHEMA_VERSION,
                entries: Vec::new(),
            },
            error: Some(e),
            serial: 0,
            origin: MatrixOrigin::Empty,
        },
    }
}

pub fn status(config: &AgentConfig) -> MatrixStatus {
    let active = load_active(config);
    MatrixStatus {
        channel_url: config.matrix_channel_url.clone(),
        active_serial: active.serial,
        origin: active.origin,
        entries: active.matrix.entries.len(),
        error: active.error.map(|e| e.to_string()),
        channel: store(config).state(),
    }
}

fn channel(config: &AgentConfig) -> Result<MatrixChannel, String> {
    let url = config
        .matrix_channel_url
        .as_deref()
        .ok_or("canal da matriz não configurado (matrix_channel_url em agent.toml)")?;
    MatrixChannel::new(url, store(config)).map_err(|e| e.to_string())
}

/// Consulta o canal agora. Só grava no disco: a matriz instalada vale depois de `apply_active`.
pub async fn update_now(
    state: &AgentState,
    actor_uid: Option<u32>,
) -> Result<ChannelOutcome, String> {
    let channel = channel(&state.config)?;
    let _guard = CHANNEL_LOCK.lock().await;
    let client = everydesk_update::fetch::http_client().map_err(|e| e.to_string())?;
    let keys = state.config.trusted_keys();
    let active = load_active(&state.config).serial;
    let result = channel.check_and_install(&client, &keys, active).await;
    let event = match &result {
        Ok(ChannelOutcome::Installed {
            serial,
            previous,
            entries,
        }) => Some(
            AuditEvent::new("agentd", "matrix_installed", Severity::Info)
                .field("serial", *serial)
                .field("previous_serial", *previous)
                .field("entries", *entries as u64),
        ),
        // Consulta sem mudança não entra na auditoria: a cada 6 h por host só geraria ruído.
        Ok(ChannelOutcome::UpToDate { .. }) => None,
        Err(e) => Some(rejected("matrix_update_rejected", e)),
    };
    record(state, event, actor_uid);
    result.map_err(|e| e.to_string())
}

/// Volta para a matriz anterior do canal e bloqueia a série revertida.
pub async fn rollback(state: &AgentState, actor_uid: u32) -> Result<RollbackOutcome, String> {
    let _guard = CHANNEL_LOCK.lock().await;
    let keys = state.config.trusted_keys();
    let result = store(&state.config).rollback(&keys);
    let event = match &result {
        Ok(outcome) => AuditEvent::new("agentd", "matrix_rollback", Severity::Warning)
            .field("from_serial", outcome.from)
            .field("to_serial", outcome.to),
        Err(e) => rejected("matrix_rollback_failed", e),
    };
    record(state, Some(event), Some(actor_uid));
    result.map_err(|e| e.to_string())
}

fn rejected(event: &str, error: &UpdateError) -> AuditEvent {
    AuditEvent::new("agentd", event, Severity::Warning)
        .maybe_code(error.reason())
        .field("error", error.to_string())
}

fn record(state: &AgentState, event: Option<AuditEvent>, actor_uid: Option<u32>) {
    let Some(mut event) = event else {
        return;
    };
    if let Some(uid) = actor_uid {
        event = event.uid(uid);
    }
    if let Err(e) = state.audit.record(event) {
        tracing::error!(error = %e, "falha ao gravar auditoria");
    }
}

/// Troca a matriz aplicada pela vigente no disco e reavalia na hora: endpoint que a matriz nova
/// reprova fecha sem esperar o ciclo.
pub async fn apply_active(state: &AgentState, conn: &zbus::Connection) {
    {
        // Carga e troca sob a trava do canal: fora dela, um laço atrasado reaplicaria a matriz de
        // antes de um rollback.
        let _guard = CHANNEL_LOCK.lock().await;
        state.install_matrix(load_active(&state.config));
    }
    if state.reprobe().await {
        let _ = crate::dbus::emit_capabilities_changed(conn).await;
    }
}

/// Laço periódico do canal; sem canal configurado não há laço.
pub fn spawn(
    state: Arc<AgentState>,
    conn: zbus::Connection,
) -> Option<tokio::task::JoinHandle<()>> {
    state.config.matrix_channel_url.as_ref()?;
    let interval = Duration::from_secs(state.config.matrix_channel_interval_secs).max(MIN_INTERVAL);
    Some(tokio::spawn(async move {
        // Espalha as consultas: depois de um boot em massa, a frota inteira bateria no canal junta.
        tokio::time::sleep(jitter(interval)).await;
        loop {
            match update_now(&state, None).await {
                Ok(ChannelOutcome::Installed { serial, .. }) => {
                    tracing::info!(serial, "nova matriz instalada pelo canal");
                    apply_active(&state, &conn).await;
                }
                Ok(ChannelOutcome::UpToDate { .. }) => {}
                Err(e) => tracing::warn!(error = %e, "canal da matriz"),
            }
            tokio::time::sleep(interval).await;
        }
    }))
}

fn jitter(interval: Duration) -> Duration {
    let mut bytes = [0u8; 4];
    if getrandom::fill(&mut bytes).is_err() {
        return Duration::ZERO;
    }
    interval.mul_f64(0.1 * f64::from(u32::from_le_bytes(bytes)) / f64::from(u32::MAX))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    const MATRIX: &str = "schema_version = 1\n";
    const MATRIX_CHANNEL: &str = r#"schema_version = 1

[[entry]]
id = "do-canal"
distro = { id = "fedora", version = "44" }
backend = { id = "krdp", version = ">=6.8" }
"#;

    fn sign(pair: &minisign::KeyPair, data: &str, comment: &str) -> String {
        minisign::sign(
            Some(&pair.pk),
            &pair.sk,
            data.as_bytes(),
            Some(comment),
            None,
        )
        .unwrap()
        .into_string()
    }

    fn setup() -> (tempfile::TempDir, AgentConfig, minisign::KeyPair) {
        let dir = tempfile::tempdir().unwrap();
        let pair = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let keys_dir = dir.path().join("keys");
        fs::create_dir_all(&keys_dir).unwrap();
        fs::write(
            keys_dir.join("lab.pub"),
            pair.pk.to_box().unwrap().into_string(),
        )
        .unwrap();
        let config = AgentConfig {
            state_dir: dir.path().join("state"),
            matrix_path: dir.path().join("matrix.toml"),
            trusted_keys_dir: keys_dir,
            ..AgentConfig::default()
        };
        (dir, config, pair)
    }

    fn install_channel(config: &AgentConfig, pair: &minisign::KeyPair, serial: u64) {
        let sig = sign(pair, MATRIX_CHANNEL, &format!("serial={serial}"));
        let verified = everydesk_update::matrix_channel::verify_pair(
            MATRIX_CHANNEL.as_bytes(),
            &sig,
            &config.trusted_keys(),
        )
        .unwrap();
        store(config)
            .install(MATRIX_CHANNEL.as_bytes(), &sig, &verified)
            .unwrap();
    }

    #[test]
    fn highest_verified_serial_wins() {
        let (_dir, config, pair) = setup();
        let empty = load_active(&config);
        assert_eq!(empty.origin, MatrixOrigin::Empty);
        assert!(empty.error.is_some());

        fs::write(&config.matrix_path, MATRIX).unwrap();
        fs::write(
            format!("{}.minisig", config.matrix_path.display()),
            sign(&pair, MATRIX, "serial=5"),
        )
        .unwrap();
        let package = load_active(&config);
        assert_eq!((package.origin, package.serial), (MatrixOrigin::Package, 5));

        // Canal com série menor ou igual não vence o pacote.
        install_channel(&config, &pair, 5);
        assert_eq!(load_active(&config).origin, MatrixOrigin::Package);
        install_channel(&config, &pair, 6);
        let active = load_active(&config);
        assert_eq!((active.origin, active.serial), (MatrixOrigin::Channel, 6));
        assert_eq!(active.matrix.entries.len(), 1);

        // Matriz do canal adulterada no disco é ignorada; volta a valer a do pacote.
        fs::write(store(&config).current_matrix_path(), MATRIX).unwrap();
        assert_eq!(load_active(&config).origin, MatrixOrigin::Package);

        let status = status(&config);
        assert_eq!(status.channel.serial, Some(6));
        assert_eq!(status.origin, MatrixOrigin::Package);
    }

    #[test]
    fn missing_channel_url_is_a_clear_error() {
        let (_dir, config, _) = setup();
        assert!(channel(&config).unwrap_err().contains("matrix_channel_url"));
        let config = AgentConfig {
            matrix_channel_url: Some("http://canal.example/matriz/".into()),
            ..config
        };
        assert!(channel(&config).is_err());
    }
}
