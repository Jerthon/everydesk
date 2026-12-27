//! Job de retenção: expurgo de eventos e sessões antigos e truncamento de IP.

use std::time::{Duration, Instant};

use sqlx::PgPool;
use tokio::task::JoinHandle;

use crate::AppState;
use crate::config::RetentionConfig;

/// Chave do advisory lock: com mais de uma instância, só uma executa o job por vez.
const ADVISORY_LOCK_KEY: i64 = 0x4544_5245_5445_4e54;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RetentionReport {
    pub events_deleted: u64,
    pub event_ips_truncated: u64,
    pub session_ips_truncated: u64,
    pub sessions_closed: u64,
    pub sessions_deleted: u64,
    pub housekeeping_rows: u64,
}

// IPv4 vira /24 e IPv6 vira /48; o filtro por masklen evita retruncar linhas já tratadas.
const TRUNCATE_EVENT_IPS: &str = "UPDATE events \
    SET source_ip = network(set_masklen(source_ip, CASE family(source_ip) WHEN 4 THEN 24 ELSE 48 END))::inet \
    WHERE source_ip IS NOT NULL \
      AND masklen(source_ip) = CASE family(source_ip) WHEN 4 THEN 32 ELSE 128 END \
      AND ts < now() - make_interval(days => $1)";

const TRUNCATE_SESSION_IPS: &str = "UPDATE session_connections \
    SET source_ip = network(set_masklen(source_ip, CASE family(source_ip) WHEN 4 THEN 24 ELSE 48 END))::inet \
    WHERE source_ip IS NOT NULL \
      AND masklen(source_ip) = CASE family(source_ip) WHEN 4 THEN 32 ELSE 128 END \
      AND started_at < now() - make_interval(days => $1)";

/// Confere se o pool consegue expurgar e anonimizar. Sem isso o job falharia em silêncio a cada
/// rodada e o CP descumpriria os prazos de retenção.
pub async fn check_privileges(db: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT has_table_privilege('events', 'UPDATE') AND has_table_privilege('events', 'DELETE') \
            AND has_table_privilege('session_connections', 'UPDATE') \
            AND has_table_privilege('session_connections', 'DELETE') \
            AND has_table_privilege('users', 'UPDATE') \
            AND has_table_privilege('user_groups', 'SELECT') \
            AND has_table_privilege('user_groups', 'DELETE')",
    )
    .fetch_one(db)
    .await
}

/// Executa uma rodada; `None` quando outra instância já está com o lock.
pub async fn run_once(
    db: &PgPool,
    config: &RetentionConfig,
) -> Result<Option<RetentionReport>, sqlx::Error> {
    let days = |value: u32| i32::try_from(value).unwrap_or(i32::MAX);
    let mut tx = db.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(ADVISORY_LOCK_KEY)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(None);
    }
    sqlx::query("SET LOCAL everydesk.retention = 'on'")
        .execute(&mut *tx)
        .await?;
    let mut report = RetentionReport {
        events_deleted: sqlx::query(
            "DELETE FROM events WHERE ts < now() - make_interval(days => $1)",
        )
        .bind(days(config.events_days))
        .execute(&mut *tx)
        .await?
        .rows_affected(),
        ..RetentionReport::default()
    };
    report.event_ips_truncated = sqlx::query(TRUNCATE_EVENT_IPS)
        .bind(days(config.ip_truncate_days))
        .execute(&mut *tx)
        .await?
        .rows_affected();
    // Autorizações que não viraram sessão e sessões de agentes que sumiram. A não iniciada só
    // fecha depois de a liberação dinâmica expirar, para o stream ainda reenviá-la a um agente que
    // reconecte dentro da validade. Revogadas sem confirmação continuam abertas para serem
    // reenviadas quando o agente voltar; só fecham se o host foi revogado (não volta mais) ou
    // depois de 7 dias.
    report.sessions_closed = sqlx::query(
        "UPDATE session_connections s SET ended_at = now(), \
             end_cause = CASE WHEN s.revoked_at IS NOT NULL THEN 'revocation_unconfirmed' \
                              WHEN s.last_reported_at IS NULL THEN 'not_started' ELSE 'agent_lost' END \
         WHERE s.ended_at IS NULL AND ( \
             (s.revoked_at IS NULL AND s.last_reported_at IS NULL \
                 AND s.started_at < now() - interval '15 minutes' \
                 AND (s.grant_valid_until IS NULL OR s.grant_valid_until < now())) \
             OR (s.revoked_at IS NULL AND s.last_reported_at < now() - interval '30 minutes') \
             OR (s.revoked_at IS NOT NULL AND (s.revoked_at < now() - interval '7 days' \
                 OR EXISTS (SELECT 1 FROM devices d WHERE d.id = s.host_device_id AND d.status = 'revoked'))))",
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    report.sessions_deleted = sqlx::query(
        "DELETE FROM session_connections \
         WHERE ended_at IS NOT NULL AND started_at < now() - make_interval(days => $1)",
    )
    .bind(days(config.sessions_days))
    .execute(&mut *tx)
    .await?
    .rows_affected();
    report.session_ips_truncated = sqlx::query(TRUNCATE_SESSION_IPS)
        .bind(days(config.ip_truncate_days))
        .execute(&mut *tx)
        .await?
        .rows_affected();
    for sql in [
        "DELETE FROM console_sessions WHERE expires_at < now()",
        "DELETE FROM console_login_states WHERE expires_at < now()",
        "DELETE FROM enrollment_tokens WHERE used_at IS NULL AND expires_at < now() - interval '30 days'",
    ] {
        report.housekeeping_rows += sqlx::query(sql).execute(&mut *tx).await?.rows_affected();
    }
    tx.commit().await?;
    Ok(Some(report))
}

pub fn spawn(state: AppState) -> JoinHandle<()> {
    tokio::spawn(async move {
        let minutes = u64::from(state.config.retention.interval_minutes);
        let mut retention = tokio::time::interval(Duration::from_secs(minutes * 60));
        retention.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut sweep = tokio::time::interval(Duration::from_secs(60));
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = retention.tick() => {
                    match run_once(&state.maintenance_db, &state.config.retention).await {
                        Ok(Some(report)) => tracing::info!(?report, "retenção executada"),
                        Ok(None) => tracing::debug!("retenção em execução em outra instância"),
                        Err(err) => tracing::error!(error = %err, "falha no job de retenção"),
                    }
                }
                _ = sweep.tick() => {
                    state.nonces.purge(Instant::now());
                    state.enroll_limiter.purge();
                    state.auth_failures.purge();
                    state.login_limiter.purge();
                }
            }
        }
    })
}
