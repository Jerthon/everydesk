//! Auditoria local do host (SEC-08, SEC-14): eventos JSON por linha, redação antes de qualquer saída,
//! rotação por tamanho e expurgo por retenção.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

pub use everydesk_core::fsm::Severity;
use everydesk_core::reason::ReasonCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub const REDACTED: &str = "[REDIGIDO]";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts: String,
    pub component: String,
    pub event: String,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<ReasonCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, Value>,
}

impl AuditEvent {
    pub fn new(component: &str, event: &str, severity: Severity) -> Self {
        Self {
            ts: now_rfc3339(),
            component: component.to_owned(),
            event: event.to_owned(),
            severity,
            code: None,
            uid: None,
            session: None,
            fields: BTreeMap::new(),
        }
    }

    pub fn code(mut self, code: ReasonCode) -> Self {
        self.code = Some(code);
        self
    }

    pub fn maybe_code(mut self, code: Option<ReasonCode>) -> Self {
        self.code = code;
        self
    }

    pub fn uid(mut self, uid: u32) -> Self {
        self.uid = Some(uid);
        self
    }

    pub fn session(mut self, session: impl Into<String>) -> Self {
        self.session = Some(session.into());
        self
    }

    pub fn field(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.fields.insert(key.to_owned(), value.into());
        self
    }
}

pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "ticket",
    "credential",
    "cookie",
    "authorization",
    "clipboard",
    "private_key",
    "keytab",
    "otp",
    "pin_code",
];

/// Impressões de certificado e hashes são públicos por natureza e precisam aparecer na auditoria.
const PUBLIC_KEYS: &[&str] = &["fingerprint", "sha256", "hash"];

/// Redação aplicada antes de qualquer saída: por nome de campo, por formato e por segredos conhecidos.
#[derive(Debug, Default)]
pub struct Redactor {
    secrets: Vec<String>,
}

impl Redactor {
    /// Segredos que o processo conhece (ex.: senha de transporte NLA) são removidos de qualquer texto.
    pub fn register_secret(&mut self, secret: &str) {
        // Valores muito curtos gerariam substituições espúrias em textos comuns.
        if secret.chars().count() >= 6 && !self.secrets.iter().any(|s| s == secret) {
            self.secrets.push(secret.to_owned());
        }
    }

    pub fn redact_event(&self, event: &mut AuditEvent) {
        for (key, value) in event.fields.iter_mut() {
            self.redact_value(Some(key), value);
        }
        event.event = self.redact_text(&event.event);
    }

    fn redact_value(&self, key: Option<&str>, value: &mut Value) {
        let key_lower = key.map(str::to_ascii_lowercase);
        let public = key_lower
            .as_deref()
            .is_some_and(|k| PUBLIC_KEYS.iter().any(|p| k.contains(p)));
        if !public
            && key_lower
                .as_deref()
                .is_some_and(|k| SENSITIVE_KEYS.iter().any(|s| k.contains(s)))
        {
            *value = Value::String(REDACTED.to_owned());
            return;
        }
        match value {
            Value::String(text) => {
                if !public && looks_like_secret(text) {
                    *text = REDACTED.to_owned();
                } else {
                    *text = self.redact_text(text);
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|v| self.redact_value(key, v)),
            Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    self.redact_value(Some(k), v);
                }
            }
            _ => {}
        }
    }

    fn redact_text(&self, text: &str) -> String {
        self.secrets.iter().fold(text.to_owned(), |acc, secret| {
            acc.replace(secret.as_str(), REDACTED)
        })
    }
}

fn looks_like_secret(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
        return true;
    }
    if trimmed.contains("-----BEGIN") && trimmed.contains("PRIVATE KEY") {
        return true;
    }
    let segments: Vec<&str> = trimmed.split('.').collect();
    let base64url = |s: &str| {
        s.len() >= 8
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '=')
    };
    if segments.len() == 3 && trimmed.starts_with("eyJ") && segments.iter().all(|s| base64url(s)) {
        return true;
    }
    // Blobs opacos longos (tokens, chaves) sem espaços; frases e caminhos não passam neste filtro.
    trimmed.len() >= 40
        && !trimmed.contains(char::is_whitespace)
        && !trimmed.contains('/')
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '=' | '-' | '_'))
        && trimmed.chars().any(|c| c.is_ascii_digit())
        && trimmed.chars().any(|c| c.is_ascii_alphabetic())
}

#[derive(Debug, Clone)]
pub struct AuditConfig {
    pub path: PathBuf,
    pub max_bytes: u64,
    pub retention_days: u32,
}

impl AuditConfig {
    pub fn new(path: impl Into<PathBuf>, retention_days: u32) -> Self {
        Self {
            path: path.into(),
            max_bytes: 10 * 1024 * 1024,
            retention_days,
        }
    }
}

/// Recebe cada evento já redigido; usado para enviar a auditoria ao Control Plane sem novo ponto de gravação.
pub type AuditTap = Box<dyn Fn(&AuditEvent) + Send + Sync>;

/// Por evento e UID de origem, nos eventos que qualquer conta local provoca à vontade (gancho de
/// retomada, D-Bus sem polkit): folgado para o uso pela interface, curto para uma conta encher o disco
/// ou a fila do CP.
pub const ORIGIN_LIMIT: u32 = 10;
pub const ORIGIN_WINDOW: Duration = Duration::from_secs(60);

/// Janela fixa de uma origem em [`AuditLog::record_limited`].
#[derive(Debug)]
struct OriginWindow {
    component: String,
    start: Instant,
    recorded: u32,
    suppressed: u32,
}

impl OriginWindow {
    fn new(component: &str, start: Instant) -> Self {
        Self {
            component: component.to_owned(),
            start,
            recorded: 0,
            suppressed: 0,
        }
    }

    fn summary(&self, event: &str, origin_uid: u32) -> Option<AuditEvent> {
        (self.suppressed > 0).then(|| {
            AuditEvent::new(&self.component, "audit_suppressed", Severity::Warning)
                .uid(origin_uid)
                .field("event", event)
                .field("suppressed", self.suppressed)
                .field("window_secs", ORIGIN_WINDOW.as_secs())
        })
    }
}

pub struct AuditLog {
    cfg: AuditConfig,
    redactor: Mutex<Redactor>,
    file: Mutex<File>,
    /// Consumidores do evento já redigido (envio ao CP, métricas locais); nunca veem o texto bruto.
    taps: Mutex<Vec<AuditTap>>,
    origins: Mutex<HashMap<(String, u32), OriginWindow>>,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

fn open_append(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .open(path)
}

impl AuditLog {
    pub fn open(cfg: AuditConfig) -> io::Result<Self> {
        if let Some(dir) = cfg.path.parent()
            && !dir.exists()
        {
            fs::create_dir_all(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o750))?;
        }
        let file = open_append(&cfg.path)?;
        Ok(Self {
            cfg,
            redactor: Mutex::new(Redactor::default()),
            file: Mutex::new(file),
            taps: Mutex::new(Vec::new()),
            origins: Mutex::new(HashMap::new()),
        })
    }

    pub fn add_tap(&self, tap: AuditTap) {
        if let Ok(mut taps) = self.taps.lock() {
            taps.push(tap);
        }
    }

    pub fn register_secret(&self, secret: &str) {
        if let Ok(mut redactor) = self.redactor.lock() {
            redactor.register_secret(secret);
        }
    }

    pub fn record(&self, mut event: AuditEvent) -> io::Result<()> {
        if let Ok(redactor) = self.redactor.lock() {
            redactor.redact_event(&mut event);
        }
        emit_tracing(&event);
        let mut line = serde_json::to_string(&event).map_err(io::Error::other)?;
        line.push('\n');
        let mut file = self
            .file
            .lock()
            .map_err(|_| io::Error::other("lock da auditoria envenenado"))?;
        if file.metadata()?.len() + line.len() as u64 > self.cfg.max_bytes {
            *file = self.rotate()?;
        }
        file.write_all(line.as_bytes())?;
        file.flush()?;
        drop(file);
        if let Ok(taps) = self.taps.lock() {
            for tap in taps.iter() {
                tap(&event);
            }
        }
        Ok(())
    }

    /// Para evento que uma conta local dispara à vontade: até [`ORIGIN_LIMIT`] por [`ORIGIN_WINDOW`] e
    /// por (evento, UID de origem). O excedente não é gravado, mas sai contado num `audit_suppressed`
    /// quando a janela fecha.
    pub fn record_limited(&self, event: AuditEvent, origin_uid: u32) -> io::Result<()> {
        self.record_limited_at(event, origin_uid, Instant::now())
    }

    fn record_limited_at(
        &self,
        event: AuditEvent,
        origin_uid: u32,
        now: Instant,
    ) -> io::Result<()> {
        let (closed, admitted) = {
            let mut origins = self.origins.lock().unwrap_or_else(PoisonError::into_inner);
            let window = origins
                .entry((event.event.clone(), origin_uid))
                .or_insert_with(|| OriginWindow::new(&event.component, now));
            let mut closed = None;
            if now.duration_since(window.start) >= ORIGIN_WINDOW {
                closed = window.summary(&event.event, origin_uid);
                *window = OriginWindow::new(&event.component, now);
            }
            let admitted = window.recorded < ORIGIN_LIMIT;
            if admitted {
                window.recorded += 1;
            } else {
                window.suppressed += 1;
            }
            (closed, admitted)
        };
        if let Some(summary) = closed {
            self.record(summary)?;
        }
        if admitted { self.record(event) } else { Ok(()) }
    }

    /// Fecha as janelas vencidas, com o resumo do que cada uma suprimiu, e esquece as origens paradas.
    pub fn flush_suppressed(&self) -> io::Result<()> {
        self.flush_suppressed_at(Instant::now())
    }

    fn flush_suppressed_at(&self, now: Instant) -> io::Result<()> {
        let mut summaries = Vec::new();
        self.origins
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(event, uid), window| {
                if now.duration_since(window.start) < ORIGIN_WINDOW {
                    return true;
                }
                summaries.extend(window.summary(event, *uid));
                false
            });
        for summary in summaries {
            self.record(summary)?;
        }
        Ok(())
    }

    fn rotate(&self) -> io::Result<File> {
        let stamp = OffsetDateTime::now_utc().unix_timestamp_nanos();
        let rotated = self.cfg.path.with_extension(format!("{stamp}.jsonl"));
        fs::rename(&self.cfg.path, rotated)?;
        open_append(&self.cfg.path)
    }

    /// Últimos eventos; `uid` restringe ao titular (ação `audit.read` sem privilégio de admin).
    pub fn tail(&self, limit: usize, uid: Option<u32>) -> io::Result<Vec<AuditEvent>> {
        let reader = BufReader::new(File::open(&self.cfg.path)?);
        let mut events: Vec<AuditEvent> = reader
            .lines()
            .map_while(Result::ok)
            .filter_map(|line| serde_json::from_str::<AuditEvent>(&line).ok())
            .filter(|e| uid.is_none() || e.uid == uid)
            .collect();
        let start = events.len().saturating_sub(limit);
        Ok(events.split_off(start))
    }

    /// Remove arquivos rotacionados além da retenção; o arquivo corrente nunca é apagado.
    pub fn purge_expired(&self, now: SystemTime) -> io::Result<usize> {
        let Some(dir) = self.cfg.path.parent() else {
            return Ok(0);
        };
        let stem = self
            .cfg
            .path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("audit")
            .to_owned();
        let max_age = Duration::from_secs(u64::from(self.cfg.retention_days) * 86_400);
        let mut removed = 0;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path == self.cfg.path
                || !name.starts_with(&format!("{stem}."))
                || !name.ends_with(".jsonl")
            {
                continue;
            }
            let age = entry
                .metadata()?
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .unwrap_or_default();
            if age > max_age {
                fs::remove_file(path)?;
                removed += 1;
            }
        }
        Ok(removed)
    }
}

fn emit_tracing(event: &AuditEvent) {
    let code = event.code.map(|c| c.code()).unwrap_or("-");
    match event.severity {
        Severity::Info => {
            tracing::info!(target: "everydesk::audit", event = %event.event, code, "auditoria")
        }
        Severity::Warning => {
            tracing::warn!(target: "everydesk::audit", event = %event.event, code, "auditoria")
        }
        Severity::Critical => {
            tracing::error!(target: "everydesk::audit", event = %event.event, code, "auditoria")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JWT: &str =
        "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLWZha2UtYWJjZGVm";

    fn log(dir: &tempfile::TempDir) -> AuditLog {
        AuditLog::open(AuditConfig::new(dir.path().join("audit.jsonl"), 90)).unwrap()
    }

    #[test]
    fn known_secrets_never_reach_disk() {
        let dir = tempfile::tempdir().unwrap();
        let audit = log(&dir);
        audit.register_secret("S3nh4-Transporte!");
        audit
            .record(
                AuditEvent::new("agentd", "provision", Severity::Info)
                    .field("password", "S3nh4-Transporte!")
                    .field("detalhe", "grdctl falhou com S3nh4-Transporte! no stderr")
                    .field("auth_header", format!("Bearer {JWT}"))
                    .field("token_like", JWT)
                    .field(
                        "nested",
                        serde_json::json!({"client_secret": "abc123456", "ok": "texto livre"}),
                    ),
            )
            .unwrap();
        let content = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(!content.contains("S3nh4-Transporte!"));
        assert!(!content.contains(JWT));
        assert!(!content.contains("abc123456"));
        assert!(content.contains("texto livre"));
    }

    #[test]
    fn fingerprints_are_kept() {
        let mut redactor = Redactor::default();
        let fp = "a".repeat(32) + &"1".repeat(32);
        let mut event =
            AuditEvent::new("agentd", "cert", Severity::Info).field("cert_sha256", fp.clone());
        redactor.register_secret("irrelevante");
        redactor.redact_event(&mut event);
        assert_eq!(event.fields["cert_sha256"], Value::String(fp));
    }

    #[test]
    fn opaque_blobs_are_redacted_but_paths_and_sentences_are_not() {
        assert!(looks_like_secret(
            "dGhpcyBpcyBhIHZlcnkgbG9uZyBzZWNyZXQgdmFsdWUxMjM0NTY3OA=="
        ));
        assert!(!looks_like_secret("/var/lib/everydesk/state/2.json"));
        assert!(!looks_like_secret(
            "conexão negada pela política de horário"
        ));
    }

    #[test]
    fn tail_filters_by_owner() {
        let dir = tempfile::tempdir().unwrap();
        let audit = log(&dir);
        audit
            .record(AuditEvent::new("agentd", "a", Severity::Info).uid(1000))
            .unwrap();
        audit
            .record(AuditEvent::new("agentd", "b", Severity::Info).uid(1001))
            .unwrap();
        audit
            .record(AuditEvent::new("agentd", "c", Severity::Critical).uid(1000))
            .unwrap();
        let own = audit.tail(10, Some(1000)).unwrap();
        assert_eq!(
            own.iter().map(|e| e.event.as_str()).collect::<Vec<_>>(),
            ["a", "c"]
        );
        assert_eq!(audit.tail(1, None).unwrap()[0].event, "c");
    }

    #[test]
    fn rotation_and_retention() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = AuditConfig::new(dir.path().join("audit.jsonl"), 1);
        cfg.max_bytes = 200;
        let audit = AuditLog::open(cfg).unwrap();
        for i in 0..10 {
            audit
                .record(AuditEvent::new(
                    "agentd",
                    &format!("evento-{i}"),
                    Severity::Info,
                ))
                .unwrap();
        }
        let rotated = fs::read_dir(dir.path()).unwrap().count() - 1;
        assert!(rotated >= 1);
        let future = SystemTime::now() + Duration::from_secs(3 * 86_400);
        assert_eq!(audit.purge_expired(future).unwrap(), rotated);
        assert!(dir.path().join("audit.jsonl").exists());
    }

    #[test]
    fn tap_receives_redacted_events() {
        let dir = tempfile::tempdir().unwrap();
        let audit = log(&dir);
        audit.register_secret("segredo-de-teste");
        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        audit.add_tap(Box::new(move |e| sink.lock().unwrap().push(e.clone())));
        audit
            .record(
                AuditEvent::new("agentd", "x", Severity::Info)
                    .field("detalhe", "com segredo-de-teste"),
            )
            .unwrap();
        let events = seen.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].fields["detalhe"],
            Value::String(format!("com {REDACTED}"))
        );
    }

    #[test]
    fn file_permissions_are_restrictive() {
        let dir = tempfile::tempdir().unwrap();
        let audit = log(&dir);
        audit
            .record(AuditEvent::new("agentd", "x", Severity::Info))
            .unwrap();
        let mode = fs::metadata(dir.path().join("audit.jsonl"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o640);
    }

    fn named(audit: &AuditLog, name: &str) -> Vec<AuditEvent> {
        audit
            .tail(1000, None)
            .unwrap()
            .into_iter()
            .filter(|e| e.event == name)
            .collect()
    }

    /// Cada evento e UID de origem tem a própria janela; o excedente sai contado quando ela fecha.
    #[test]
    fn local_flood_is_capped_per_origin_and_counted() {
        let dir = tempfile::tempdir().unwrap();
        let audit = log(&dir);
        let read = |uid| AuditEvent::new("agentd", "audit_read", Severity::Info).uid(uid);
        let t0 = Instant::now();
        for _ in 0..ORIGIN_LIMIT + 5 {
            audit.record_limited_at(read(1000), 1000, t0).unwrap();
        }
        audit.record_limited_at(read(1001), 1001, t0).unwrap();
        audit
            .record_limited_at(
                AuditEvent::new("agentd", "media_settings_changed", Severity::Info),
                1000,
                t0,
            )
            .unwrap();
        assert_eq!(named(&audit, "audit_read").len(), ORIGIN_LIMIT as usize + 1);
        assert_eq!(named(&audit, "media_settings_changed").len(), 1);
        assert!(named(&audit, "audit_suppressed").is_empty());

        audit
            .record_limited_at(read(1000), 1000, t0 + ORIGIN_WINDOW)
            .unwrap();
        let summary = named(&audit, "audit_suppressed");
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].uid, Some(1000));
        assert_eq!(summary[0].fields["event"], "audit_read");
        assert_eq!(summary[0].fields["suppressed"], 5);
        assert_eq!(named(&audit, "audit_read").len(), ORIGIN_LIMIT as usize + 2);
    }

    /// Origem que parou de mandar: a varredura periódica fecha a janela, conta o excedente uma vez só e
    /// esquece a origem.
    #[test]
    fn idle_origin_is_counted_once_and_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let audit = log(&dir);
        let t0 = Instant::now();
        for _ in 0..ORIGIN_LIMIT + 2 {
            let refused =
                AuditEvent::new("reclaim", "reclaim_hook_refused", Severity::Warning).uid(0);
            audit.record_limited_at(refused, 1000, t0).unwrap();
        }
        audit.flush_suppressed_at(t0 + ORIGIN_WINDOW / 2).unwrap();
        assert!(named(&audit, "audit_suppressed").is_empty());
        audit.flush_suppressed_at(t0 + ORIGIN_WINDOW).unwrap();
        audit.flush_suppressed_at(t0 + ORIGIN_WINDOW * 3).unwrap();
        let summary = named(&audit, "audit_suppressed");
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].component, "reclaim");
        assert_eq!(summary[0].uid, Some(1000));
        assert_eq!(summary[0].fields["suppressed"], 2);
        assert!(audit.origins.lock().unwrap().is_empty());
    }
}
