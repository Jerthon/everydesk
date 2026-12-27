//! Cliente do Control Plane (ADR-025): enrollment com chave Ed25519 gerada no host, requisições
//! assinadas, heartbeat com `privacy_state`, envio da auditoria, política assinada e stream de revogações.
//! O agente funciona sem o CP (§8.1); tudo aqui é aditivo e falha sem afetar a privacidade local.

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use everydesk_audit::{AuditEvent, Severity};
use everydesk_broker::{SessionStatus, ShareRequest};
use everydesk_core::fsm::TerminateReason;
use everydesk_core::mode::ShareScope;
use everydesk_core::policy::PolicyDocument;
use everydesk_core::reason::ReasonCode;
use everydesk_core::state::PrivacyState;
use everydesk_core::unattended;
use everydesk_probe::net;
use everydesk_probe::transport::{canonical, transport_id};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::sse::SseParser;
use crate::state::AgentState;

const EVENT_QUEUE: usize = 2_000;
const EVENT_BATCH: usize = 200;
/// Folga de relógio entre host e CP: o CP aceita pedido com até 60 s de diferença e a política mais
/// curta vale 1 min, então resposta legítima nunca chega vencida além disso.
const CLOCK_TOLERANCE: time::Duration = time::Duration::minutes(2);
/// Prazo para ver cair a conexão revogada: a meta entre a revogação no CP e o encerramento no host
/// (SEC-10).
const REVOKE_DEADLINE: Duration = Duration::from_secs(5);
/// O CP manda keep-alive a cada 15 s. O keepalive do TCP só pega par morto: CP ou proxy travado com o
/// TCP de pé deixaria o agente surdo para revogações sem prazo.
const STREAM_IDLE: Duration = Duration::from_secs(45);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Enrollment {
    pub url: String,
    pub device_id: Uuid,
    pub cp_public_key: String,
    pub cp_key_id: String,
}

#[derive(Debug, Clone)]
pub struct CpPaths {
    enrollment: PathBuf,
    key: PathBuf,
    policy: PathBuf,
}

impl CpPaths {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            enrollment: state_dir.join("cp-enrollment.json"),
            key: state_dir.join("device.key"),
            policy: state_dir.join("cp-policy.json"),
        }
    }
}

/// HTTPS obrigatório: HTTP só em loopback, para testes locais sem expor a assinatura em rede.
pub fn validate_url(url: &str) -> Result<String, String> {
    let parsed = reqwest::Url::parse(url.trim()).map_err(|e| format!("URL inválida: {e}"))?;
    let loopback = matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    match parsed.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => return Err("o Control Plane exige https (http só em loopback)".to_owned()),
    }
    if !parsed.path().trim_end_matches('/').is_empty() || parsed.query().is_some() {
        return Err("informe só a origem do Control Plane, sem caminho".to_owned());
    }
    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    crate::config::write_atomic(path, data, 0o600)
}

pub fn load(paths: &CpPaths) -> Option<(Enrollment, SigningKey)> {
    let enrollment: Enrollment = serde_json::from_slice(&fs::read(&paths.enrollment).ok()?).ok()?;
    let pem = fs::read_to_string(&paths.key).ok()?;
    let key = SigningKey::from_pkcs8_pem(&pem).ok()?;
    Some((enrollment, key))
}

/// Política do CP guardada na última atualização, reverificada com a chave do registro antes de usar.
/// Vencida também vale: é a última política conhecida até o CP responder. O id só sai da assinatura
/// amarrada a este dispositivo; cache de um CP anterior a ela vale sem id, e o primeiro anúncio busca.
pub fn cached_policy(paths: &CpPaths) -> Option<(PolicyDocument, Option<Uuid>)> {
    let (enrollment, _) = load(paths)?;
    let cp_key: [u8; 32] = STANDARD
        .decode(&enrollment.cp_public_key)
        .ok()?
        .try_into()
        .ok()?;
    let key = VerifyingKey::from_bytes(&cp_key).ok()?;
    let raw: Value = serde_json::from_slice(&fs::read(&paths.policy).ok()?).ok()?;
    if raw.get("bound_signature").is_none() {
        return verify_policy(&key, &raw).ok().map(|(doc, _)| (doc, None));
    }
    verify_bound(&key, enrollment.device_id, &raw)
        .ok()
        .map(|(doc, id, _)| (doc, Some(id)))
}

fn store_policy(paths: &CpPaths, raw: &Value) -> std::io::Result<()> {
    write_private(&paths.policy, &serde_json::to_vec(raw)?)
}

/// Política do CP, anunciada ou aplicada. O id entra na comparação porque cada política conta as
/// próprias versões: trocar a política do host pode manter o número ou até baixá-lo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PolicyRef {
    id: Uuid,
    version: u64,
}

impl PolicyRef {
    fn announced(id: Option<Uuid>, version: Option<u64>) -> Option<Self> {
        id.zip(version).map(|(id, version)| Self { id, version })
    }

    fn from_heartbeat(reply: &Value) -> Option<Self> {
        Self::announced(
            reply
                .get("policy_id")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok()),
            reply.get("policy_version").and_then(Value::as_u64),
        )
    }
}

/// Versão menor da mesma política é rollback (replay de resposta antiga). Outra política pode ter
/// qualquer número, e sem política do CP em vigor (só a local) não há o que comparar.
fn is_rollback(applied: Option<PolicyRef>, fetched: PolicyRef) -> bool {
    applied.is_some_and(|a| a.id == fetched.id && fetched.version < a.version)
}

pub fn http_client() -> Result<reqwest::Client, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        // Redirecionamento levaria a assinatura do dispositivo para outra origem.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())
}

fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

#[derive(Debug, Deserialize)]
struct EnrollResponse {
    device_id: Uuid,
    cp_public_key: String,
    cp_key_id: String,
}

#[derive(Debug, Clone)]
pub struct HostIdentity {
    pub os: String,
    pub os_version: String,
    pub hostname: String,
}

/// Por que o cadastro não saiu: sem rede ou com o CP fora do ar vale tentar de novo; com a recusa do
/// CP, não (o token não vale mais ou o pedido não presta).
#[derive(Debug)]
pub enum EnrollError {
    Retry(String),
    Refused(String),
}

impl EnrollError {
    pub fn message(&self) -> &str {
        match self {
            Self::Retry(m) | Self::Refused(m) => m,
        }
    }
}

/// 429 e 5xx passam; qualquer outra recusa do CP (token usado, revogado ou inexistente, chave repetida)
/// não muda se o pedido for repetido.
fn status_is_transient(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

/// A chave privada nasce e fica no host; o CP só recebe a pública.
pub async fn enroll_classified(
    paths: &CpPaths,
    url: &str,
    token: &str,
    host: &HostIdentity,
) -> Result<Enrollment, EnrollError> {
    if paths.enrollment.exists() {
        return Err(EnrollError::Refused(
            "host já registrado; desprovisione antes de registrar de novo".to_owned(),
        ));
    }
    let url = validate_url(url).map_err(EnrollError::Refused)?;
    let key = SigningKey::from_bytes(&random::<32>().map_err(EnrollError::Retry)?);
    let pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| EnrollError::Retry(e.to_string()))?;
    write_private(&paths.key, pem.as_bytes()).map_err(|e| EnrollError::Retry(e.to_string()))?;
    let body = json!({
        "token": token,
        "public_key": STANDARD.encode(key.verifying_key().to_bytes()),
        "kind": "host",
        "os": host.os,
        "os_version": host.os_version,
        "logical_hostname": host.hostname,
        "agent_version": env!("CARGO_PKG_VERSION"),
    });
    let result = async {
        let response = http_client()
            .map_err(EnrollError::Retry)?
            .post(format!("{url}/v1/devices/enroll"))
            .timeout(Duration::from_secs(15))
            .json(&body)
            .send()
            .await
            .map_err(|e| EnrollError::Retry(format!("Control Plane inalcançável: {e}")))?;
        let status = response.status();
        if !status.is_success() {
            let message = format!(
                "enrollment recusado pelo Control Plane (HTTP {})",
                status.as_u16()
            );
            return Err(if status_is_transient(status) {
                EnrollError::Retry(message)
            } else {
                EnrollError::Refused(message)
            });
        }
        let parsed: EnrollResponse = response
            .json()
            .await
            .map_err(|e| EnrollError::Retry(e.to_string()))?;
        Ok(Enrollment {
            url: url.clone(),
            device_id: parsed.device_id,
            cp_public_key: parsed.cp_public_key,
            cp_key_id: parsed.cp_key_id,
        })
    }
    .await;
    match result {
        Ok(enrollment) => {
            let data = serde_json::to_vec_pretty(&enrollment)
                .map_err(|e| EnrollError::Retry(e.to_string()))?;
            write_private(&paths.enrollment, &data)
                .map_err(|e| EnrollError::Retry(e.to_string()))?;
            Ok(enrollment)
        }
        Err(e) => {
            // Chave sem registro não serve para nada e não deve ficar no disco.
            let _ = fs::remove_file(&paths.key);
            Err(e)
        }
    }
}

pub fn canonical_message(
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    nonce_hex: &str,
    body: &[u8],
) -> String {
    format!(
        "EDv1\n{method}\n{path_and_query}\n{timestamp}\n{nonce_hex}\n{}",
        hex::encode(Sha256::digest(body))
    )
}

/// Verifica a política com a chave do CP sobre o JCS dos valores recebidos: não depende de reserializar
/// o `PolicyDocument`, que poderia divergir byte a byte entre versões do core. Esta assinatura não cobre
/// política, dispositivo nem pedido; só serve para o cache gravado antes da assinatura amarrada.
pub fn verify_policy(
    cp_key: &VerifyingKey,
    raw: &Value,
) -> Result<(PolicyDocument, OffsetDateTime), String> {
    let policy = raw.get("policy").ok_or("resposta sem policy")?;
    let valid_until = raw.get("valid_until").ok_or("resposta sem valid_until")?;
    check_signature(
        cp_key,
        &json!({ "policy": policy, "valid_until": valid_until }),
        raw.get("signature"),
    )?;
    signed_document(policy, valid_until)
}

/// Política assinada para este dispositivo, com o id da política dentro da assinatura. O nonce do
/// pedido também é assinado; só quem buscou sabe se é o seu.
fn verify_bound(
    cp_key: &VerifyingKey,
    device_id: Uuid,
    raw: &Value,
) -> Result<(PolicyDocument, Uuid, OffsetDateTime), String> {
    if raw.get("bound_signature").is_none() {
        return Err(
            "resposta sem assinatura amarrada ao pedido: atualize o CP antes dos agentes"
                .to_owned(),
        );
    }
    let field = |name: &str| raw.get(name).ok_or_else(|| format!("resposta sem {name}"));
    let signed = json!({
        "device_id": field("device_id")?,
        "policy": field("policy")?,
        "policy_id": field("policy_id")?,
        "request_nonce": field("request_nonce")?,
        "valid_until": field("valid_until")?,
    });
    check_signature(cp_key, &signed, raw.get("bound_signature"))?;
    let uuid = |name: &str| signed[name].as_str().and_then(|s| s.parse::<Uuid>().ok());
    if uuid("device_id") != Some(device_id) {
        return Err("política assinada para outro dispositivo".to_owned());
    }
    let policy_id = uuid("policy_id").ok_or("policy_id malformado")?;
    let (doc, until) = signed_document(&signed["policy"], &signed["valid_until"])?;
    Ok((doc, policy_id, until))
}

fn check_signature(
    cp_key: &VerifyingKey,
    signed: &Value,
    signature: Option<&Value>,
) -> Result<(), String> {
    let signature = signature
        .and_then(Value::as_str)
        .ok_or("resposta sem assinatura")?;
    let signature: [u8; 64] = STANDARD
        .decode(signature)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("assinatura malformada")?;
    let canonical = serde_jcs::to_vec(signed).map_err(|e| e.to_string())?;
    cp_key
        .verify(&canonical, &Signature::from_bytes(&signature))
        .map_err(|_| "assinatura da política inválida".to_owned())
}

fn signed_document(
    policy: &Value,
    valid_until: &Value,
) -> Result<(PolicyDocument, OffsetDateTime), String> {
    let doc = PolicyDocument::from_json(&policy.to_string()).map_err(|e| e.to_string())?;
    let until = OffsetDateTime::parse(valid_until.as_str().unwrap_or_default(), &Rfc3339)
        .map_err(|e| e.to_string())?;
    Ok((doc, until))
}

#[derive(Debug, Clone)]
pub struct CpClient {
    http: reqwest::Client,
    base: String,
    device_id: Uuid,
    key: Arc<SigningKey>,
    cp_key: VerifyingKey,
}

impl CpClient {
    pub fn new(enrollment: &Enrollment, key: SigningKey) -> Result<Self, String> {
        let cp_key_bytes: [u8; 32] = STANDARD
            .decode(&enrollment.cp_public_key)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("chave pública do CP malformada")?;
        Ok(Self {
            http: http_client()?,
            base: validate_url(&enrollment.url)?,
            device_id: enrollment.device_id,
            key: Arc::new(key),
            cp_key: VerifyingKey::from_bytes(&cp_key_bytes).map_err(|e| e.to_string())?,
        })
    }

    fn signed(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Vec<u8>,
    ) -> Result<reqwest::RequestBuilder, String> {
        Ok(self.signed_with_nonce(method, path, body, &hex::encode(random::<16>()?)))
    }

    fn signed_with_nonce(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Vec<u8>,
        nonce: &str,
    ) -> reqwest::RequestBuilder {
        let timestamp = OffsetDateTime::now_utc().unix_timestamp();
        let message = canonical_message(method.as_str(), path, timestamp, nonce, &body);
        let signature = STANDARD.encode(self.key.sign(message.as_bytes()).to_bytes());
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.base))
            .header("x-everydesk-device", self.device_id.to_string())
            .header("x-everydesk-timestamp", timestamp.to_string())
            .header("x-everydesk-nonce", nonce)
            .header("x-everydesk-signature", signature);
        if !body.is_empty() {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        request
    }

    async fn post_json(&self, path: &str, body: &Value) -> Result<Value, String> {
        let bytes = serde_json::to_vec(body).map_err(|e| e.to_string())?;
        let response = self
            .signed(reqwest::Method::POST, path, bytes)?
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("{path}: HTTP {}", status.as_u16()));
        }
        response.json().await.map_err(|e| e.to_string())
    }

    /// `Err(Some(status))` quando o CP respondeu com erro; `Err(None)` quando nem houve resposta.
    async fn post_events(&self, events: &[Value]) -> Result<(), Option<u16>> {
        let body = serde_json::to_vec(&json!({ "events": events })).map_err(|_| None)?;
        let response = self
            .signed(reqwest::Method::POST, "/v1/agents/me/events", body)
            .map_err(|_| None)?
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(|_| None)?;
        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(Some(status.as_u16()))
        }
    }

    /// Só aceita a resposta assinada para este dispositivo e para este pedido: resposta capturada de
    /// outra busca, de outro host ou já vencida não substitui a política vigente.
    pub async fn fetch_policy(&self) -> Result<(PolicyDocument, Uuid, Value), String> {
        let nonce = hex::encode(random::<16>()?);
        let response = self
            .signed_with_nonce(
                reqwest::Method::GET,
                "/v1/agents/me/policy",
                Vec::new(),
                &nonce,
            )
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !response.status().is_success() {
            return Err(format!("política: HTTP {}", response.status().as_u16()));
        }
        let raw: Value = response.json().await.map_err(|e| e.to_string())?;
        let (doc, policy_id, until) = verify_bound(&self.cp_key, self.device_id, &raw)?;
        if raw.get("request_nonce").and_then(Value::as_str) != Some(nonce.as_str()) {
            return Err("política assinada para outro pedido; ignorada".to_owned());
        }
        if until + CLOCK_TOLERANCE < OffsetDateTime::now_utc() {
            return Err("política do CP já vencida; ignorada".to_owned());
        }
        Ok((doc, policy_id, raw))
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMessage {
    Hello {
        policy_id: Option<Uuid>,
        policy_version: Option<u64>,
    },
    DynamicGrant {
        session_id: Uuid,
        endpoint_local_id: String,
        port: u16,
        source_ip: IpAddr,
        valid_until: String,
    },
    RevokeSession {
        session_id: Uuid,
        reason: String,
    },
    PolicyChanged {
        policy_id: Uuid,
        version: u64,
    },
    ShareRequest {
        session_id: Uuid,
        scope: ShareScope,
        duration_minutes: u32,
    },
    ShareStop {
        session_id: Uuid,
    },
    DeviceRevoked,
    /// Mensagem nova de um CP mais recente: ignorada, nunca interpretada por aproximação.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone)]
struct Grant {
    session_id: Uuid,
    port: u16,
    source_ip: IpAddr,
    valid_until: OffsetDateTime,
}

/// Ids de sessão do CP: o da liberação dinâmica para clientes EveryDesk, um UUID local para os demais.
#[derive(Debug, Default)]
pub struct SessionMap {
    grants: Vec<Grant>,
    local: HashMap<(String, String), Uuid>,
}

impl SessionMap {
    fn add_grant(&mut self, grant: Grant) {
        self.grants.retain(|g| {
            g.valid_until > OffsetDateTime::now_utc() && g.session_id != grant.session_id
        });
        self.grants.push(grant);
    }

    /// (uuid, veio de liberação do CP) para uma sessão com transporte vivo.
    fn id_for(&mut self, status: &SessionStatus, port: u16) -> Option<(Uuid, bool)> {
        let remote = status.remote.as_ref()?;
        let ip: Option<IpAddr> = remote.parse::<std::net::SocketAddr>().ok().map(|a| a.ip());
        let now = OffsetDateTime::now_utc();
        if let Some(g) = self
            .grants
            .iter()
            .find(|g| Some(g.source_ip) == ip && g.port == port && g.valid_until > now)
        {
            return Some((g.session_id, true));
        }
        let key = (status.session_id.clone(), remote.clone());
        Some((*self.local.entry(key).or_insert_with(Uuid::new_v4), false))
    }

    fn retain_live(&mut self, live: &[(String, String)]) {
        self.local.retain(|k, _| live.contains(k));
    }
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct CpStatus {
    pub enrolled: bool,
    pub url: Option<String>,
    pub device_id: Option<Uuid>,
    pub last_heartbeat_ok: Option<String>,
    pub last_error: Option<String>,
    pub policy_id: Option<Uuid>,
    pub policy_version: Option<u64>,
    pub device_revoked: bool,
}

pub struct CpRuntime {
    client: CpClient,
    state: Arc<AgentState>,
    conn: zbus::Connection,
    sessions: Mutex<SessionMap>,
    /// `None` enquanto vale a política local: qualquer anúncio do CP é buscado.
    applied: Mutex<Option<PolicyRef>>,
    /// Heartbeat e stream anunciam a mesma política: em série, a comparação com a aplicada e a troca
    /// não se intercalam (busca mais velha sobrescrevia a nova) e ela não é buscada duas vezes.
    policy_lock: tokio::sync::Mutex<()>,
}

impl CpRuntime {
    fn applied_policy(&self) -> Option<PolicyRef> {
        self.applied.lock().ok().and_then(|a| *a)
    }

    async fn sync_policy(&self, announced: Option<PolicyRef>) {
        let Some(announced) = announced else {
            return;
        };
        let _serial = self.policy_lock.lock().await;
        if self.applied_policy() != Some(announced) {
            self.apply_policy().await;
        }
    }

    fn set_status(&self, f: impl FnOnce(&mut CpStatus)) {
        if let Ok(mut status) = self.state.cp_status.lock() {
            f(&mut status);
        }
    }

    fn endpoint_port(&self, endpoint_id: Option<&str>) -> Option<u16> {
        let id = endpoint_id?;
        self.state
            .inputs
            .lock()
            .ok()?
            .endpoints
            .get(id)
            .map(|e| e.port)
    }

    fn heartbeat_body(&self) -> Value {
        let statuses = self.state.broker.status();
        let caps = self.state.capabilities();
        let fail_closed = statuses
            .iter()
            .any(|s| s.privacy == PrivacyState::ErrorFailClosed);
        let health = if fail_closed {
            "fail_closed"
        } else if self
            .state
            .matrix_error
            .read()
            .map(|e| e.is_some())
            .unwrap_or(true)
        {
            "degraded"
        } else {
            "ok"
        };
        let address = self
            .state
            .config
            .cp_announce_address
            .clone()
            .unwrap_or_else(crate::state::hostname);
        let specs = self
            .state
            .inputs
            .lock()
            .map(|i| i.endpoints.iter().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        // Sem impressão anunciada o CP não tem o que fixar, e o cliente corporativo recusa (ED-CLI-003).
        let endpoints: Vec<Value> = specs
            .iter()
            .map(|spec| {
                json!({
                    "spec": spec,
                    "address": address,
                    "cert_sha256": self.state.endpoint_certificate(spec),
                })
            })
            .collect();
        let mut sessions = Vec::new();
        let mut live = Vec::new();
        if let Ok(mut map) = self.sessions.lock() {
            for status in statuses.iter().filter(|s| s.remote.is_some()) {
                let Some(port) = self.endpoint_port(status.endpoint.as_deref()) else {
                    continue;
                };
                if let Some((id, from_grant)) = map.id_for(status, port) {
                    live.push((
                        status.session_id.clone(),
                        status.remote.clone().unwrap_or_default(),
                    ));
                    sessions.push(json!({
                        "session_id": id,
                        "privacy_state": status.privacy,
                        "handoff_state": status.handoff,
                        "mode": "PRIVATE_EXISTING",
                        "client_kind": if from_grant { "everydesk" } else { "unknown" },
                    }));
                }
            }
            map.retain_live(&live);
        }
        json!({
            "agent_version": env!("CARGO_PKG_VERSION"),
            "os_version": format!("{} {}", caps.environment.distro_id, caps.environment.distro_version),
            "health": health,
            "capabilities": caps,
            "endpoints": endpoints,
            "sessions": sessions,
        })
    }

    /// O anúncio só decide quando buscar: o id comparado e guardado é o assinado, senão um intermediário
    /// faria passar documento antigo como se fosse de outra política.
    async fn apply_policy(&self) {
        match self.client.fetch_policy().await {
            Ok((doc, id, raw)) => {
                let fetched = PolicyRef {
                    id,
                    version: doc.version,
                };
                let applied = self.applied_policy();
                if is_rollback(applied, fetched) {
                    tracing::error!(
                        recebida = fetched.version,
                        atual = applied.map(|a| a.version),
                        "política do CP mais antiga que a vigente; ignorada"
                    );
                    return;
                }
                let paths = CpPaths::new(&self.state.config.state_dir);
                if let Err(e) = store_policy(&paths, &raw) {
                    tracing::warn!(error = %e, "falha ao gravar a política do CP em cache");
                }
                self.state.replace_policy(doc).await;
                if let Ok(mut a) = self.applied.lock() {
                    *a = Some(fetched);
                }
                self.set_status(|s| {
                    s.policy_id = Some(fetched.id);
                    s.policy_version = Some(fetched.version);
                });
                self.record(
                    AuditEvent::new("cp", "policy_applied", Severity::Info)
                        .field("policy_id", fetched.id.to_string())
                        .field("version", fetched.version),
                );
            }
            Err(e) => {
                tracing::warn!(error = %e, "falha ao obter a política do CP");
                self.set_status(|s| s.last_error = Some(e));
            }
        }
    }

    fn record(&self, event: AuditEvent) {
        if let Err(e) = self.state.audit.record(event) {
            tracing::error!(error = %e, "falha ao gravar auditoria");
        }
    }

    async fn heartbeat_loop(self: Arc<Self>) {
        let interval = Duration::from_secs(self.state.config.cp_heartbeat_secs.max(5));
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            match self
                .client
                .post_json("/v1/agents/me/heartbeat", &self.heartbeat_body())
                .await
            {
                Ok(reply) => {
                    let now = OffsetDateTime::now_utc().format(&Rfc3339).ok();
                    self.set_status(|s| {
                        s.last_heartbeat_ok = now;
                        s.last_error = None;
                    });
                    self.sync_policy(PolicyRef::from_heartbeat(&reply)).await;
                }
                Err(e) => self.set_status(|s| s.last_error = Some(e)),
            }
        }
    }

    async fn events_loop(self: Arc<Self>, mut rx: mpsc::Receiver<Value>) {
        let mut pending: Vec<Value> = Vec::new();
        let mut size = EVENT_BATCH;
        let mut ticker = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                item = rx.recv() => match item {
                    Some(event) => {
                        pending.push(event);
                        if pending.len() < EVENT_BATCH {
                            continue;
                        }
                    }
                    None => return,
                },
                _ = ticker.tick() => {}
            }
            if pending.is_empty() {
                continue;
            }
            self.send_events(&mut pending, &mut size).await;
            if pending.len() > EVENT_QUEUE {
                // CP fora do ar por muito tempo: a auditoria local continua completa; descarta só o envio mais antigo.
                let excess = pending.len() - EVENT_QUEUE;
                pending.drain(..excess);
            }
        }
    }

    /// O CP recusa o lote inteiro por um evento só, e o evento ruim travava a fila. Recusado pelo
    /// conteúdo, o lote cai à metade até isolar o evento, que sai com registro local. O tamanho
    /// sobrevive entre os ciclos e dobra a cada lote aceito: o CP que recusa tudo recebe um pedido por
    /// ciclo, como antes.
    async fn send_events(&self, pending: &mut Vec<Value>, size: &mut usize) {
        while !pending.is_empty() {
            let n = (*size).min(pending.len());
            match self.client.post_events(&pending[..n]).await {
                Ok(()) => {
                    pending.drain(..n);
                    if *size >= EVENT_BATCH {
                        return;
                    }
                    *size = (*size * 2).min(EVENT_BATCH);
                }
                Err(Some(status)) if refuses_content(status) && n > 1 => *size = n / 2,
                Err(Some(status)) if refuses_content(status) => {
                    let refused = pending.remove(0);
                    let kind = refused["type"].as_str().unwrap_or_default();
                    // A recusa de um aviso de recusa não gera outro: o CP que recusa tudo não realimenta
                    // a fila.
                    if kind != "cp.cp_event_rejected" {
                        self.record(
                            AuditEvent::new("cp", "cp_event_rejected", Severity::Warning)
                                .field("type", kind)
                                .field("event_ts", refused["ts"].clone())
                                .field("status", status),
                        );
                    }
                    return;
                }
                Err(_) => return,
            }
        }
    }

    /// O CP toma o `ended` com `revoked` como prova de encerramento: só sai quando a conexão é vista
    /// caindo, ou quando não havia nenhuma (liberação nunca usada). No resto, `error`.
    async fn revoke(&self, cp_session: Uuid, reason: &str) {
        let started = std::time::Instant::now();
        let id = cp_session.to_string();
        let granted = self.granted_source(cp_session);
        // Tirar a liberação primeiro: o firewall fecha a origem e a reautorização do broker também nega.
        self.state.remove_grant(&id).await;
        let mut targets: Vec<(u16, SocketAddr)> =
            self.bound_transport(cp_session).into_iter().collect();
        let sockets = net::tcp_sockets(&self.state.root);
        // A FSM só acompanha o privado: a conexão de qualquer modo vinda da origem liberada também é
        // desta autorização.
        if let (Some((port, source)), Ok(sockets)) = (granted, &sockets) {
            for entry in net::established_on(sockets, port) {
                let remote = canonical(entry.remote);
                if remote.ip() == unattended::canonical(source)
                    && !targets.contains(&(port, remote))
                {
                    targets.push((port, remote));
                }
            }
        }
        let mut failures = 0_u64;
        for &(port, remote) in &targets {
            let on_port: Vec<_> = self
                .state
                .inputs
                .lock()
                .map(|i| {
                    i.endpoints
                        .iter()
                        .filter(|e| e.port == port)
                        .map(|e| e.backend)
                        .collect()
                })
                .unwrap_or_default();
            let transport = transport_id(port, remote);
            for (id, b) in &self.state.backends {
                if (on_port.is_empty() || on_port.contains(id))
                    && let Err(e) = b
                        .terminate_remote(
                            Some(&transport),
                            TerminateReason::Denied(ReasonCode::PolDenied),
                        )
                        .await
                {
                    failures += 1;
                    tracing::error!(error = %e, "falha ao encerrar sessão revogada");
                }
            }
        }
        // Parte do agente na meta de 5 s (SEC-10): da mensagem do CP ao pedido de encerramento.
        metrics::histogram!("everydesk_revocation_propagation_ms")
            .record(started.elapsed().as_secs_f64() * 1000.0);
        // Sem ler as conexões, a origem liberada pode ter uma viva que não aparece.
        let blind = granted.is_some() && sockets.is_err();
        let (client, state, reason) = (self.client.clone(), self.state.clone(), reason.to_owned());
        // A espera pelo efeito fica fora do stream: a revogação seguinte não entra na fila dela.
        tokio::spawn(async move {
            let open = match (blind, targets.is_empty()) {
                (true, _) => None,
                (false, true) => Some(0),
                (false, false) => still_open(&state.root, &targets).await,
            };
            let cause = if open == Some(0) { "revoked" } else { "error" };
            state.record(
                AuditEvent::new("cp", "session_revoked", Severity::Warning)
                    .code(ReasonCode::PolDenied)
                    .field("cp_session", id)
                    .field("reason", reason)
                    .field("transports", targets.len() as u64)
                    .field("still_open", open.unwrap_or(targets.len()) as u64)
                    .field("terminate_failures", failures)
                    .field("cause", cause),
            );
            let path = format!("/v1/agents/me/sessions/{cp_session}/ended");
            if let Err(e) = client.post_json(&path, &json!({ "cause": cause })).await {
                tracing::warn!(error = %e, "falha ao confirmar encerramento ao CP");
            }
        });
    }

    /// Porta e origem da liberação. As entradas do broker guardam a vencida enquanto uma sessão a usa,
    /// e o mapa do cliente do CP, até chegar a liberação seguinte: uma pode ter o que a outra já soltou.
    fn granted_source(&self, cp_session: Uuid) -> Option<(u16, IpAddr)> {
        let id = cp_session.to_string();
        let from_inputs = self.state.inputs.lock().ok().and_then(|i| {
            i.grants
                .iter()
                .find(|g| g.session_id == id)
                .map(|g| (g.port, g.source))
        });
        from_inputs.or_else(|| {
            let map = self.sessions.lock().ok()?;
            map.grants
                .iter()
                .find(|g| g.session_id == cp_session)
                .map(|g| (g.port, g.source_ip))
        })
    }

    /// Transporte que a FSM vinculou à sessão do CP.
    fn bound_transport(&self, cp_session: Uuid) -> Option<(u16, SocketAddr)> {
        let statuses = self.state.broker.status();
        let mut map = self.sessions.lock().ok()?;
        statuses.into_iter().find_map(|s| {
            let port = self.endpoint_port(s.endpoint.as_deref())?;
            let (id, _) = map.id_for(&s, port)?;
            let remote: SocketAddr = s.remote.as_deref()?.parse().ok()?;
            (id == cp_session).then(|| (port, canonical(remote)))
        })
    }

    fn logind_session_for(&self, cp_session: Uuid) -> Option<String> {
        let statuses = self.state.broker.status();
        let mut map = self.sessions.lock().ok()?;
        statuses.into_iter().find_map(|s| {
            let port = self.endpoint_port(s.endpoint.as_deref())?;
            let (id, _) = map.id_for(&s, port)?;
            (id == cp_session).then_some(s.session_id)
        })
    }

    async fn handle(&self, message: AgentMessage) -> bool {
        match message {
            AgentMessage::Hello {
                policy_id,
                policy_version,
            } => {
                self.sync_policy(PolicyRef::announced(policy_id, policy_version))
                    .await;
            }
            AgentMessage::PolicyChanged { policy_id, version } => {
                self.sync_policy(Some(PolicyRef {
                    id: policy_id,
                    version,
                }))
                .await;
            }
            AgentMessage::DynamicGrant {
                session_id,
                endpoint_local_id,
                port,
                source_ip,
                valid_until,
            } => {
                let Ok(until) = OffsetDateTime::parse(&valid_until, &Rfc3339) else {
                    return true;
                };
                if let Ok(mut map) = self.sessions.lock() {
                    map.add_grant(Grant {
                        session_id,
                        port,
                        source_ip,
                        valid_until: until,
                    });
                }
                self.state
                    .add_grant(everydesk_core::unattended::SourceGrant {
                        session_id: session_id.to_string(),
                        source: source_ip,
                        port,
                        valid_until_unix: until.unix_timestamp(),
                    })
                    .await;
                self.record(
                    AuditEvent::new("cp", "dynamic_grant", Severity::Info)
                        .field("cp_session", session_id.to_string())
                        .field("endpoint", endpoint_local_id)
                        .field("remote", source_ip.to_string()),
                );
            }
            AgentMessage::RevokeSession { session_id, reason } => {
                self.revoke(session_id, &reason).await
            }
            AgentMessage::ShareRequest {
                session_id,
                scope,
                duration_minutes,
            } => {
                // A confirmação é sempre do titular, na sessão, com senha (polkit); o CP só pede.
                if let Some(logind) = self.logind_session_for(session_id) {
                    let scope_name = match scope {
                        ShareScope::ViewOnly => "view_only",
                        ShareScope::Control => "control",
                    };
                    let _ = crate::dbus::emit_share_requested(
                        &self.conn,
                        &logind,
                        scope_name,
                        duration_minutes,
                    )
                    .await;
                }
            }
            AgentMessage::ShareStop { session_id } => {
                if let Some(logind) = self.logind_session_for(session_id) {
                    let _ = self
                        .state
                        .broker
                        .request_share(&logind, ShareRequest::Revoke)
                        .await;
                }
            }
            AgentMessage::DeviceRevoked => {
                self.state.clear_grants().await;
                self.record(AuditEvent::new("cp", "device_revoked", Severity::Critical));
                self.set_status(|s| s.device_revoked = true);
                return false;
            }
            AgentMessage::Unknown => {}
        }
        true
    }

    async fn stream_loop(self: Arc<Self>) {
        let mut delay = Duration::from_secs(1);
        loop {
            let mut accepted = false;
            match self.stream_once(STREAM_IDLE, &mut accepted).await {
                Ok(false) => return,
                Ok(true) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "stream do CP interrompido");
                    self.set_status(|s| s.last_error = Some(e));
                }
            }
            // Queda de stream aceito é falha nova: herdar o backoff de quedas antigas atrasaria a
            // revogação (meta de 5 s) em até um minuto a cada reinício do CP.
            if accepted {
                delay = Duration::from_secs(1);
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(60));
        }
    }

    /// `Ok(false)` encerra o cliente (dispositivo revogado); `Ok(true)` reconecta. `accepted` diz se o
    /// CP chegou a abrir o stream.
    async fn stream_once(&self, idle: Duration, accepted: &mut bool) -> Result<bool, String> {
        let request = self
            .client
            .signed(reqwest::Method::GET, "/v1/agents/me/stream", Vec::new())?
            .header(reqwest::header::ACCEPT, "text/event-stream");
        let response = tokio::time::timeout(idle, request.send())
            .await
            .map_err(|_| "stream: o CP não respondeu".to_owned())?
            .map_err(|e| e.to_string())?;
        if !response.status().is_success() {
            return Err(format!("stream: HTTP {}", response.status().as_u16()));
        }
        *accepted = true;
        let mut parser = SseParser::default();
        let mut body = response.bytes_stream();
        loop {
            let chunk = match tokio::time::timeout(idle, body.next()).await {
                Ok(Some(chunk)) => chunk.map_err(|e| e.to_string())?,
                Ok(None) => return Ok(true),
                Err(_) => return Err("stream: CP em silêncio além do keep-alive".to_owned()),
            };
            for (_event, data) in parser.push(&String::from_utf8_lossy(&chunk)) {
                match serde_json::from_str::<AgentMessage>(&data) {
                    Ok(message) => {
                        if !self.handle(message).await {
                            return Ok(false);
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "mensagem do CP ilegível"),
                }
            }
        }
    }
}

/// Quantos alvos seguem com a conexão estabelecida ao fim do prazo; `None` quando o `/proc` não pôde
/// ser lido e o encerramento não tem como ser provado.
async fn still_open(root: &Path, targets: &[(u16, SocketAddr)]) -> Option<usize> {
    let deadline = tokio::time::Instant::now() + REVOKE_DEADLINE;
    loop {
        let sockets = net::tcp_sockets(root).ok()?;
        let open = targets
            .iter()
            .filter(|&&(port, remote)| {
                net::established_on(&sockets, port)
                    .iter()
                    .any(|e| canonical(e.remote) == remote)
            })
            .count();
        if open == 0 || tokio::time::Instant::now() >= deadline {
            return Some(open);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// 4xx pelo conteúdo do lote; credencial (401), prazo (408) e limite (429) valem para qualquer lote.
fn refuses_content(status: u16) -> bool {
    (400..500).contains(&status) && !matches!(status, 401 | 408 | 429)
}

fn to_cp_event(event: &AuditEvent) -> Value {
    let mut data = Map::new();
    data.insert("severity".into(), json!(event.severity));
    if let Some(code) = event.code {
        data.insert("code".into(), json!(code.code()));
    }
    if let Some(uid) = event.uid {
        data.insert("uid".into(), json!(uid));
    }
    for (k, v) in &event.fields {
        data.insert(k.clone(), v.clone());
    }
    let source_ip = event
        .fields
        .get("remote")
        .and_then(Value::as_str)
        .and_then(|r| {
            r.parse::<std::net::SocketAddr>()
                .map(|a| a.ip())
                .or_else(|_| r.parse())
                .ok()
        });
    json!({
        "ts": event.ts,
        "type": format!("{}.{}", event.component, event.event),
        "target": event.session,
        "data": data,
        "source_ip": source_ip,
    })
}

/// Liga o cliente do CP se o host estiver registrado; chamado no boot e logo após o enrollment.
pub fn start(state: Arc<AgentState>, conn: zbus::Connection) -> bool {
    let paths = CpPaths::new(&state.config.state_dir);
    let Some((enrollment, key)) = load(&paths) else {
        return false;
    };
    let client = match CpClient::new(&enrollment, key) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "registro do CP inválido");
            return false;
        }
    };
    // O cache só conta como aplicado se for a política que o boot carregou; senão vale a local e o
    // primeiro anúncio do CP é buscado.
    let applied = cached_policy(&paths).and_then(|(doc, id)| {
        let in_effect = state.inputs.lock().is_ok_and(|i| i.policy == doc);
        id.filter(|_| in_effect).map(|id| PolicyRef {
            id,
            version: doc.version,
        })
    });
    if let Ok(mut status) = state.cp_status.lock() {
        status.enrolled = true;
        status.url = Some(enrollment.url.clone());
        status.device_id = Some(enrollment.device_id);
        status.policy_id = applied.map(|a| a.id);
        status.policy_version = applied.map(|a| a.version);
    }
    let (tx, rx) = mpsc::channel(EVENT_QUEUE);
    state.audit.add_tap(Box::new(move |event| {
        let _ = tx.try_send(to_cp_event(event));
    }));
    let runtime = Arc::new(CpRuntime {
        client,
        state,
        conn,
        sessions: Mutex::new(SessionMap::default()),
        applied: Mutex::new(applied),
        policy_lock: tokio::sync::Mutex::new(()),
    });
    tokio::spawn(runtime.clone().heartbeat_loop());
    tokio::spawn(runtime.clone().events_loop(rx));
    tokio::spawn(runtime.stream_loop());
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Contrato real com o Control Plane: `EVERYDESK_CP_E2E_URL` e `EVERYDESK_CP_E2E_TOKEN` (token de uso único).
    #[tokio::test]
    #[ignore = "requer Control Plane local (EVERYDESK_CP_E2E_URL, EVERYDESK_CP_E2E_TOKEN)"]
    async fn end_to_end_against_running_control_plane() {
        let url = std::env::var("EVERYDESK_CP_E2E_URL").expect("EVERYDESK_CP_E2E_URL");
        let token = std::env::var("EVERYDESK_CP_E2E_TOKEN").expect("EVERYDESK_CP_E2E_TOKEN");
        let dir = tempfile::tempdir().unwrap();
        let paths = CpPaths::new(dir.path());
        let host = HostIdentity {
            os: "fedora".into(),
            os_version: "44".into(),
            hostname: "host-e2e".into(),
        };
        let enrollment = enroll_classified(&paths, &url, &token, &host)
            .await
            .expect("enrollment");
        assert!(
            enroll_classified(&paths, &url, &token, &host)
                .await
                .is_err(),
            "não registra duas vezes"
        );
        let (loaded, key) = load(&paths).expect("registro salvo");
        assert_eq!(loaded, enrollment);
        let client = CpClient::new(&loaded, key).unwrap();

        // Heartbeat com o mesmo formato que o agente real envia, inclusive capacidades e endpoint.
        let caps = everydesk_core::matrix::Matrix {
            schema_version: 1,
            entries: vec![],
        }
        .evaluate(
            &everydesk_core::environment::EnvironmentFingerprint::default(),
            &everydesk_core::matrix::RuntimeFacts::default(),
        );
        let endpoint = everydesk_core::endpoint::EndpointSpec {
            id: "privado".into(),
            bind: everydesk_core::endpoint::BindAddress::Any,
            port: 3389,
            backend: everydesk_core::mode::BackendId::Krdp,
            mode: everydesk_core::mode::SessionMode::PrivateExisting,
            extra_modes: Vec::new(),
            owner_uid: Some(1000),
            explicit_opt_in: false,
            enabled: false,
            system_login: false,
        };
        let heartbeat = json!({
            "agent_version": "0.1.0",
            "os_version": "fedora 44",
            "health": "ok",
            "capabilities": caps,
            "endpoints": [{ "spec": endpoint, "address": "host-e2e.lan" }],
            "sessions": [{
                "session_id": Uuid::new_v4(),
                "privacy_state": "PRIVATE_ACTIVE",
                "handoff_state": "PRIVATE_REMOTE_ACTIVE",
                "mode": "PRIVATE_EXISTING",
                "client_kind": "unknown",
            }],
        });
        let reply = client
            .post_json("/v1/agents/me/heartbeat", &heartbeat)
            .await
            .expect("heartbeat");
        assert!(reply.get("server_time").is_some());

        let (policy, _, _) = client
            .fetch_policy()
            .await
            .expect("política assinada para este pedido, verificada e vigente");
        policy.validate().unwrap();

        let event = to_cp_event(
            &AuditEvent::new("transport", "connection_started", Severity::Info)
                .field("remote", "10.0.0.5:5000"),
        );
        let accepted = client
            .post_json("/v1/agents/me/events", &json!({ "events": [event] }))
            .await
            .expect("eventos");
        assert_eq!(accepted["accepted"], 1);

        // Requisição adulterada (assinatura de outro corpo) é recusada.
        let forged = client
            .signed(
                reqwest::Method::POST,
                "/v1/agents/me/events",
                b"{}".to_vec(),
            )
            .unwrap()
            .body("{\"events\":[]}")
            .send()
            .await
            .unwrap();
        assert_eq!(forged.status().as_u16(), 401);

        // O stream abre com `hello` assinado para este dispositivo.
        let response = client
            .signed(reqwest::Method::GET, "/v1/agents/me/stream", Vec::new())
            .unwrap()
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success());
        let mut parser = SseParser::default();
        let mut body = response.bytes_stream();
        let first = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(chunk) = body.next().await {
                if let Some((_, data)) = parser
                    .push(&String::from_utf8_lossy(&chunk.unwrap()))
                    .into_iter()
                    .next()
                {
                    return serde_json::from_str::<AgentMessage>(&data).unwrap();
                }
            }
            panic!("stream encerrou sem mensagem");
        })
        .await
        .expect("hello em até 10 s");
        assert!(matches!(first, AgentMessage::Hello { .. }));
    }

    #[test]
    fn url_rules() {
        assert_eq!(
            validate_url("https://cp.empresa.example/").unwrap(),
            "https://cp.empresa.example"
        );
        assert!(validate_url("http://cp.empresa.example").is_err());
        assert!(validate_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_url("https://cp.empresa.example/v1").is_err());
    }

    #[test]
    fn canonical_message_matches_control_plane_layout() {
        let msg = canonical_message(
            "POST",
            "/v1/agents/me/events?x=1",
            1_700_000_000,
            "00ff",
            b"{}",
        );
        assert_eq!(
            msg,
            format!(
                "EDv1\nPOST\n/v1/agents/me/events?x=1\n1700000000\n00ff\n{}",
                hex::encode(Sha256::digest(b"{}"))
            )
        );
    }

    fn corporate(version: u64) -> PolicyDocument {
        let mut policy = PolicyDocument::defaults(everydesk_core::policy::PolicyProfile::Corporate);
        policy.version = version;
        policy
    }

    /// Resposta como o CP anterior a montava: ele assina o JCS de uma struct tipada.
    fn signed_wire(key: &SigningKey, version: u64, until: OffsetDateTime) -> Value {
        #[derive(Serialize)]
        struct Payload<'a> {
            policy: &'a PolicyDocument,
            #[serde(with = "time::serde::rfc3339")]
            valid_until: OffsetDateTime,
        }
        let policy = corporate(version);
        let bytes = serde_jcs::to_vec(&Payload {
            policy: &policy,
            valid_until: until,
        })
        .unwrap();
        json!({
            "policy": policy,
            "valid_until": until.format(&Rfc3339).unwrap(),
            "signature": STANDARD.encode(key.sign(&bytes).to_bytes()),
        })
    }

    /// Resposta como o CP atual a monta: a assinatura antiga e a amarrada à política, ao dispositivo
    /// e ao pedido.
    fn bound_wire(
        key: &SigningKey,
        version: u64,
        policy_id: Uuid,
        device_id: Uuid,
        nonce: &str,
        until: OffsetDateTime,
    ) -> Value {
        #[derive(Serialize)]
        struct Payload<'a> {
            policy_id: Uuid,
            device_id: Uuid,
            request_nonce: &'a str,
            policy: &'a PolicyDocument,
            #[serde(with = "time::serde::rfc3339")]
            valid_until: OffsetDateTime,
        }
        let bytes = serde_jcs::to_vec(&Payload {
            policy_id,
            device_id,
            request_nonce: nonce,
            policy: &corporate(version),
            valid_until: until,
        })
        .unwrap();
        let mut wire = signed_wire(key, version, until);
        wire["policy_id"] = json!(policy_id);
        wire["device_id"] = json!(device_id);
        wire["request_nonce"] = json!(nonce);
        wire["bound_signature"] = json!(STANDARD.encode(key.sign(&bytes).to_bytes()));
        wire
    }

    #[test]
    fn policy_signed_like_the_control_plane_is_accepted() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let key = signer.verifying_key();
        let until = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let (policy_id, device_id) = (Uuid::new_v4(), Uuid::new_v4());
        let wire = bound_wire(&signer, 4, policy_id, device_id, "00ff", until);
        assert_eq!(
            verify_bound(&key, device_id, &wire).unwrap(),
            (corporate(4), policy_id, until)
        );
        // O agente anterior confere só a assinatura antiga, que o CP continua mandando.
        assert_eq!(verify_policy(&key, &wire).unwrap(), (corporate(4), until));

        for (field, forged) in [
            ("policy_id", json!(Uuid::new_v4())),
            ("device_id", json!(Uuid::new_v4())),
            ("request_nonce", json!("ff00")),
        ] {
            let mut tampered = wire.clone();
            tampered[field] = forged;
            assert!(verify_bound(&key, device_id, &tampered).is_err(), "{field}");
        }
        let mut tampered = wire.clone();
        tampered["policy"]["allow_tofu"] = json!(true);
        assert!(verify_bound(&key, device_id, &tampered).is_err());
        assert!(verify_policy(&key, &tampered).is_err());
        assert!(
            verify_bound(&key, Uuid::new_v4(), &wire)
                .unwrap_err()
                .contains("outro dispositivo")
        );
        assert!(
            verify_bound(&key, device_id, &signed_wire(&signer, 4, until))
                .unwrap_err()
                .contains("atualize o CP")
        );
    }

    #[test]
    fn switching_policy_is_detected_even_with_the_same_version() {
        let piloto = Uuid::new_v4();
        let pessoal = Uuid::new_v4();
        let applied = Some(PolicyRef {
            id: piloto,
            version: 2,
        });
        // Caso visto no piloto: host saiu da "piloto" v2 para a "piloto-pessoal" v2.
        let reply = json!({
            "policy_id": pessoal,
            "policy_version": 2,
            "server_time": "2026-12-02T14:03:18Z",
        });
        let announced = PolicyRef::from_heartbeat(&reply).unwrap();
        assert_eq!(announced.id, pessoal);
        assert_ne!(applied, Some(announced), "troca de política exige busca");
        assert_eq!(
            PolicyRef::from_heartbeat(&json!({ "policy_id": null, "policy_version": null })),
            None,
            "CP sem política não anuncia nada"
        );

        assert!(is_rollback(
            applied,
            PolicyRef {
                id: piloto,
                version: 1
            }
        ));
        assert!(
            !is_rollback(
                applied,
                PolicyRef {
                    id: pessoal,
                    version: 1
                }
            ),
            "outra política (ex.: a padrão v1) não é rollback"
        );
        assert!(
            !is_rollback(
                None,
                PolicyRef {
                    id: piloto,
                    version: 1
                }
            ),
            "com a política local em vigor não há o que comparar"
        );
    }

    #[test]
    fn cached_policy_takes_the_id_only_from_the_signature_for_this_device() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CpPaths::new(dir.path());
        let cp_key = SigningKey::from_bytes(&[9u8; 32]);
        let enrollment = Enrollment {
            url: "https://cp.example".into(),
            device_id: Uuid::new_v4(),
            cp_public_key: STANDARD.encode(cp_key.verifying_key().to_bytes()),
            cp_key_id: "k1".into(),
        };
        write_private(&paths.enrollment, &serde_json::to_vec(&enrollment).unwrap()).unwrap();
        let device = SigningKey::from_bytes(&[3u8; 32]);
        write_private(
            &paths.key,
            device.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
        )
        .unwrap();
        let cached = || cached_policy(&paths).map(|(doc, id)| (doc.version, id));
        let until = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();

        // Cache de um CP anterior à assinatura amarrada: o documento vale, o id é desconhecido.
        store_policy(&paths, &signed_wire(&cp_key, 2, until)).unwrap();
        assert_eq!(cached(), Some((2, None)));

        // Vencida também vale no boot: é a última política conhecida.
        let policy_id = Uuid::new_v4();
        let expired = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let device = enrollment.device_id;
        store_policy(
            &paths,
            &bound_wire(&cp_key, 3, policy_id, device, "00ff", expired),
        )
        .unwrap();
        assert_eq!(cached(), Some((3, Some(policy_id))));

        // Id trocado fora da assinatura (o agente anterior gravava o anunciado) ou resposta de outro
        // host não valem.
        let mut swapped = bound_wire(&cp_key, 3, policy_id, device, "00ff", until);
        swapped["policy_id"] = json!(Uuid::new_v4());
        store_policy(&paths, &swapped).unwrap();
        assert_eq!(cached(), None);
        let other_host = bound_wire(&cp_key, 3, policy_id, Uuid::new_v4(), "00ff", until);
        store_policy(&paths, &other_host).unwrap();
        assert_eq!(cached(), None);
    }

    /// Pedido recebido pelo CP de mentira.
    #[derive(Debug, Clone)]
    struct Seen {
        line: String,
        nonce: String,
        body: String,
    }

    type Reply = Arc<Mutex<Box<dyn FnMut(&Seen) -> Value + Send>>>;

    /// CP de mentira em loopback: guarda cada pedido e responde 200 com o JSON que `reply` montar.
    async fn fake_cp(reply: Reply) -> (String, Arc<Mutex<Vec<Seen>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let (reply, log) = (reply.clone(), log.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let head_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        match socket.read(&mut chunk).await {
                            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                    let header = |name: &str| {
                        head.lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
                            })
                            .unwrap_or_default()
                    };
                    let length: usize = header("content-length").parse().unwrap_or(0);
                    while buf.len() < head_end + length {
                        match socket.read(&mut chunk).await {
                            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    }
                    let seen = Seen {
                        line: head.lines().next().unwrap_or_default().to_owned(),
                        nonce: header("x-everydesk-nonce"),
                        body: String::from_utf8_lossy(&buf[head_end..]).into_owned(),
                    };
                    let value = (reply.lock().unwrap())(&seen);
                    // `__status` faz o CP de mentira responder outro código.
                    let status = value.get("__status").and_then(Value::as_u64).unwrap_or(200);
                    let body = value.to_string();
                    log.lock().unwrap().push(seen);
                    let response = format!(
                        "HTTP/1.1 {status} Teste\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        (url, seen)
    }

    fn put_dropin(state: &AgentState, url: &str, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(&state.config.state_dir).unwrap();
        let path = state.config.state_dir.join(crate::enroll_dropin::FILE_NAME);
        fs::write(
            &path,
            format!("url = \"{url}\"\ntoken = \"edt_do-teste\"\n"),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn fixed_reply(value: Value) -> Reply {
        Arc::new(Mutex::new(Box::new(move |_| value.clone())))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dropin_enrolls_the_host_and_removes_the_file() {
        use crate::enroll_dropin::{Outcome, attempt};
        let Some(world) = crate::itest::world().await else {
            eprintln!("dbus-daemon indisponível; teste de integração pulado");
            return;
        };
        let device = Uuid::new_v4();
        let cp_public = STANDARD.encode(
            SigningKey::from_bytes(&[9u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let (url, seen) = fake_cp(fixed_reply(json!({
            "device_id": device, "cp_public_key": cp_public, "cp_key_id": "k1",
        })))
        .await;
        let path = put_dropin(&world.state, &url, 0o600);
        let me = nix::unistd::geteuid().as_raw();
        assert_eq!(attempt(&world.state, me).await, Outcome::Enrolled);
        assert!(!path.exists(), "o token gasto não fica no disco");
        let (enrollment, _) =
            load(&CpPaths::new(&world.state.config.state_dir)).expect("cadastro salvo");
        assert_eq!(enrollment.device_id, device);
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert!(seen[0].line.starts_with("POST /v1/devices/enroll"));
            assert!(seen[0].body.contains("edt_do-teste"));
        }
        assert_eq!(attempt(&world.state, me).await, Outcome::Absent);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dropin_the_control_plane_refuses_is_discarded_but_outages_keep_it() {
        use crate::enroll_dropin::{Outcome, attempt};
        let Some(world) = crate::itest::world().await else {
            eprintln!("dbus-daemon indisponível; teste de integração pulado");
            return;
        };
        let me = nix::unistd::geteuid().as_raw();
        let paths = CpPaths::new(&world.state.config.state_dir);

        // Token usado, revogado ou desconhecido: tentar de novo não muda nada.
        let (url, _) = fake_cp(fixed_reply(json!({ "__status": 401 }))).await;
        let path = put_dropin(&world.state, &url, 0o600);
        assert_eq!(attempt(&world.state, me).await, Outcome::Discarded);
        assert!(!path.exists());
        assert!(
            load(&paths).is_none() && !paths.key.exists(),
            "sem cadastro, sem chave"
        );

        // CP sobrecarregado, em manutenção ou fora do ar: o token não expira, então o arquivo fica.
        for status in [429, 502, 503] {
            let (url, _) = fake_cp(fixed_reply(json!({ "__status": status }))).await;
            let path = put_dropin(&world.state, &url, 0o600);
            assert!(
                matches!(attempt(&world.state, me).await, Outcome::Retry(_)),
                "HTTP {status}"
            );
            assert!(path.exists() && load(&paths).is_none() && !paths.key.exists());
        }
        let path = put_dropin(&world.state, "http://127.0.0.1:1", 0o600);
        assert!(
            matches!(attempt(&world.state, me).await, Outcome::Retry(_)),
            "sem rota"
        );
        assert!(path.exists());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dropin_readable_by_others_is_not_sent_anywhere() {
        use crate::enroll_dropin::{Outcome, attempt};
        let Some(world) = crate::itest::world().await else {
            eprintln!("dbus-daemon indisponível; teste de integração pulado");
            return;
        };
        let (url, seen) = fake_cp(fixed_reply(json!({}))).await;
        let path = put_dropin(&world.state, &url, 0o644);
        let me = nix::unistd::geteuid().as_raw();
        assert!(matches!(attempt(&world.state, me).await, Outcome::Retry(_)));
        assert!(
            path.exists(),
            "o administrador corrige o modo e o agente tenta de novo"
        );
        assert!(
            seen.lock().unwrap().is_empty(),
            "o token não sai da máquina"
        );
    }

    async fn runtime(
        world: &crate::itest::World,
        url: &str,
        cp_key: &SigningKey,
        device_id: Uuid,
    ) -> CpRuntime {
        let enrollment = Enrollment {
            url: url.to_owned(),
            device_id,
            cp_public_key: STANDARD.encode(cp_key.verifying_key().to_bytes()),
            cp_key_id: "k1".into(),
        };
        CpRuntime {
            client: CpClient::new(&enrollment, SigningKey::from_bytes(&[3u8; 32])).unwrap(),
            state: world.state.clone(),
            conn: world.bus.connect(None).await,
            sessions: Mutex::new(SessionMap::default()),
            applied: Mutex::new(None),
            policy_lock: tokio::sync::Mutex::new(()),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn policy_answer_from_another_request_or_host_never_replaces_the_applied_one() {
        let Some(world) = crate::itest::world().await else {
            eprintln!("dbus-daemon indisponível; teste de integração pulado");
            return;
        };
        let cp_key = SigningKey::from_bytes(&[9u8; 32]);
        let (device, policy) = (Uuid::new_v4(), Uuid::new_v4());
        let reply: Reply = Arc::new(Mutex::new(Box::new(|_| Value::Null)));
        let (url, seen) = fake_cp(reply.clone()).await;
        let rt = runtime(&world, &url, &cp_key, device).await;
        let until = (OffsetDateTime::now_utc() + time::Duration::minutes(15))
            .replace_nanosecond(0)
            .unwrap();
        // O CP assina para o nonce de cada pedido.
        let serve = |version: u64, policy_id: Uuid, device_id: Uuid, until: OffsetDateTime| {
            let key = cp_key.clone();
            *reply.lock().unwrap() = Box::new(move |seen: &Seen| {
                bound_wire(&key, version, policy_id, device_id, &seen.nonce, until)
            });
        };
        let in_effect = || world.state.inputs.lock().unwrap().policy.version;
        let announce =
            |policy_id, version| rt.handle(AgentMessage::PolicyChanged { policy_id, version });

        serve(4, policy, device, until);
        announce(policy, 4).await;
        assert_eq!(in_effect(), 4);
        let first_fetch = seen.lock().unwrap()[0].nonce.clone();
        serve(5, policy, device, until);
        announce(policy, 5).await;
        assert_eq!(in_effect(), 5);

        // Anúncio com UUID novo e a resposta capturada da busca da v4 repetida: a v5 fica.
        let replay = bound_wire(&cp_key, 4, policy, device, &first_fetch, until);
        *reply.lock().unwrap() = Box::new(move |_| replay.clone());
        announce(Uuid::new_v4(), 4).await;
        assert_eq!(in_effect(), 5);

        // Assinada para outro host, ainda que para este pedido.
        serve(4, policy, Uuid::new_v4(), until);
        announce(Uuid::new_v4(), 4).await;
        assert_eq!(in_effect(), 5);

        // Assinada para este pedido, mas já vencida.
        let expired = until - time::Duration::hours(1);
        serve(4, Uuid::new_v4(), device, expired);
        announce(Uuid::new_v4(), 4).await;
        assert_eq!(in_effect(), 5);

        // CP anterior, só com a assinatura antiga: a vigente fica e o motivo aparece no estado.
        let legacy = signed_wire(&cp_key, 9, until);
        *reply.lock().unwrap() = Box::new(move |_| legacy.clone());
        announce(Uuid::new_v4(), 9).await;
        assert_eq!(in_effect(), 5);
        let error = world.state.cp_status.lock().unwrap().last_error.clone();
        assert!(error.is_some_and(|e| e.contains("atualize o CP")));

        // Reatribuir o host a outra política, de número menor, vale; o id guardado é o assinado.
        let other = Uuid::new_v4();
        serve(3, other, device, until);
        announce(Uuid::new_v4(), 3).await;
        assert_eq!(in_effect(), 3);
        assert_eq!(
            rt.applied_policy(),
            Some(PolicyRef {
                id: other,
                version: 3
            })
        );
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .all(|s| s.line.starts_with("GET /v1/agents/me/policy ") && s.body.is_empty())
        );
    }

    /// `/proc/net/tcp` só com as conexões estabelecidas de `remotes` na porta 3389 do host.
    fn write_connections(world: &crate::itest::World, remotes: &[&str]) {
        let hex = |addr: std::net::SocketAddrV4| {
            format!(
                "{:08X}:{:04X}",
                u32::from_le_bytes(addr.ip().octets()),
                addr.port()
            )
        };
        let mut table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when \
                         retrnsmt   uid  timeout inode\n"
            .to_owned();
        for (i, remote) in remotes.iter().enumerate() {
            table += &format!(
                "   {i}: {} {} 01 00000000:00000000 00:00000000 00000000  1000        0 {} 1\n",
                hex("10.0.0.1:3389".parse().unwrap()),
                hex(remote.parse().unwrap()),
                4242 + i
            );
        }
        let dir = world.root().join("proc/net");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("tcp"), table).unwrap();
    }

    /// Corpo do `ended` que o CP recebeu para a sessão, esperando até 10 s.
    async fn ended(seen: &Mutex<Vec<Seen>>, session: Uuid) -> Option<String> {
        let line = format!("POST /v1/agents/me/sessions/{session}/ended ");
        for _ in 0..100 {
            if let Some(s) = seen
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.line.starts_with(&line))
            {
                return Some(s.body.clone());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        None
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn revocation_is_confirmed_only_when_the_connection_is_seen_closing() {
        use everydesk_core::endpoint::{BindAddress, EndpointSpec};
        use everydesk_core::mode::{BackendId, SessionMode};

        let Some(world) = crate::itest::world().await else {
            eprintln!("dbus-daemon indisponível; teste de integração pulado");
            return;
        };
        let reply: Reply = Arc::new(Mutex::new(Box::new(
            |_| json!({ "revocation_propagation_ms": 1 }),
        )));
        let (url, seen) = fake_cp(reply).await;
        let cp_key = SigningKey::from_bytes(&[9u8; 32]);
        let rt = runtime(&world, &url, &cp_key, Uuid::new_v4()).await;
        let spec = EndpointSpec {
            id: "privado".into(),
            bind: BindAddress::Any,
            port: 3389,
            backend: BackendId::Krdp,
            mode: SessionMode::PrivateExisting,
            extra_modes: Vec::new(),
            owner_uid: Some(nix::unistd::getuid().as_raw()),
            explicit_opt_in: true,
            enabled: true,
            system_login: false,
        };
        world.state.inputs.lock().unwrap().endpoints =
            serde_json::from_value(json!({ "endpoint": [spec] })).unwrap();
        let grant = |session_id: Uuid, source: &str| {
            rt.handle(AgentMessage::DynamicGrant {
                session_id,
                endpoint_local_id: "privado".into(),
                port: 3389,
                source_ip: source.parse().unwrap(),
                valid_until: (OffsetDateTime::now_utc() + time::Duration::minutes(5))
                    .format(&Rfc3339)
                    .unwrap(),
            })
        };
        let revoke = |session_id: Uuid| {
            rt.handle(AgentMessage::RevokeSession {
                session_id,
                reason: "admin".into(),
            })
        };
        let revoked = Some(r#"{"cause":"revoked"}"#.to_owned());
        let error = Some(r#"{"cause":"error"}"#.to_owned());

        // Liberação nunca usada: não há o que encerrar, e o CP espera a confirmação.
        write_connections(&world, &[]);
        let unused = Uuid::new_v4();
        grant(unused, "10.0.2.2").await;
        revoke(unused).await;
        assert_eq!(ended(&seen, unused).await, revoked);

        // Conexão da origem liberada, vista caindo depois do pedido de encerramento.
        let closed = Uuid::new_v4();
        grant(closed, "10.0.2.3").await;
        write_connections(&world, &["10.0.2.3:40000"]);
        revoke(closed).await;
        write_connections(&world, &[]);
        assert_eq!(ended(&seen, closed).await, revoked);

        // Conexão que segue viva no prazo (o backend pediu, o servidor não caiu): não é revogação
        // concluída.
        let alive = Uuid::new_v4();
        grant(alive, "10.0.2.4").await;
        write_connections(&world, &["10.0.2.4:40001"]);
        revoke(alive).await;
        assert_eq!(ended(&seen, alive).await, error);

        // Sem ler as conexões, nada prova que a origem liberada não tem uma viva.
        let blind = Uuid::new_v4();
        grant(blind, "10.0.2.5").await;
        fs::remove_file(world.root().join("proc/net/tcp")).unwrap();
        revoke(blind).await;
        assert_eq!(ended(&seen, blind).await, error);

        let cause = |session: Uuid| {
            world
                .state
                .audit
                .tail(1000, None)
                .unwrap()
                .into_iter()
                .find(|e| {
                    e.event == "session_revoked"
                        && e.fields.get("cp_session") == Some(&json!(session.to_string()))
                })
                .and_then(|e| e.fields.get("cause").cloned())
        };
        assert_eq!(cause(closed), Some(json!("revoked")));
        assert_eq!(cause(alive), Some(json!("error")));
    }

    #[test]
    fn sse_parser_handles_split_chunks_and_keepalives() {
        let mut p = SseParser::default();
        assert!(
            p.push(":keep-alive\n\nevent: revoke_session\ndata: {\"type\":\"revoke")
                .is_empty()
        );
        let out = p.push("_session\"}\n\n");
        assert_eq!(
            out,
            vec![(
                "revoke_session".to_owned(),
                "{\"type\":\"revoke_session\"}".to_owned()
            )]
        );
    }

    #[test]
    fn agent_messages_parse_and_unknown_is_ignored() {
        let m: AgentMessage = serde_json::from_str(
            r#"{"type":"revoke_session","session_id":"6f1f6c1e-4a4b-4c39-9d43-6e0e2c1f8a10","reason":"admin","revoked_at":"2026-11-22T10:00:00Z"}"#,
        )
        .unwrap();
        assert!(matches!(m, AgentMessage::RevokeSession { .. }));
        let id: Uuid = "0eb1b69f-52e5-4af3-98da-7beae5bcd3ac".parse().unwrap();
        let hello: AgentMessage = serde_json::from_str(
            r#"{"type":"hello","device_id":"31ffddae-61ae-456d-ab4d-03c7f36a4da9","policy_id":"0eb1b69f-52e5-4af3-98da-7beae5bcd3ac","policy_version":2,"server_time":"2026-12-02T14:05:15Z"}"#,
        )
        .unwrap();
        assert_eq!(
            hello,
            AgentMessage::Hello {
                policy_id: Some(id),
                policy_version: Some(2)
            }
        );
        let changed: AgentMessage = serde_json::from_str(
            r#"{"type":"policy_changed","policy_id":"0eb1b69f-52e5-4af3-98da-7beae5bcd3ac","version":3}"#,
        )
        .unwrap();
        assert_eq!(
            changed,
            AgentMessage::PolicyChanged {
                policy_id: id,
                version: 3
            }
        );
        let unknown: AgentMessage = serde_json::from_str(r#"{"type":"futuro","x":1}"#).unwrap();
        assert_eq!(unknown, AgentMessage::Unknown);
    }

    #[test]
    fn audit_event_maps_to_cp_schema() {
        let e = AuditEvent::new("transport", "connection_started", Severity::Info)
            .session("2")
            .field("remote", "10.0.0.5:5000");
        let v = to_cp_event(&e);
        assert_eq!(v["type"], "transport.connection_started");
        assert_eq!(v["source_ip"], "10.0.0.5");
        assert_eq!(v["target"], "2");
    }

    #[test]
    fn session_ids_prefer_dynamic_grants() {
        let mut map = SessionMap::default();
        let status = SessionStatus {
            session_id: "2".into(),
            uid: 1000,
            handoff: everydesk_core::state::HandoffState::PrivateRemoteActive,
            privacy: PrivacyState::PrivateActive,
            reason: None,
            since_ms: 0,
            endpoint: Some("privado".into()),
            remote: Some("10.0.0.5:5000".into()),
        };
        let (local_id, from_grant) = map.id_for(&status, 3389).unwrap();
        assert!(!from_grant);
        assert_eq!(
            map.id_for(&status, 3389).unwrap().0,
            local_id,
            "id local é estável"
        );
        let cp_id = Uuid::new_v4();
        map.add_grant(Grant {
            session_id: cp_id,
            port: 3389,
            source_ip: "10.0.0.5".parse().unwrap(),
            valid_until: OffsetDateTime::now_utc() + time::Duration::minutes(5),
        });
        assert_eq!(map.id_for(&status, 3389).unwrap(), (cp_id, true));
    }

    /// CP congelado com o TCP de pé: o kernel segue respondendo ao keepalive, então só o silêncio
    /// denuncia. `headers` diz se ele chega a abrir o stream antes de congelar.
    async fn frozen_cp(headers: bool) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.read(&mut [0u8; 4096]).await;
                if headers {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                              transfer-encoding: chunked\r\n\r\n3\r\n:\n\n\r\n",
                        )
                        .await;
                }
                held.push(socket);
            }
        });
        url
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn silent_stream_is_dropped_instead_of_waiting_forever() {
        let Some(world) = crate::itest::world().await else {
            eprintln!("dbus-daemon indisponível; teste de integração pulado");
            return;
        };
        let cp_key = SigningKey::from_bytes(&[9u8; 32]);
        for headers in [true, false] {
            let url = frozen_cp(headers).await;
            let rt = runtime(&world, &url, &cp_key, Uuid::new_v4()).await;
            let mut accepted = false;
            let outcome = tokio::time::timeout(
                Duration::from_secs(5),
                rt.stream_once(Duration::from_secs(1), &mut accepted),
            )
            .await;
            assert!(
                matches!(outcome, Ok(Err(_))),
                "headers={headers}: {outcome:?}"
            );
            // Só o stream aberto zera o backoff da reconexão.
            assert_eq!(accepted, headers);
        }
    }

    /// Heartbeat e stream anunciam a mesma política quase juntos: em série, ela é buscada uma vez só e a
    /// checagem de rollback não se intercala com a troca.
    #[tokio::test(flavor = "multi_thread")]
    async fn heartbeat_and_stream_announcing_together_fetch_the_policy_once() {
        let Some(world) = crate::itest::world().await else {
            eprintln!("dbus-daemon indisponível; teste de integração pulado");
            return;
        };
        let cp_key = SigningKey::from_bytes(&[9u8; 32]);
        let (device, policy) = (Uuid::new_v4(), Uuid::new_v4());
        let until = (OffsetDateTime::now_utc() + time::Duration::minutes(15))
            .replace_nanosecond(0)
            .unwrap();
        let key = cp_key.clone();
        let reply: Reply = Arc::new(Mutex::new(Box::new(move |seen: &Seen| {
            bound_wire(&key, 5, policy, device, &seen.nonce, until)
        })));
        let (url, seen) = fake_cp(reply).await;
        let rt = runtime(&world, &url, &cp_key, device).await;
        let announced = Some(PolicyRef {
            id: policy,
            version: 5,
        });
        tokio::join!(rt.sync_policy(announced), rt.sync_policy(announced));
        assert_eq!(world.state.inputs.lock().unwrap().policy.version, 5);
        let fetches = seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.line.contains("/v1/agents/me/policy"))
            .count();
        assert_eq!(fetches, 1);
    }

    /// O CP recusa o lote inteiro por um evento só: ele sai sozinho, com registro local, e os outros
    /// chegam. Credencial, prazo, limite e CP fora do ar não descartam nada.
    #[tokio::test(flavor = "multi_thread")]
    async fn event_the_control_plane_refuses_leaves_the_queue_alone() {
        let Some(world) = crate::itest::world().await else {
            eprintln!("dbus-daemon indisponível; teste de integração pulado");
            return;
        };
        let delivered: Arc<Mutex<Vec<String>>> = Arc::default();
        let sink = delivered.clone();
        let reply: Reply = Arc::new(Mutex::new(Box::new(move |seen: &Seen| {
            let body: Value = serde_json::from_str(&seen.body).unwrap();
            let kinds: Vec<String> = body["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["type"].as_str().unwrap().to_owned())
                .collect();
            if kinds.iter().any(|k| k == "teste.ruim") {
                return json!({ "__status": 422 });
            }
            let accepted = kinds.len();
            sink.lock().unwrap().extend(kinds);
            json!({ "accepted": accepted })
        })));
        let (url, _) = fake_cp(reply.clone()).await;
        let rt = runtime(
            &world,
            &url,
            &SigningKey::from_bytes(&[9u8; 32]),
            Uuid::new_v4(),
        )
        .await;
        let event = |kind: &str| json!({ "ts": everydesk_audit::now_rfc3339(), "type": kind });
        let rejected = || {
            world
                .state
                .audit
                .tail(1000, None)
                .unwrap()
                .into_iter()
                .filter(|e| e.event == "cp_event_rejected")
                .collect::<Vec<_>>()
        };

        let mut pending: Vec<Value> = (0..300)
            .map(|i| event(if i == 150 { "teste.ruim" } else { "teste.bom" }))
            .collect();
        let mut size = EVENT_BATCH;
        for _ in 0..4 {
            rt.send_events(&mut pending, &mut size).await;
        }
        assert!(pending.is_empty());
        assert_eq!(delivered.lock().unwrap().len(), 299);
        let refused = rejected();
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].fields["type"], "teste.ruim");
        assert_eq!(refused[0].fields["status"], 422);

        for status in [401, 408, 429, 503] {
            *reply.lock().unwrap() = Box::new(move |_: &Seen| json!({ "__status": status }));
            let mut pending = vec![event("teste.bom"); 3];
            let mut size = EVENT_BATCH;
            rt.send_events(&mut pending, &mut size).await;
            assert_eq!((pending.len(), size), (3, EVENT_BATCH), "HTTP {status}");
        }
        assert_eq!(rejected().len(), 1);
    }

    #[test]
    fn concurrent_private_writes_never_mix_bytes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        std::thread::scope(|s| {
            for t in 0..8u8 {
                let path = &path;
                s.spawn(move || {
                    let data = vec![b'a' + t; 1 + usize::from(t) * 300];
                    for _ in 0..100 {
                        write_private(path, &data).unwrap();
                    }
                });
            }
        });
        let data = fs::read(&path).unwrap();
        assert!(data.iter().all(|b| *b == data[0]), "bytes misturados");
        assert_eq!(data.len() % 300, 1);
        assert_eq!(
            fs::read_dir(dir.path()).unwrap().count(),
            1,
            "sobrou temporário"
        );
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
