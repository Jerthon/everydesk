//! Autenticação de dispositivos (agentes de host e clientes) por requisição assinada.
//!
//! Decisão deliberada: dispositivos não usam mTLS. Cada requisição é assinada
//! com a chave Ed25519 registrada no enrollment. Isso dispensa a CA interna e a renovação de
//! certificados, e continua valendo quando um proxy reverso termina o TLS antes do CP. A revogação
//! do dispositivo vale na requisição seguinte, porque a chave é consultada a cada chamada.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{FromRequest, OriginalUri, Request};
use axum::http::{HeaderMap, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer, SigningKey};
use serde::de::DeserializeOwned;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::AppState;
use crate::error::ApiError;
use crate::keys::{sha256, verify_ed25519};
use crate::model::DeviceKind;

pub const HEADER_DEVICE: &str = "x-everydesk-device";
pub const HEADER_TIMESTAMP: &str = "x-everydesk-timestamp";
pub const HEADER_NONCE: &str = "x-everydesk-nonce";
pub const HEADER_SIGNATURE: &str = "x-everydesk-signature";

pub const MAX_CLOCK_SKEW_SECS: i64 = 60;
/// Maior que o dobro da tolerância de relógio: um nonce não pode voltar a ser aceito enquanto o
/// timestamp que o acompanha ainda estiver dentro da janela.
pub const NONCE_WINDOW: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DeviceAuthError {
    #[error("cabeçalhos de assinatura ausentes ou malformados")]
    Malformed,
    #[error("timestamp fora da janela permitida")]
    StaleTimestamp,
    #[error("dispositivo desconhecido ou revogado")]
    UnknownDevice,
    #[error("assinatura inválida")]
    BadSignature,
    #[error("nonce repetido")]
    Replay,
}

/// Texto assinado: `EDv1\n{METHOD}\n{path_and_query}\n{timestamp}\n{nonce}\n{sha256_hex(body)}`.
pub fn canonical_message(
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    nonce_hex: &str,
    body: &[u8],
) -> String {
    format!(
        "EDv1\n{method}\n{path_and_query}\n{timestamp}\n{nonce_hex}\n{}",
        hex::encode(sha256(body))
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeaders {
    pub device_id: Uuid,
    pub timestamp: i64,
    pub nonce: [u8; 16],
    pub signature: [u8; 64],
}

impl SignedHeaders {
    pub fn parse(headers: &HeaderMap) -> Result<Self, DeviceAuthError> {
        let get = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .ok_or(DeviceAuthError::Malformed)
        };
        let device_id = get(HEADER_DEVICE)?
            .parse::<Uuid>()
            .map_err(|_| DeviceAuthError::Malformed)?;
        let timestamp = get(HEADER_TIMESTAMP)?
            .parse::<i64>()
            .map_err(|_| DeviceAuthError::Malformed)?;
        let nonce_text = get(HEADER_NONCE)?;
        let mut nonce = [0u8; 16];
        // Só aceitamos hex minúsculo para que o texto assinado tenha uma única forma.
        if nonce_text.len() != 32 || nonce_text.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(DeviceAuthError::Malformed);
        }
        hex::decode_to_slice(nonce_text, &mut nonce).map_err(|_| DeviceAuthError::Malformed)?;
        let signature: [u8; 64] = STANDARD
            .decode(get(HEADER_SIGNATURE)?)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(DeviceAuthError::Malformed)?;
        Ok(Self {
            device_id,
            timestamp,
            nonce,
            signature,
        })
    }

    pub fn nonce_hex(&self) -> String {
        hex::encode(self.nonce)
    }
}

pub fn check_timestamp(timestamp: i64, now: i64) -> Result<(), DeviceAuthError> {
    // O timestamp vem do cabeçalho, antes da autenticação: `abs_diff` não transborda com valores
    // extremos (achado do fuzzing, T-413).
    if now.abs_diff(timestamp) <= MAX_CLOCK_SKEW_SECS.unsigned_abs() {
        Ok(())
    } else {
        Err(DeviceAuthError::StaleTimestamp)
    }
}

pub fn verify_signature(
    headers: &SignedHeaders,
    public_key: &[u8; 32],
    method: &str,
    path_and_query: &str,
    body: &[u8],
) -> Result<(), DeviceAuthError> {
    let message = canonical_message(
        method,
        path_and_query,
        headers.timestamp,
        &headers.nonce_hex(),
        body,
    );
    if verify_ed25519(public_key, message.as_bytes(), &headers.signature) {
        Ok(())
    } else {
        Err(DeviceAuthError::BadSignature)
    }
}

/// Cabeçalhos que um dispositivo envia; usado pelos testes e por clientes Rust do workspace.
pub fn sign_request(
    key: &SigningKey,
    device_id: Uuid,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    timestamp: i64,
    nonce: [u8; 16],
) -> [(&'static str, String); 4] {
    let nonce_hex = hex::encode(nonce);
    let message = canonical_message(method, path_and_query, timestamp, &nonce_hex, body);
    let signature = STANDARD.encode(key.sign(message.as_bytes()).to_bytes());
    [
        (HEADER_DEVICE, device_id.to_string()),
        (HEADER_TIMESTAMP, timestamp.to_string()),
        (HEADER_NONCE, nonce_hex),
        (HEADER_SIGNATURE, signature),
    ]
}

/// Nonces vistos por dispositivo. Só entra nonce de requisição com assinatura válida, então um
/// atacante sem a chave não consegue inflar o cache.
#[derive(Debug, Default)]
pub struct NonceCache {
    seen: Mutex<HashMap<(Uuid, [u8; 16]), Instant>>,
}

impl NonceCache {
    /// Registra o nonce; `false` quando já foi usado dentro da janela.
    pub fn insert(&self, device_id: Uuid, nonce: [u8; 16], now: Instant) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = seen.get(&(device_id, nonce))
            && now.duration_since(*at) < NONCE_WINDOW
        {
            return false;
        }
        seen.insert((device_id, nonce), now);
        true
    }

    pub fn purge(&self, now: Instant) {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.retain(|_, at| now.duration_since(*at) < NONCE_WINDOW);
    }
}

#[derive(Debug, Clone)]
pub struct AuthedDevice {
    pub id: Uuid,
    pub kind: DeviceKind,
    pub owner_user_id: Option<Uuid>,
    pub policy_id: Option<Uuid>,
    pub pubkey: [u8; 32],
    /// Nonce desta requisição: a política assinada o devolve para valer só para o pedido que a buscou.
    pub nonce: [u8; 16],
}

impl AuthedDevice {
    pub fn actor(&self) -> String {
        format!("device:{}", self.id)
    }
}

/// Requisição autenticada de dispositivo; o corpo já foi lido para conferir a assinatura.
#[derive(Debug)]
pub struct DeviceRequest {
    pub device: AuthedDevice,
    pub body: Bytes,
    pub client_ip: IpAddr,
}

impl DeviceRequest {
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, ApiError> {
        serde_json::from_slice(&self.body)
            .map_err(|err| ApiError::Unprocessable(format!("corpo JSON inválido: {err}")))
    }

    pub fn require_kind(&self, kind: DeviceKind) -> Result<(), ApiError> {
        if self.device.kind == kind {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!(
                "operação disponível apenas para dispositivos do tipo {kind}"
            )))
        }
    }
}

#[derive(sqlx::FromRow)]
struct DeviceKeyRow {
    kind: String,
    status: String,
    pubkey: Vec<u8>,
    owner_user_id: Option<Uuid>,
    policy_id: Option<Uuid>,
}

impl FromRequest<AppState> for DeviceRequest {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &AppState) -> Result<Self, Self::Rejection> {
        let client_ip = crate::web::client_ip(
            req.headers(),
            req.extensions(),
            &state.config.trusted_proxies,
        );
        let method = req.method().as_str().to_owned();
        let uri = req
            .extensions()
            .get::<OriginalUri>()
            .map(|original| original.0.clone())
            .unwrap_or_else(|| req.uri().clone());
        let path_and_query = uri
            .path_and_query()
            .map_or("/", |pq| pq.as_str())
            .to_owned();
        let parsed = SignedHeaders::parse(req.headers());
        let body = Bytes::from_request(req, state).await.map_err(|rejection| {
            if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::PayloadTooLarge
            } else {
                ApiError::BadRequest("corpo da requisição ilegível".into())
            }
        })?;

        let outcome = authenticate(state, parsed, &method, &path_and_query, &body).await?;
        match outcome {
            Ok(device) => Ok(Self {
                device,
                body,
                client_ip,
            }),
            Err((device_id, reason)) => {
                // O id do cabeçalho não foi autenticado: vai como alvo alegado, nunca como ator.
                let claimed = device_id.map(|id| format!("device:{id}"));
                let err = crate::auth::reject_credentials(
                    state,
                    client_ip,
                    "auth.device_failed",
                    claimed.as_deref(),
                    serde_json::json!({ "reason": format!("{reason:?}") }),
                )
                .await;
                if matches!(err, ApiError::Unauthorized) {
                    tracing::warn!(
                        device = ?device_id,
                        %client_ip,
                        reason = %reason,
                        "requisição de dispositivo rejeitada"
                    );
                }
                Err(err)
            }
        }
    }
}

type AuthOutcome = Result<AuthedDevice, (Option<Uuid>, DeviceAuthError)>;

async fn authenticate(
    state: &AppState,
    parsed: Result<SignedHeaders, DeviceAuthError>,
    method: &str,
    path_and_query: &str,
    body: &[u8],
) -> Result<AuthOutcome, ApiError> {
    let headers = match parsed {
        Ok(headers) => headers,
        Err(err) => return Ok(Err((None, err))),
    };
    let device_id = headers.device_id;
    let fail = |err| Ok(Err((Some(device_id), err)));
    if let Err(err) = check_timestamp(
        headers.timestamp,
        OffsetDateTime::now_utc().unix_timestamp(),
    ) {
        return fail(err);
    }
    let row: Option<DeviceKeyRow> = sqlx::query_as(
        "SELECT kind, status, pubkey, owner_user_id, policy_id FROM devices WHERE id = $1",
    )
    .bind(device_id)
    .fetch_optional(&state.db)
    .await?;
    let Some(row) = row.filter(|row| row.status == "active") else {
        return fail(DeviceAuthError::UnknownDevice);
    };
    let Ok(pubkey) = <[u8; 32]>::try_from(row.pubkey.as_slice()) else {
        return fail(DeviceAuthError::UnknownDevice);
    };
    if let Err(err) = verify_signature(&headers, &pubkey, method, path_and_query, body) {
        return fail(err);
    }
    if !state
        .nonces
        .insert(device_id, headers.nonce, Instant::now())
    {
        return fail(DeviceAuthError::Replay);
    }
    let Ok(kind) = row.kind.parse() else {
        return fail(DeviceAuthError::UnknownDevice);
    };
    Ok(Ok(AuthedDevice {
        id: device_id,
        kind,
        owner_user_id: row.owner_user_id,
        policy_id: row.policy_id,
        pubkey,
        nonce: headers.nonce,
    }))
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn header_map(pairs: &[(&'static str, String)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn canonical_message_has_fixed_layout() {
        let msg = canonical_message(
            "POST",
            "/v1/agents/me/events?x=1",
            1700000000,
            "00ff",
            b"{}",
        );
        assert_eq!(
            msg,
            "EDv1\nPOST\n/v1/agents/me/events?x=1\n1700000000\n00ff\n\
             44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        );
    }

    #[test]
    fn valid_signature_is_accepted() {
        let key = key();
        let id = Uuid::new_v4();
        let pairs = sign_request(
            &key,
            id,
            "POST",
            "/v1/agents/me/heartbeat",
            b"{\"a\":1}",
            100,
            [1; 16],
        );
        let headers = SignedHeaders::parse(&header_map(&pairs)).unwrap();
        assert_eq!(headers.device_id, id);
        let public = key.verifying_key().to_bytes();
        assert_eq!(
            verify_signature(
                &headers,
                &public,
                "POST",
                "/v1/agents/me/heartbeat",
                b"{\"a\":1}"
            ),
            Ok(())
        );
    }

    #[test]
    fn tampering_with_any_signed_field_fails() {
        let key = key();
        let public = key.verifying_key().to_bytes();
        let pairs = sign_request(&key, Uuid::new_v4(), "POST", "/v1/x", b"body", 100, [1; 16]);
        let headers = SignedHeaders::parse(&header_map(&pairs)).unwrap();
        let bad = Err(DeviceAuthError::BadSignature);
        assert_eq!(
            verify_signature(&headers, &public, "POST", "/v1/x", b"bodY"),
            bad
        );
        assert_eq!(
            verify_signature(&headers, &public, "PUT", "/v1/x", b"body"),
            bad
        );
        assert_eq!(
            verify_signature(&headers, &public, "POST", "/v1/x?y", b"body"),
            bad
        );
        let mut shifted = headers.clone();
        shifted.timestamp += 1;
        assert_eq!(
            verify_signature(&shifted, &public, "POST", "/v1/x", b"body"),
            bad
        );
        let other = SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(
            verify_signature(&headers, &other, "POST", "/v1/x", b"body"),
            bad
        );
    }

    #[test]
    fn timestamp_window_is_sixty_seconds() {
        assert!(check_timestamp(1000, 1060).is_ok());
        assert!(check_timestamp(1060, 1000).is_ok());
        assert_eq!(
            check_timestamp(1000, 1061),
            Err(DeviceAuthError::StaleTimestamp)
        );
        assert_eq!(
            check_timestamp(1061, 1000),
            Err(DeviceAuthError::StaleTimestamp)
        );
        // Valores extremos vindos do cabeçalho não podem transbordar (achado do fuzzing).
        assert_eq!(
            check_timestamp(i64::MIN, 1_800_000_000),
            Err(DeviceAuthError::StaleTimestamp)
        );
        assert_eq!(
            check_timestamp(i64::MAX, i64::MIN),
            Err(DeviceAuthError::StaleTimestamp)
        );
    }

    #[test]
    fn nonce_replay_is_rejected_within_window() {
        let cache = NonceCache::default();
        let device = Uuid::new_v4();
        let now = Instant::now();
        assert!(cache.insert(device, [3; 16], now));
        assert!(!cache.insert(device, [3; 16], now + Duration::from_secs(299)));
        assert!(
            cache.insert(Uuid::new_v4(), [3; 16], now),
            "nonce é por dispositivo"
        );
        cache.purge(now + NONCE_WINDOW);
        assert!(cache.insert(device, [3; 16], now + NONCE_WINDOW));
    }

    #[test]
    fn malformed_headers_are_rejected() {
        let key = key();
        let mut pairs = sign_request(&key, Uuid::new_v4(), "GET", "/v1/x", b"", 100, [0xab; 16]);
        pairs[2].1 = pairs[2].1.to_uppercase();
        assert_eq!(
            SignedHeaders::parse(&header_map(&pairs)),
            Err(DeviceAuthError::Malformed)
        );
        assert_eq!(
            SignedHeaders::parse(&HeaderMap::new()),
            Err(DeviceAuthError::Malformed)
        );
        let mut pairs = sign_request(&key, Uuid::new_v4(), "GET", "/v1/x", b"", 100, [1; 16]);
        pairs[3].1 = "AAAA".into();
        assert_eq!(
            SignedHeaders::parse(&header_map(&pairs)),
            Err(DeviceAuthError::Malformed)
        );
    }
}
