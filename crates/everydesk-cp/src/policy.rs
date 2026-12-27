use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use everydesk_core::policy::{PolicyDocument, PolicyProfile};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use sqlx::types::Json;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::AppState;
use crate::error::{ApiError, is_unique_violation};
use crate::hub::AgentMessage;
use crate::keys::{CpKeys, verify_ed25519};

/// Política entregue ao agente. As assinaturas cobrem o JCS (RFC 8785) dos campos, e o agente deve
/// reproduzir os mesmos bytes para verificar: `signature` cobre `{"policy", "valid_until"}` e fica só
/// para agentes anteriores; `bound_signature` cobre também `policy_id`, `device_id` e `request_nonce`,
/// para a resposta valer apenas para o dispositivo e o pedido que a buscaram.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SignedPolicy {
    pub policy_id: Uuid,
    pub device_id: Uuid,
    /// Nonce EDv1 (hex) do pedido que buscou esta resposta.
    pub request_nonce: String,
    #[schema(value_type = Object)]
    pub policy: PolicyDocument,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub valid_until: OffsetDateTime,
    /// Assinatura Ed25519 em base64 de `{"policy", "valid_until"}`.
    pub signature: String,
    /// Assinatura Ed25519 em base64 de
    /// `{"device_id", "policy", "policy_id", "request_nonce", "valid_until"}`.
    pub bound_signature: String,
}

#[derive(Serialize)]
struct SignedPayload<'a> {
    policy: &'a PolicyDocument,
    #[serde(with = "time::serde::rfc3339")]
    valid_until: OffsetDateTime,
}

#[derive(Serialize)]
struct BoundPayload<'a> {
    policy_id: Uuid,
    device_id: Uuid,
    request_nonce: &'a str,
    policy: &'a PolicyDocument,
    #[serde(with = "time::serde::rfc3339")]
    valid_until: OffsetDateTime,
}

pub fn signing_bytes(
    policy: &PolicyDocument,
    valid_until: OffsetDateTime,
) -> anyhow::Result<Vec<u8>> {
    Ok(serde_jcs::to_vec(&SignedPayload {
        policy,
        valid_until,
    })?)
}

fn bound_signing_bytes(
    policy_id: Uuid,
    device_id: Uuid,
    request_nonce: &str,
    policy: &PolicyDocument,
    valid_until: OffsetDateTime,
) -> anyhow::Result<Vec<u8>> {
    Ok(serde_jcs::to_vec(&BoundPayload {
        policy_id,
        device_id,
        request_nonce,
        policy,
        valid_until,
    })?)
}

pub fn sign(
    keys: &CpKeys,
    policy: PolicyDocument,
    valid_until: OffsetDateTime,
    policy_id: Uuid,
    device_id: Uuid,
    request_nonce: String,
) -> anyhow::Result<SignedPolicy> {
    // Segundos inteiros: frações tornariam a forma textual do RFC 3339 ambígua entre implementações.
    let valid_until = valid_until.replace_nanosecond(0)?;
    let legacy = signing_bytes(&policy, valid_until)?;
    let bound = bound_signing_bytes(policy_id, device_id, &request_nonce, &policy, valid_until)?;
    Ok(SignedPolicy {
        policy_id,
        device_id,
        request_nonce,
        policy,
        valid_until,
        signature: STANDARD.encode(keys.sign(&legacy).to_bytes()),
        bound_signature: STANDARD.encode(keys.sign(&bound).to_bytes()),
    })
}

pub fn verify(public_key: &[u8; 32], signed: &SignedPolicy) -> bool {
    let (Ok(legacy), Ok(bound)) = (
        signing_bytes(&signed.policy, signed.valid_until),
        bound_signing_bytes(
            signed.policy_id,
            signed.device_id,
            &signed.request_nonce,
            &signed.policy,
            signed.valid_until,
        ),
    ) else {
        return false;
    };
    signature_ok(public_key, &legacy, &signed.signature)
        && signature_ok(public_key, &bound, &signed.bound_signature)
}

fn signature_ok(public_key: &[u8; 32], bytes: &[u8], signature: &str) -> bool {
    STANDARD
        .decode(signature)
        .ok()
        .and_then(|raw| <[u8; 64]>::try_from(raw).ok())
        .is_some_and(|signature| verify_ed25519(public_key, bytes, &signature))
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PolicyRow {
    pub id: Uuid,
    pub name: String,
    pub profile: String,
    pub document: Json<serde_json::Value>,
    pub version: i32,
    pub signed_at: OffsetDateTime,
    pub is_default: bool,
}

impl PolicyRow {
    pub fn document(&self) -> Result<PolicyDocument, ApiError> {
        serde_json::from_value(self.document.0.clone()).map_err(|err| {
            ApiError::Internal(anyhow::anyhow!("política {} corrompida: {err}", self.id))
        })
    }
}

pub fn profile_text(profile: PolicyProfile) -> &'static str {
    match profile {
        PolicyProfile::Personal => "personal",
        PolicyProfile::Corporate => "corporate",
    }
}

/// Cria a política padrão a partir dos defaults do core quando o banco ainda não tem uma.
pub async fn ensure_default(db: &PgPool, profile: PolicyProfile) -> Result<(), sqlx::Error> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM policies WHERE is_default)")
            .fetch_one(db)
            .await?;
    if exists {
        return Ok(());
    }
    let mut doc = PolicyDocument::defaults(profile);
    doc.version = 1;
    let mut tx = db.begin().await?;
    let id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO policies (name, profile, document, version, is_default) \
         VALUES ($1, $2, $3, 1, true) ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(format!("padrão-{}", profile_text(profile)))
    .bind(profile_text(profile))
    .bind(Json(&doc))
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(id) = id {
        sqlx::query(
            "INSERT INTO policy_versions (policy_id, version, document) VALUES ($1, 1, $2)",
        )
        .bind(id)
        .bind(Json(&doc))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

/// Política do dispositivo ou, sem atribuição, a padrão.
pub async fn effective(
    db: &PgPool,
    policy_id: Option<Uuid>,
) -> Result<Option<PolicyRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        policy_columns_sql!(),
        " FROM policies WHERE id = COALESCE($1, (SELECT id FROM policies WHERE is_default))"
    ))
    .bind(policy_id)
    .fetch_optional(db)
    .await
}

/// Valida com as regras do core (invariantes de privacidade imutáveis, faixas, perfil).
pub fn parse_document(value: serde_json::Value) -> Result<PolicyDocument, ApiError> {
    let doc: PolicyDocument = serde_json::from_value(value)
        .map_err(|err| ApiError::Unprocessable(format!("política malformada: {err}")))?;
    doc.validate()
        .map_err(|err| ApiError::Unprocessable(err.to_string()))?;
    Ok(doc)
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SavedPolicy {
    pub id: Uuid,
    pub name: String,
    pub version: i32,
}

/// Grava nova versão (ou cria a política) e avisa os agentes afetados pelo stream.
pub async fn save_version(
    state: &AppState,
    id: Uuid,
    name: Option<&str>,
    mut doc: PolicyDocument,
    actor: Uuid,
) -> Result<SavedPolicy, ApiError> {
    if let Some(name) = name
        && (name.trim().is_empty()
            || name.chars().count() > 100
            || name.chars().any(char::is_control))
    {
        return Err(ApiError::Unprocessable(
            "nome de política inválido (1 a 100 caracteres)".into(),
        ));
    }
    let mut tx = state.db.begin().await?;
    let current: Option<(i32, bool, String)> =
        sqlx::query_as("SELECT version, is_default, name FROM policies WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let (version, is_default, name) = match current {
        Some((version, is_default, current_name)) => {
            let version = version + 1;
            doc.version = u64::try_from(version).unwrap_or_default();
            let name = name.map_or(current_name, str::to_owned);
            sqlx::query(
                "UPDATE policies SET name = $2, profile = $3, document = $4, version = $5, \
                 signed_at = now(), updated_by = $6 WHERE id = $1",
            )
            .bind(id)
            .bind(&name)
            .bind(profile_text(doc.profile))
            .bind(Json(&doc))
            .bind(version)
            .bind(actor)
            .execute(&mut *tx)
            .await
            .map_err(name_conflict)?;
            (version, is_default, name)
        }
        None => {
            let name = name
                .ok_or_else(|| {
                    ApiError::Unprocessable("informe o nome ao criar uma política".into())
                })?
                .to_owned();
            doc.version = 1;
            sqlx::query(
                "INSERT INTO policies (id, name, profile, document, version, updated_by) \
                 VALUES ($1, $2, $3, $4, 1, $5)",
            )
            .bind(id)
            .bind(&name)
            .bind(profile_text(doc.profile))
            .bind(Json(&doc))
            .bind(actor)
            .execute(&mut *tx)
            .await
            .map_err(name_conflict)?;
            (1, false, name)
        }
    };
    sqlx::query("INSERT INTO policy_versions (policy_id, version, document, created_by) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(version)
        .bind(Json(&doc))
        .bind(actor)
        .execute(&mut *tx)
        .await?;
    crate::audit::record(
        &mut *tx,
        &format!("user:{actor}"),
        "policy.updated",
        Some(&format!("policy:{id}")),
        serde_json::json!({ "version": version, "profile": profile_text(doc.profile) }),
        None,
    )
    .await?;
    tx.commit().await?;
    notify_change(state, id, version, is_default).await?;
    Ok(SavedPolicy { id, name, version })
}

fn name_conflict(err: sqlx::Error) -> ApiError {
    if is_unique_violation(&err) {
        ApiError::Conflict("já existe uma política com esse nome".into())
    } else {
        err.into()
    }
}

pub async fn notify_change(
    state: &AppState,
    policy_id: Uuid,
    version: i32,
    is_default: bool,
) -> Result<(), sqlx::Error> {
    let devices: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM devices WHERE kind = 'host' AND status = 'active' \
         AND (policy_id = $1 OR (policy_id IS NULL AND $2))",
    )
    .bind(policy_id)
    .bind(is_default)
    .fetch_all(&state.db)
    .await?;
    for device in devices {
        state
            .hub
            .send(device, AgentMessage::PolicyChanged { policy_id, version });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(keys: &CpKeys, profile: PolicyProfile, valid_until: OffsetDateTime) -> SignedPolicy {
        sign(
            keys,
            PolicyDocument::defaults(profile),
            valid_until,
            Uuid::new_v4(),
            Uuid::new_v4(),
            "00112233445566778899aabbccddeeff".into(),
        )
        .unwrap()
    }

    #[test]
    fn signed_policy_verifies_and_detects_tampering() {
        let keys = CpKeys::generate().unwrap();
        let valid_until = OffsetDateTime::now_utc() + time::Duration::minutes(15);
        let signed = sample(&keys, PolicyProfile::Corporate, valid_until);
        assert!(verify(&keys.public_key(), &signed));

        let mut extended = signed.clone();
        extended.valid_until += time::Duration::days(1);
        assert!(
            !verify(&keys.public_key(), &extended),
            "estender a validade invalida a assinatura"
        );

        let mut relaxed = signed.clone();
        relaxed.policy.allow_tofu = true;
        assert!(!verify(&keys.public_key(), &relaxed));

        let other = CpKeys::generate().unwrap();
        assert!(!verify(&other.public_key(), &signed));
    }

    #[test]
    fn bound_signature_ties_the_answer_to_policy_device_and_request() {
        let keys = CpKeys::generate().unwrap();
        let signed = sample(
            &keys,
            PolicyProfile::Corporate,
            OffsetDateTime::now_utc() + time::Duration::minutes(15),
        );
        let mut other_policy = signed.clone();
        other_policy.policy_id = Uuid::new_v4();
        let mut other_device = signed.clone();
        other_device.device_id = Uuid::new_v4();
        let mut other_request = signed.clone();
        other_request.request_nonce = "ffeeddccbbaa99887766554433221100".into();
        for (case, forged) in [
            ("outra política", other_policy),
            ("outro dispositivo", other_device),
            ("outro pedido", other_request),
        ] {
            assert!(!verify(&keys.public_key(), &forged), "{case}");
            // A assinatura antiga não cobre esses campos; por isso o agente atual só aceita a amarrada.
            assert!(signature_ok(
                &keys.public_key(),
                &signing_bytes(&forged.policy, forged.valid_until).unwrap(),
                &forged.signature
            ));
        }
        let bound = bound_signing_bytes(
            signed.policy_id,
            signed.device_id,
            &signed.request_nonce,
            &signed.policy,
            signed.valid_until,
        )
        .unwrap();
        let text = String::from_utf8(bound).unwrap();
        assert!(text.starts_with(&format!(
            r#"{{"device_id":"{}","policy":{{"#,
            signed.device_id
        )));
        assert!(text.contains(&format!(
            r#""policy_id":"{}","request_nonce":"00112233445566778899aabbccddeeff","valid_until":"#,
            signed.policy_id
        )));
    }

    #[test]
    fn signed_bytes_are_canonical_json() {
        let doc = PolicyDocument::defaults(PolicyProfile::Personal);
        let valid_until = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let bytes = signing_bytes(&doc, valid_until).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with(r#"{"policy":{"allow_takeover_unlocked":true,"#));
        assert!(text.ends_with(r#""valid_until":"2027-01-15T08:00:00Z"}"#));
        assert!(!text.contains(' '));
    }

    #[test]
    fn signed_policy_round_trips_through_json() {
        let keys = CpKeys::generate().unwrap();
        let signed = sample(&keys, PolicyProfile::Personal, OffsetDateTime::now_utc());
        let json = serde_json::to_string(&signed).unwrap();
        let back: SignedPolicy = serde_json::from_str(&json).unwrap();
        assert!(verify(&keys.public_key(), &back));
    }

    #[test]
    fn invalid_policy_is_rejected_with_core_message() {
        let mut value =
            serde_json::to_value(PolicyDocument::defaults(PolicyProfile::Corporate)).unwrap();
        value["fail_closed_on_curtain_loss"] = serde_json::Value::Bool(false);
        let err = parse_document(value).unwrap_err();
        assert!(
            matches!(err, ApiError::Unprocessable(ref msg) if msg.contains("fail_closed_on_curtain_loss"))
        );

        // Documento de antes da T-139: o campo do modo laboratório é aceito e some ao regravar.
        let mut value =
            serde_json::to_value(PolicyDocument::defaults(PolicyProfile::Corporate)).unwrap();
        value["lab_mode_allowed"] = serde_json::Value::Bool(true);
        let doc = parse_document(value).unwrap();
        assert!(
            serde_json::to_value(&doc)
                .unwrap()
                .get("lab_mode_allowed")
                .is_none()
        );

        let mut value =
            serde_json::to_value(PolicyDocument::defaults(PolicyProfile::Personal)).unwrap();
        value["bypass_curtain"] = serde_json::Value::Bool(true);
        assert!(
            parse_document(value).is_err(),
            "campos desconhecidos são recusados"
        );
    }
}
