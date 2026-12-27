use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use everydesk_core::SessionMode;
use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::keys::{CpKeys, sha256};
use crate::model::GrantScope;

/// Vida curta: o token só serve para abrir a conexão logo após a autorização.
pub const CONNECTION_TOKEN_TTL_SECS: i64 = 300;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirmation {
    /// Thumbprint RFC 7638 da chave Ed25519 do dispositivo cliente (RFC 7800).
    pub jkt: String,
}

/// Claims do token de conexão (JWT EdDSA assinado pela chave do CP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionClaims {
    pub iss: String,
    /// Audiência é o host de destino, para o token não valer em outro host.
    pub aud: String,
    pub sub: String,
    pub device: Uuid,
    pub host: Uuid,
    pub endpoint: Uuid,
    /// Igual ao id da sessão em `session_connections`, também enviado ao agente no `dynamic_grant`.
    pub jti: Uuid,
    pub mode: SessionMode,
    pub scopes: Vec<GrantScope>,
    pub cnf: Confirmation,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionGrant {
    pub user_id: Uuid,
    pub client_device_id: Uuid,
    pub client_public_key: [u8; 32],
    pub host_id: Uuid,
    pub endpoint_id: Uuid,
    pub session_id: Uuid,
    pub mode: SessionMode,
    pub scopes: Vec<GrantScope>,
}

pub fn issue(
    keys: &CpKeys,
    issuer: &str,
    grant: &ConnectionGrant,
    now: OffsetDateTime,
) -> anyhow::Result<(String, OffsetDateTime)> {
    let iat = now.unix_timestamp();
    let exp = iat + CONNECTION_TOKEN_TTL_SECS;
    let claims = ConnectionClaims {
        iss: issuer.to_owned(),
        aud: grant.host_id.to_string(),
        sub: grant.user_id.to_string(),
        device: grant.client_device_id,
        host: grant.host_id,
        endpoint: grant.endpoint_id,
        jti: grant.session_id,
        mode: grant.mode,
        scopes: grant.scopes.clone(),
        cnf: Confirmation {
            jkt: jwk_thumbprint(&grant.client_public_key),
        },
        iat,
        nbf: iat,
        exp,
    };
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(keys.key_id().to_owned());
    header.typ = Some("everydesk-connection+jwt".into());
    let token = encode(&header, &claims, keys.encoding_key())?;
    Ok((token, OffsetDateTime::from_unix_timestamp(exp)?))
}

/// Validação que o agente do host faz com a chave pública do CP (`GET /v1/cp/public-key`).
pub fn verify(
    token: &str,
    cp_key: &DecodingKey,
    issuer: &str,
    host_id: Uuid,
) -> Result<ConnectionClaims, jsonwebtoken::errors::Error> {
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[host_id.to_string()]);
    validation.set_required_spec_claims(&["exp", "nbf", "iss", "aud", "sub"]);
    validation.validate_nbf = true;
    validation.leeway = 5;
    let data = decode::<ConnectionClaims>(token, cp_key, &validation)?;
    if data.claims.host != host_id {
        return Err(jsonwebtoken::errors::ErrorKind::InvalidAudience.into());
    }
    Ok(data.claims)
}

/// JWK thumbprint (RFC 7638) de uma chave OKP Ed25519: membros obrigatórios em ordem lexicográfica.
pub fn jwk_thumbprint(public_key: &[u8; 32]) -> String {
    let jwk = format!(
        r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#,
        URL_SAFE_NO_PAD.encode(public_key)
    );
    URL_SAFE_NO_PAD.encode(sha256(jwk.as_bytes()))
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;

    fn grant() -> ConnectionGrant {
        ConnectionGrant {
            user_id: Uuid::new_v4(),
            client_device_id: Uuid::new_v4(),
            client_public_key: [5u8; 32],
            host_id: Uuid::new_v4(),
            endpoint_id: Uuid::new_v4(),
            session_id: Uuid::new_v4(),
            mode: SessionMode::PrivateExisting,
            scopes: vec![GrantScope::View, GrantScope::Control],
        }
    }

    #[test]
    fn issued_token_verifies_with_cp_public_key() {
        let keys = CpKeys::generate().unwrap();
        let grant = grant();
        let now = OffsetDateTime::now_utc();
        let (token, expires) = issue(&keys, "https://cp.example.com", &grant, now).unwrap();
        assert_eq!(
            expires.unix_timestamp() - now.unix_timestamp(),
            CONNECTION_TOKEN_TTL_SECS
        );
        let claims = verify(
            &token,
            keys.decoding_key(),
            "https://cp.example.com",
            grant.host_id,
        )
        .unwrap();
        assert_eq!(claims.jti, grant.session_id);
        assert_eq!(claims.device, grant.client_device_id);
        assert_eq!(claims.endpoint, grant.endpoint_id);
        assert_eq!(claims.sub, grant.user_id.to_string());
        assert_eq!(claims.cnf.jkt, jwk_thumbprint(&[5u8; 32]));
    }

    #[test]
    fn token_for_other_host_or_issuer_is_rejected() {
        let keys = CpKeys::generate().unwrap();
        let grant = grant();
        let (token, _) = issue(
            &keys,
            "https://cp.example.com",
            &grant,
            OffsetDateTime::now_utc(),
        )
        .unwrap();
        assert!(
            verify(
                &token,
                keys.decoding_key(),
                "https://cp.example.com",
                Uuid::new_v4()
            )
            .is_err()
        );
        assert!(
            verify(
                &token,
                keys.decoding_key(),
                "https://outro.example.com",
                grant.host_id
            )
            .is_err()
        );
        let other = CpKeys::generate().unwrap();
        assert!(
            verify(
                &token,
                other.decoding_key(),
                "https://cp.example.com",
                grant.host_id
            )
            .is_err()
        );
    }

    #[test]
    fn expired_token_is_rejected() {
        let keys = CpKeys::generate().unwrap();
        let grant = grant();
        let past = OffsetDateTime::now_utc() - Duration::minutes(10);
        let (token, _) = issue(&keys, "https://cp.example.com", &grant, past).unwrap();
        let err = verify(
            &token,
            keys.decoding_key(),
            "https://cp.example.com",
            grant.host_id,
        )
        .unwrap_err();
        assert!(matches!(
            err.kind(),
            jsonwebtoken::errors::ErrorKind::ExpiredSignature
        ));
    }

    #[test]
    fn tampered_token_is_rejected() {
        let keys = CpKeys::generate().unwrap();
        let grant = grant();
        let (token, _) = issue(
            &keys,
            "https://cp.example.com",
            &grant,
            OffsetDateTime::now_utc(),
        )
        .unwrap();
        let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
        let mut claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&parts[1]).unwrap()).unwrap();
        claims["scopes"] = serde_json::json!(["view", "control", "physical_share"]);
        parts[1] = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let forged = parts.join(".");
        assert!(
            verify(
                &forged,
                keys.decoding_key(),
                "https://cp.example.com",
                grant.host_id
            )
            .is_err()
        );
    }

    #[test]
    fn thumbprint_matches_rfc8037_example() {
        // Chave pública do exemplo da RFC 8037 §A.2 e thumbprint da §A.3.
        let x = URL_SAFE_NO_PAD
            .decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
            .unwrap();
        let key: [u8; 32] = x.try_into().unwrap();
        assert_eq!(
            jwk_thumbprint(&key),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
    }
}
