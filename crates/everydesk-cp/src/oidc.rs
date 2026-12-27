//! Validação de tokens OIDC (bearer da API e ID token do console) contra o JWKS do emissor.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, JwkSet, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use reqwest::Url;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock};

use crate::auth::Role;
use crate::config::OidcConfig;

/// Um `kid` desconhecido força nova busca do JWKS (rotação no IdP), no máximo a cada 30 s para
/// que tokens forjados com `kid` aleatório não virem um amplificador de requisições ao IdP.
const FORCED_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);
const MAX_DOCUMENT_BYTES: usize = 512 * 1024;
const CLOCK_LEEWAY_SECS: u64 = 30;

#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcIdentity {
    pub issuer: String,
    pub subject: String,
    pub display_name: Option<String>,
    /// Papéis declarados pelo IdP; a exigência de MFA é aplicada em [`crate::auth::effective_roles`].
    pub roles: BTreeSet<Role>,
    pub groups: Vec<String>,
    pub mfa: bool,
    pub assurance: String,
}

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("token inválido")]
    InvalidToken,
    #[error("provedor OIDC indisponível")]
    Unavailable(#[source] anyhow::Error),
}

#[derive(Debug, Default)]
struct KeyCache {
    keys: Vec<Jwk>,
    fetched_at: Option<Instant>,
    last_attempt: Option<Instant>,
}

#[derive(Debug)]
pub struct OidcVerifier {
    config: OidcConfig,
    http: reqwest::Client,
    keys: RwLock<KeyCache>,
    /// Uma busca de JWKS por vez, sem segurar `keys`: com o IdP lento ou fora do ar, segurar o
    /// cache durante a requisição (até o timeout) parava toda validação de bearer.
    fetching: Mutex<()>,
    discovery: RwLock<Option<(Discovery, Instant)>>,
    fixed_keys: bool,
}

impl OidcVerifier {
    pub fn new(config: OidcConfig, http: reqwest::Client) -> Self {
        Self {
            config,
            http,
            keys: RwLock::new(KeyCache::default()),
            fetching: Mutex::new(()),
            discovery: RwLock::new(None),
            fixed_keys: false,
        }
    }

    /// Chaves fixas, sem rede: para testes e instalações isoladas que distribuem o JWKS por arquivo.
    pub fn with_static_keys(config: OidcConfig, http: reqwest::Client, keys: JwkSet) -> Self {
        Self {
            config,
            http,
            keys: RwLock::new(KeyCache {
                keys: keys.keys,
                fetched_at: Some(Instant::now()),
                last_attempt: None,
            }),
            fetching: Mutex::new(()),
            discovery: RwLock::new(None),
            fixed_keys: true,
        }
    }

    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    pub async fn verify_access_token(&self, token: &str) -> Result<OidcIdentity, OidcError> {
        let claims = self.verify(token, &self.config.audience).await?;
        self.identity(&claims)
    }

    pub async fn verify_id_token(
        &self,
        token: &str,
        expected_nonce: &str,
    ) -> Result<OidcIdentity, OidcError> {
        let claims = self.verify(token, &self.config.client_id).await?;
        let nonce = claims
            .get("nonce")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !bool::from(nonce.as_bytes().ct_eq(expected_nonce.as_bytes())) {
            return Err(OidcError::InvalidToken);
        }
        // Com várias audiências, `azp` precisa identificar este cliente (OIDC Core §3.1.3.7).
        if let Some(Value::Array(aud)) = claims.get("aud")
            && aud.len() > 1
            && claims.get("azp").and_then(Value::as_str) != Some(self.config.client_id.as_str())
        {
            return Err(OidcError::InvalidToken);
        }
        self.identity(&claims)
    }

    async fn verify(&self, token: &str, audience: &str) -> Result<Map<String, Value>, OidcError> {
        let header = decode_header(token).map_err(|_| OidcError::InvalidToken)?;
        if !self.config.allowed_algorithms.contains(&header.alg) {
            return Err(OidcError::InvalidToken);
        }
        let mut candidates = self
            .candidate_keys(header.kid.as_deref(), header.alg)
            .await?;
        if candidates.is_empty() && self.refresh_keys(true).await? {
            candidates = self
                .candidate_keys(header.kid.as_deref(), header.alg)
                .await?;
        }
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&self.config.issuer]);
        validation.set_audience(&[audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.validate_nbf = true;
        validation.leeway = CLOCK_LEEWAY_SECS;
        candidates
            .iter()
            .find_map(|key| decode::<Map<String, Value>>(token, key, &validation).ok())
            .map(|data| data.claims)
            .ok_or(OidcError::InvalidToken)
    }

    async fn candidate_keys(
        &self,
        kid: Option<&str>,
        alg: Algorithm,
    ) -> Result<Vec<DecodingKey>, OidcError> {
        self.refresh_keys(false).await?;
        let cache = self.keys.read().await;
        Ok(cache
            .keys
            .iter()
            .filter(|jwk| kid.is_none() || jwk.common.key_id.as_deref() == kid)
            .filter(|jwk| !matches!(jwk.common.public_key_use, Some(PublicKeyUse::Encryption)))
            .filter(|jwk| {
                jwk.common.key_algorithm.is_none_or(|key_alg| {
                    key_alg.to_string().parse::<Algorithm>().ok() == Some(alg)
                })
            })
            .filter_map(|jwk| decoding_key(jwk, alg))
            .collect())
    }

    /// Devolve `true` quando o conjunto de chaves foi efetivamente renovado.
    async fn refresh_keys(&self, force: bool) -> Result<bool, OidcError> {
        if self.fixed_keys {
            return Ok(false);
        }
        let refresh_every = Duration::from_secs(self.config.jwks_refresh_secs);
        let needs_refresh = |cache: &KeyCache| {
            let cooling = cache
                .last_attempt
                .is_some_and(|at| at.elapsed() < FORCED_REFRESH_COOLDOWN);
            !cooling
                && (force
                    || cache.keys.is_empty()
                    || cache
                        .fetched_at
                        .is_none_or(|at| at.elapsed() >= refresh_every))
        };
        let (due, seen, has_keys) = {
            let cache = self.keys.read().await;
            (
                needs_refresh(&cache),
                cache.fetched_at,
                !cache.keys.is_empty(),
            )
        };
        // Token sem chave conhecida (rotação ou cache vazio) espera a busca em andamento.
        let needs_keys = force || !has_keys;
        if !due && !needs_keys {
            return Ok(false);
        }
        let _fetching = match self.fetching.try_lock() {
            Ok(guard) => guard,
            Err(_) if !needs_keys => return Ok(false),
            Err(_) => self.fetching.lock().await,
        };
        // Só quem segura `fetching` altera o cache, então a leitura abaixo continua válida na escrita.
        {
            let cache = self.keys.read().await;
            if cache.fetched_at != seen {
                return Ok(true);
            }
            if !needs_refresh(&cache) {
                return Ok(false);
            }
        }
        // Marcado antes da busca para que uma requisição cancelada também conte no intervalo.
        self.keys.write().await.last_attempt = Some(Instant::now());
        let fetched = self.fetch_keys().await;
        let mut cache = self.keys.write().await;
        match fetched {
            Ok(keys) => {
                cache.keys = keys;
                cache.fetched_at = Some(Instant::now());
                Ok(true)
            }
            // Mantém as chaves anteriores se o IdP oscilar; sem nenhuma chave não há como validar.
            Err(err) if !cache.keys.is_empty() => {
                tracing::warn!(error = %format!("{err:#}"), "falha ao renovar JWKS; mantendo chaves em cache");
                Ok(false)
            }
            Err(err) => Err(OidcError::Unavailable(err)),
        }
    }

    async fn fetch_keys(&self) -> anyhow::Result<Vec<Jwk>> {
        let uri = match &self.config.jwks_uri {
            Some(uri) => uri.clone(),
            None => {
                self.discovery()
                    .await
                    .map_err(anyhow::Error::from)?
                    .jwks_uri
            }
        };
        let raw: Value = self.fetch_json(&uri).await?;
        let keys = raw
            .get("keys")
            .and_then(Value::as_array)
            .context("JWKS sem o membro 'keys'")?;
        // Uma chave em formato desconhecido não pode derrubar as demais.
        Ok(keys
            .iter()
            .filter_map(|key| serde_json::from_value::<Jwk>(key.clone()).ok())
            .collect())
    }

    pub async fn discovery(&self) -> Result<Discovery, OidcError> {
        let refresh_every = Duration::from_secs(self.config.jwks_refresh_secs);
        if let Some((doc, at)) = &*self.discovery.read().await
            && at.elapsed() < refresh_every
        {
            return Ok(doc.clone());
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.config.issuer.trim_end_matches('/')
        );
        let doc: Discovery = self
            .fetch_json(&url)
            .await
            .map_err(OidcError::Unavailable)?;
        if doc.issuer != self.config.issuer {
            return Err(OidcError::Unavailable(anyhow::anyhow!(
                "o documento de descoberta declara outro emissor"
            )));
        }
        for endpoint in [
            &doc.authorization_endpoint,
            &doc.token_endpoint,
            &doc.jwks_uri,
        ] {
            secure_url(endpoint).map_err(OidcError::Unavailable)?;
        }
        *self.discovery.write().await = Some((doc.clone(), Instant::now()));
        Ok(doc)
    }

    async fn fetch_json<T: DeserializeOwned>(&self, url: &str) -> anyhow::Result<T> {
        let response = self.http.get(url).send().await?.error_for_status()?;
        let body = read_limited(response).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    pub async fn authorization_url(
        &self,
        redirect_uri: &str,
        state: &str,
        nonce: &str,
        code_challenge: &str,
        prompt: Option<&str>,
    ) -> Result<String, OidcError> {
        let discovery = self.discovery().await?;
        let mut url = Url::parse(&discovery.authorization_endpoint)
            .map_err(|err| OidcError::Unavailable(err.into()))?;
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("response_type", "code")
                .append_pair("client_id", &self.config.client_id)
                .append_pair("redirect_uri", redirect_uri)
                .append_pair("scope", &self.config.scopes.join(" "))
                .append_pair("state", state)
                .append_pair("nonce", nonce)
                .append_pair("code_challenge", code_challenge)
                .append_pair("code_challenge_method", "S256");
            if let Some(acr) = &self.config.login_acr_values {
                query.append_pair("acr_values", acr);
            }
            if let Some(prompt) = prompt {
                query.append_pair("prompt", prompt);
            }
        }
        Ok(url.into())
    }

    pub async fn exchange_code(
        &self,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
    ) -> Result<String, OidcError> {
        #[derive(Deserialize)]
        struct TokenResponse {
            id_token: String,
        }
        let discovery = self.discovery().await?;
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
            ("client_id", self.config.client_id.as_str()),
        ];
        let mut request = self.http.post(&discovery.token_endpoint).form(&form);
        if let Some(secret) = &self.config.client_secret {
            request = request.basic_auth(&self.config.client_id, Some(secret.expose()));
        }
        let response = request
            .send()
            .await
            .map_err(|err| OidcError::Unavailable(err.into()))?;
        if !response.status().is_success() {
            // Código expirado/reutilizado: tratado como falha de login, sem repassar o corpo do IdP.
            return Err(OidcError::InvalidToken);
        }
        let body = read_limited(response)
            .await
            .map_err(OidcError::Unavailable)?;
        let tokens: TokenResponse =
            serde_json::from_slice(&body).map_err(|_| OidcError::InvalidToken)?;
        Ok(tokens.id_token)
    }

    pub fn identity(&self, claims: &Map<String, Value>) -> Result<OidcIdentity, OidcError> {
        let text = |key: &str| claims.get(key).and_then(Value::as_str);
        let issuer = text("iss").ok_or(OidcError::InvalidToken)?.to_owned();
        let subject = text("sub")
            .filter(|sub| !sub.is_empty() && sub.len() <= 255)
            .ok_or(OidcError::InvalidToken)?
            .to_owned();
        let display_name = text("name")
            .or_else(|| text("preferred_username"))
            .map(|name| name.chars().filter(|c| !c.is_control()).take(200).collect());
        let claimed = string_values(lookup(claims, &self.config.roles_claim));
        let mapping = &self.config.role_mapping;
        let mut roles = BTreeSet::from([Role::User]);
        if claimed.iter().any(|role| mapping.admin.contains(role)) {
            roles.insert(Role::Admin);
        }
        if claimed.iter().any(|role| mapping.operator.contains(role)) {
            roles.insert(Role::Operator);
        }
        let groups = self
            .config
            .groups_claim
            .as_deref()
            .map(|path| string_values(lookup(claims, path)))
            .unwrap_or_default()
            .into_iter()
            .filter(|group| group.len() <= 256)
            .take(256)
            .collect();
        let amr = string_values(claims.get("amr"));
        let methods: BTreeSet<&str> = amr.iter().map(String::as_str).collect();
        let has_second_factor = methods
            .iter()
            .any(|method| self.config.mfa_second_factors.iter().any(|f| f == method));
        let acr = text("acr");
        let mfa = amr
            .iter()
            .any(|method| self.config.mfa_amr.contains(method))
            || (has_second_factor && methods.len() >= 2)
            || acr.is_some_and(|acr| self.config.mfa_acr.iter().any(|accepted| accepted == acr));
        let assurance = match acr {
            Some(acr) => format!("acr:{}", acr.chars().take(100).collect::<String>()),
            None if mfa => "mfa".to_owned(),
            None => "single_factor".to_owned(),
        };
        Ok(OidcIdentity {
            issuer,
            subject,
            display_name,
            roles,
            groups,
            mfa,
            assurance,
        })
    }
}

/// Só aceita a chave cujo tipo corresponde ao `alg` do cabeçalho, para que um token não escolha
/// como a chave do JWKS será interpretada.
fn decoding_key(jwk: &Jwk, alg: Algorithm) -> Option<DecodingKey> {
    let compatible = match &jwk.algorithm {
        AlgorithmParameters::RSA(_) => matches!(
            alg,
            Algorithm::RS256
                | Algorithm::RS384
                | Algorithm::RS512
                | Algorithm::PS256
                | Algorithm::PS384
                | Algorithm::PS512
        ),
        AlgorithmParameters::EllipticCurve(ec) => matches!(
            (alg, &ec.curve),
            (Algorithm::ES256, EllipticCurve::P256) | (Algorithm::ES384, EllipticCurve::P384)
        ),
        AlgorithmParameters::OctetKeyPair(okp) => {
            alg == Algorithm::EdDSA && okp.curve == EllipticCurve::Ed25519
        }
        AlgorithmParameters::OctetKey(_) => false,
    };
    if compatible {
        DecodingKey::from_jwk(jwk).ok()
    } else {
        None
    }
}

/// Aceita o nome exato da claim (inclusive URLs com pontos) ou um caminho `a.b.c`.
fn lookup<'a>(claims: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    if let Some(value) = claims.get(path) {
        return Some(value);
    }
    let mut parts = path.split('.');
    let first = claims.get(parts.next()?)?;
    parts.try_fold(first, |value, key| value.get(key))
}

fn string_values(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        Some(Value::String(single)) => vec![single.clone()],
        _ => Vec::new(),
    }
}

fn secure_url(value: &str) -> anyhow::Result<()> {
    let url = Url::parse(value)?;
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.scheme() == "https" || (url.scheme() == "http" && loopback) {
        Ok(())
    } else {
        bail!("endpoint OIDC sem https: {value}")
    }
}

async fn read_limited(mut response: reqwest::Response) -> anyhow::Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|len| len > MAX_DOCUMENT_BYTES as u64)
    {
        bail!("resposta do provedor OIDC grande demais");
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_DOCUMENT_BYTES {
            bail!("resposta do provedor OIDC grande demais");
        }
    }
    Ok(body)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::SigningKey;
    use ed25519_dalek::pkcs8::EncodePrivateKey;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde_json::json;
    use tokio::sync::{Notify, Semaphore};

    use super::*;
    use crate::config::RoleMapping;

    pub(crate) fn test_config() -> OidcConfig {
        toml::from_str::<OidcConfig>(
            r#"
issuer = "https://idp.example.com/realms/ed"
audience = "everydesk-cp"
client_id = "everydesk-console"
roles_claim = "realm_access.roles"
groups_claim = "groups"
mfa_acr = ["urn:mfa"]
"#,
        )
        .map(|mut cfg| {
            cfg.role_mapping = RoleMapping {
                admin: vec!["ed-admin".into()],
                operator: vec!["ed-operator".into()],
            };
            cfg
        })
        .unwrap()
    }

    pub(crate) struct TestIdp {
        key: SigningKey,
        pub kid: String,
    }

    impl TestIdp {
        pub(crate) fn new() -> Self {
            Self {
                key: SigningKey::from_bytes(&[42u8; 32]),
                kid: "idp-key-1".into(),
            }
        }

        pub(crate) fn jwks(&self) -> JwkSet {
            serde_json::from_value(json!({
                "keys": [{
                    "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": self.kid,
                    "x": URL_SAFE_NO_PAD.encode(self.key.verifying_key().to_bytes())
                }]
            }))
            .unwrap()
        }

        pub(crate) fn token(&self, claims: Value) -> String {
            let mut header = Header::new(Algorithm::EdDSA);
            header.kid = Some(self.kid.clone());
            let der = self.key.to_pkcs8_der().unwrap();
            encode(&header, &claims, &EncodingKey::from_ed_der(der.as_bytes())).unwrap()
        }
    }

    pub(crate) fn claims(sub: &str, roles: &[&str], amr: &[&str]) -> Value {
        let now = jsonwebtoken::get_current_timestamp();
        json!({
            "iss": "https://idp.example.com/realms/ed",
            "aud": "everydesk-cp",
            "sub": sub,
            "name": "Pessoa Teste",
            "exp": now + 300,
            "iat": now,
            "realm_access": { "roles": roles },
            "groups": ["suporte"],
            "amr": amr
        })
    }

    fn verifier() -> (OidcVerifier, TestIdp) {
        crate::install_crypto_provider();
        let idp = TestIdp::new();
        let verifier =
            OidcVerifier::with_static_keys(test_config(), reqwest::Client::new(), idp.jwks());
        (verifier, idp)
    }

    #[tokio::test]
    async fn valid_token_maps_roles_groups_and_mfa() {
        let (verifier, idp) = verifier();
        let token = idp.token(claims("u-1", &["ed-admin"], &["pwd", "otp"]));
        let identity = verifier.verify_access_token(&token).await.unwrap();
        assert_eq!(identity.subject, "u-1");
        assert!(identity.roles.contains(&Role::Admin));
        assert!(!identity.roles.contains(&Role::Operator));
        assert!(identity.mfa);
        assert_eq!(identity.groups, vec!["suporte".to_owned()]);
        assert_eq!(identity.display_name.as_deref(), Some("Pessoa Teste"));
    }

    #[tokio::test]
    async fn single_factor_amr_is_not_mfa() {
        let (verifier, idp) = verifier();
        for (amr, expected) in [
            (vec!["otp"], false),
            (vec!["fido"], false),
            (vec!["pwd"], false),
            (vec!["pwd", "otp"], true),
            (vec!["hwk", "pin"], true),
            (vec!["mfa"], true),
        ] {
            let identity = verifier
                .verify_access_token(&idp.token(claims("u-1", &[], &amr)))
                .await
                .unwrap();
            assert_eq!(identity.mfa, expected, "amr {amr:?}");
        }
    }

    #[tokio::test]
    async fn acr_counts_as_mfa_when_configured() {
        let (verifier, idp) = verifier();
        let mut c = claims("u-1", &[], &["pwd"]);
        c["acr"] = json!("urn:mfa");
        let identity = verifier.verify_access_token(&idp.token(c)).await.unwrap();
        assert!(identity.mfa);
        assert_eq!(identity.assurance, "acr:urn:mfa");
    }

    #[tokio::test]
    async fn wrong_issuer_audience_or_expired_is_rejected() {
        let (verifier, idp) = verifier();
        let mut c = claims("u-1", &[], &[]);
        c["iss"] = json!("https://outro.example.com");
        assert!(verifier.verify_access_token(&idp.token(c)).await.is_err());
        let mut c = claims("u-1", &[], &[]);
        c["aud"] = json!("outra-api");
        assert!(verifier.verify_access_token(&idp.token(c)).await.is_err());
        let mut c = claims("u-1", &[], &[]);
        c["exp"] = json!(jsonwebtoken::get_current_timestamp() - 3600);
        assert!(verifier.verify_access_token(&idp.token(c)).await.is_err());
    }

    #[tokio::test]
    async fn token_signed_by_other_key_or_hmac_is_rejected() {
        let (verifier, _) = verifier();
        let intruder = TestIdp {
            key: SigningKey::from_bytes(&[1u8; 32]),
            kid: "idp-key-1".into(),
        };
        assert!(
            verifier
                .verify_access_token(&intruder.token(claims("u-1", &["ed-admin"], &[])))
                .await
                .is_err()
        );
        let hmac = encode(
            &Header::new(Algorithm::HS256),
            &claims("u-1", &["ed-admin"], &[]),
            &EncodingKey::from_secret(b"segredo"),
        )
        .unwrap();
        assert!(verifier.verify_access_token(&hmac).await.is_err());
    }

    #[tokio::test]
    async fn id_token_requires_matching_nonce() {
        let (verifier, idp) = verifier();
        let mut c = claims("u-1", &[], &[]);
        c["aud"] = json!("everydesk-console");
        c["nonce"] = json!("n-123");
        let token = idp.token(c);
        assert!(verifier.verify_id_token(&token, "n-123").await.is_ok());
        assert!(verifier.verify_id_token(&token, "n-999").await.is_err());
    }

    /// JWKS em loopback que segura cada resposta até o teste liberar, como um IdP lento.
    struct SlowJwks {
        uri: String,
        hits: Arc<AtomicUsize>,
        arrived: Arc<Notify>,
        gate: Arc<Semaphore>,
    }

    impl SlowJwks {
        async fn start(jwks: JwkSet) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let uri = format!("http://{}/jwks", listener.local_addr().unwrap());
            let hits = Arc::new(AtomicUsize::new(0));
            let arrived = Arc::new(Notify::new());
            let gate = Arc::new(Semaphore::new(0));
            let body = serde_json::to_value(jwks).unwrap();
            let (h, a, g) = (hits.clone(), arrived.clone(), gate.clone());
            let app = axum::Router::new().route(
                "/jwks",
                axum::routing::get(move || async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    a.notify_one();
                    g.acquire().await.unwrap().forget();
                    axum::Json(body)
                }),
            );
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            Self {
                uri,
                hits,
                arrived,
                gate,
            }
        }

        fn verifier(&self, cached: Vec<Jwk>, fetched_at: Option<Instant>) -> Arc<OidcVerifier> {
            crate::install_crypto_provider();
            let mut config = test_config();
            config.jwks_uri = Some(self.uri.clone());
            let mut verifier = OidcVerifier::new(config, reqwest::Client::new());
            *verifier.keys.get_mut() = KeyCache {
                keys: cached,
                fetched_at,
                last_attempt: None,
            };
            Arc::new(verifier)
        }
    }

    fn spawn_verify(
        verifier: &Arc<OidcVerifier>,
        token: &str,
    ) -> tokio::task::JoinHandle<Result<OidcIdentity, OidcError>> {
        let (verifier, token) = (verifier.clone(), token.to_owned());
        tokio::spawn(async move { verifier.verify_access_token(&token).await })
    }

    #[tokio::test]
    async fn slow_idp_does_not_stall_validation_with_cached_keys() {
        let idp = TestIdp::new();
        let server = SlowJwks::start(idp.jwks()).await;
        // Cache sem data de busca: a próxima validação dispara a renovação periódica.
        let verifier = server.verifier(idp.jwks().keys, None);
        let token = idp.token(claims("u-1", &[], &["pwd", "otp"]));
        let refreshing = spawn_verify(&verifier, &token);
        server.arrived.notified().await;
        let meanwhile =
            tokio::time::timeout(Duration::from_secs(2), verifier.verify_access_token(&token))
                .await;
        server.gate.add_permits(10);
        assert!(
            matches!(meanwhile, Ok(Ok(_))),
            "validação com chave em cache esperou a busca lenta do JWKS"
        );
        refreshing.await.unwrap().unwrap();
        assert_eq!(server.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn rotated_key_is_fetched_once_for_concurrent_tokens() {
        let old = TestIdp {
            key: SigningKey::from_bytes(&[7u8; 32]),
            kid: "idp-key-0".into(),
        };
        let idp = TestIdp::new();
        let server = SlowJwks::start(idp.jwks()).await;
        let verifier = server.verifier(old.jwks().keys, Some(Instant::now()));
        let token = idp.token(claims("u-1", &[], &["pwd", "otp"]));
        let first = spawn_verify(&verifier, &token);
        server.arrived.notified().await;
        let second = spawn_verify(&verifier, &token);
        // Dá tempo de o segundo chegar à mesma busca antes de o IdP responder.
        tokio::time::sleep(Duration::from_millis(100)).await;
        server.gate.add_permits(10);
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
        let forged = TestIdp {
            key: SigningKey::from_bytes(&[9u8; 32]),
            kid: "forjado".into(),
        };
        assert!(
            verifier
                .verify_access_token(&forged.token(claims("u-1", &[], &[])))
                .await
                .is_err()
        );
        assert_eq!(
            server.hits.load(Ordering::SeqCst),
            1,
            "kid desconhecido logo depois não busca de novo"
        );
    }

    #[tokio::test]
    async fn cancelled_fetch_still_counts_for_the_cooldown() {
        let idp = TestIdp::new();
        let server = SlowJwks::start(idp.jwks()).await;
        let verifier = server.verifier(Vec::new(), None);
        let forged = TestIdp {
            key: SigningKey::from_bytes(&[9u8; 32]),
            kid: "forjado".into(),
        };
        let token = forged.token(claims("u-1", &[], &[]));
        let abandoned = spawn_verify(&verifier, &token);
        server.arrived.notified().await;
        abandoned.abort();
        assert!(abandoned.await.is_err());
        server.gate.add_permits(10);
        assert!(verifier.verify_access_token(&token).await.is_err());
        assert_eq!(
            server.hits.load(Ordering::SeqCst),
            1,
            "quem desiste da requisição não abre nova busca ao IdP"
        );
    }

    #[test]
    fn lookup_supports_dotted_paths_and_url_claims() {
        let claims: Map<String, Value> = serde_json::from_value(json!({
            "realm_access": { "roles": ["a"] },
            "https://example.com/roles": ["b"]
        }))
        .unwrap();
        assert_eq!(
            string_values(lookup(&claims, "realm_access.roles")),
            vec!["a"]
        );
        assert_eq!(
            string_values(lookup(&claims, "https://example.com/roles")),
            vec!["b"]
        );
        assert!(lookup(&claims, "resource_access.x.roles").is_none());
    }
}
