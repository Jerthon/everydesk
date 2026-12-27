use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};
use everydesk_core::policy::PolicyProfile;
use ipnet::IpNet;
use jsonwebtoken::Algorithm;
use reqwest::Url;
use serde::Deserialize;

use crate::auth::Role;
use crate::keys::ensure_private_file;

/// Configuração lida de `cp.toml`. Segredos (URL do banco com senha, segredo do cliente OIDC)
/// podem vir de variáveis de ambiente para não ficarem no arquivo.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub public_url: String,
    pub signing_key_path: PathBuf,
    #[serde(default)]
    pub trusted_proxies: Vec<IpNet>,
    #[serde(default = "default_profile")]
    pub default_policy_profile: PolicyProfile,
    #[serde(default = "default_policy_validity")]
    pub policy_validity_minutes: u32,
    #[serde(default = "default_dynamic_grant")]
    pub dynamic_grant_minutes: u32,
    #[serde(default = "default_online_window")]
    pub host_online_window_secs: u32,
    #[serde(default)]
    pub log_format: LogFormat,
    /// Sobrescrita por `DATABASE_URL`, para a senha não precisar ficar no arquivo.
    #[serde(default)]
    pub database_url: Option<Secret>,
    /// Papel separado para expurgo e anonimização em `events`; sem ele usa
    /// `database_url`. Sobrescrita por `DATABASE_RETENTION_URL`.
    #[serde(default)]
    pub database_retention_url: Option<Secret>,
    #[serde(default = "default_max_connections")]
    pub database_max_connections: u32,
    #[serde(default = "default_true")]
    pub run_migrations: bool,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    pub oidc: OidcConfig,
    #[serde(default)]
    pub console: ConsoleConfig,
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    #[serde(default)]
    pub metrics: Option<MetricsConfig>,
    #[serde(default)]
    pub channel: Option<ChannelConfig>,
}

/// Canal de distribuição de arquivos já assinados (matriz e manifestos de atualização).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelConfig {
    /// Diretório com cada arquivo e sua assinatura `<nome>.minisig`, publicados pelo operador.
    pub dir: PathBuf,
    /// Chaves públicas minisign (base64) aceitas. O CP só confere antes de servir; nunca assina.
    pub trusted_keys: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    #[default]
    Json,
    Text,
}

/// Valor sensível: nunca aparece em `Debug` nem, por consequência, em logs.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redigido>")
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleMapping {
    #[serde(default)]
    pub admin: Vec<String>,
    #[serde(default)]
    pub operator: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    pub issuer: String,
    /// Audiência esperada nos bearer tokens da API.
    pub audience: String,
    #[serde(default)]
    pub jwks_uri: Option<String>,
    /// Cliente OIDC do console (Authorization Code + PKCE).
    pub client_id: String,
    /// Cliente público dos apps EveryDesk (device code ou PKCE, sem segredo); publicado em
    /// `/v1/cp/oidc` para o app descobrir onde fazer login.
    #[serde(default)]
    pub native_client_id: Option<String>,
    #[serde(default)]
    pub client_secret_file: Option<PathBuf>,
    #[serde(skip)]
    pub client_secret: Option<Secret>,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// Caminho com pontos, ex.: `realm_access.roles` no Keycloak ou `roles` no Entra ID.
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
    #[serde(default)]
    pub groups_claim: Option<String>,
    #[serde(default)]
    pub role_mapping: RoleMapping,
    /// Valores de `amr` que sozinhos comprovam MFA (RFC 8176: `mfa`).
    #[serde(default = "default_mfa_amr")]
    pub mfa_amr: Vec<String>,
    /// Métodos que só contam como MFA junto de outro método distinto (ex.: `pwd` + `otp`), porque
    /// sozinhos podem ser fator único (OTP sem senha, passkey sem verificação do usuário).
    #[serde(default = "default_mfa_second_factors")]
    pub mfa_second_factors: Vec<String>,
    #[serde(default)]
    pub mfa_acr: Vec<String>,
    #[serde(default = "default_mfa_roles")]
    pub mfa_required_roles: Vec<Role>,
    #[serde(default)]
    pub login_acr_values: Option<String>,
    #[serde(default = "default_jwks_refresh")]
    pub jwks_refresh_secs: u64,
    #[serde(default = "default_algorithms")]
    pub allowed_algorithms: Vec<Algorithm>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleConfig {
    #[serde(default = "default_session_hours")]
    pub session_hours: u32,
    #[serde(default = "default_idle_minutes")]
    pub idle_minutes: u32,
}

impl Default for ConsoleConfig {
    fn default() -> Self {
        Self {
            session_hours: default_session_hours(),
            idle_minutes: default_idle_minutes(),
        }
    }
}

/// Prazos de retenção (LGPD).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionConfig {
    #[serde(default = "default_events_days")]
    pub events_days: u32,
    #[serde(default = "default_events_days")]
    pub sessions_days: u32,
    #[serde(default = "default_ip_days")]
    pub ip_truncate_days: u32,
    #[serde(default = "default_retention_interval")]
    pub interval_minutes: u32,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            events_days: default_events_days(),
            sessions_days: default_events_days(),
            ip_truncate_days: default_ip_days(),
            interval_minutes: default_retention_interval(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    #[serde(default = "default_enroll_max")]
    pub enroll_max: u32,
    #[serde(default = "default_enroll_window")]
    pub enroll_window_secs: u64,
    #[serde(default = "default_auth_failures_max")]
    pub auth_failures_max: u32,
    #[serde(default = "default_auth_failures_window")]
    pub auth_failures_window_secs: u64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enroll_max: default_enroll_max(),
            enroll_window_secs: default_enroll_window(),
            auth_failures_max: default_auth_failures_max(),
            auth_failures_window_secs: default_auth_failures_window(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    pub listen: SocketAddr,
}

fn default_profile() -> PolicyProfile {
    PolicyProfile::Corporate
}
fn default_policy_validity() -> u32 {
    15
}
fn default_dynamic_grant() -> u32 {
    5
}
fn default_online_window() -> u32 {
    120
}
fn default_max_connections() -> u32 {
    10
}
fn default_true() -> bool {
    true
}
fn default_scopes() -> Vec<String> {
    vec!["openid".into(), "profile".into()]
}
fn default_roles_claim() -> String {
    "roles".into()
}
fn default_mfa_amr() -> Vec<String> {
    vec!["mfa".into()]
}
fn default_mfa_second_factors() -> Vec<String> {
    [
        "otp", "hwk", "swk", "fido", "sms", "tel", "sc", "face", "fpt", "iris", "retina", "vbm",
    ]
    .map(String::from)
    .to_vec()
}
fn default_mfa_roles() -> Vec<Role> {
    vec![Role::Admin, Role::Operator]
}
fn default_jwks_refresh() -> u64 {
    600
}
fn default_algorithms() -> Vec<Algorithm> {
    vec![
        Algorithm::RS256,
        Algorithm::PS256,
        Algorithm::ES256,
        Algorithm::EdDSA,
    ]
}
fn default_session_hours() -> u32 {
    8
}
fn default_idle_minutes() -> u32 {
    30
}
fn default_events_days() -> u32 {
    180
}
fn default_ip_days() -> u32 {
    90
}
fn default_retention_interval() -> u32 {
    60
}
fn default_enroll_max() -> u32 {
    10
}
fn default_enroll_window() -> u64 {
    600
}
fn default_auth_failures_max() -> u32 {
    20
}
fn default_auth_failures_window() -> u64 {
    300
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("não foi possível ler {}", path.display()))?;
        // O `Display` do erro do toml repete a linha do arquivo, que pode trazer a senha do banco;
        // por isso só a mensagem e o número da linha são repassados.
        let mut config: Config = toml::from_str(&text).map_err(|err| {
            let line = err
                .span()
                .and_then(|span| text.get(..span.start))
                .map_or(0, |prefix| prefix.matches('\n').count() + 1);
            anyhow::anyhow!(
                "configuração inválida em {} (linha {line}): {}",
                path.display(),
                err.message()
            )
        })?;
        config.apply_env()?;
        config.validate()?;
        Ok(config)
    }

    fn apply_env(&mut self) -> anyhow::Result<()> {
        if let Ok(url) = std::env::var("DATABASE_URL") {
            self.database_url = Some(Secret(url));
        }
        if let Ok(url) = std::env::var("DATABASE_RETENTION_URL") {
            self.database_retention_url = Some(Secret(url));
        }
        if let Ok(secret) = std::env::var("EVERYDESK_OIDC_CLIENT_SECRET") {
            self.oidc.client_secret = Some(Secret(secret));
        } else if let Some(path) = &self.oidc.client_secret_file {
            ensure_private_file(path)?;
            let secret = std::fs::read_to_string(path)
                .with_context(|| format!("não foi possível ler {}", path.display()))?;
            self.oidc.client_secret = Some(Secret(secret.trim().to_owned()));
        }
        Ok(())
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        check_url("public_url", &self.public_url)?;
        check_url("oidc.issuer", &self.oidc.issuer)?;
        if let Some(uri) = &self.oidc.jwks_uri {
            check_url("oidc.jwks_uri", uri)?;
        }
        ensure!(
            self.database_url.is_some(),
            "database_url ausente (defina no arquivo ou em DATABASE_URL)"
        );
        ensure!(
            (1..=1440).contains(&self.policy_validity_minutes),
            "policy_validity_minutes deve estar entre 1 e 1440"
        );
        ensure!(
            (1..=60).contains(&self.dynamic_grant_minutes),
            "dynamic_grant_minutes deve estar entre 1 e 60"
        );
        ensure!(
            self.retention.events_days >= 1
                && self.retention.sessions_days >= 1
                && self.retention.ip_truncate_days >= 1
                && self.retention.interval_minutes >= 1,
            "prazos de retenção devem ser positivos"
        );
        ensure!(
            (1..=24).contains(&self.console.session_hours)
                && (1..=720).contains(&self.console.idle_minutes),
            "console.session_hours (1..=24) ou console.idle_minutes (1..=720) fora do intervalo"
        );
        ensure!(
            !self.oidc.allowed_algorithms.is_empty(),
            "oidc.allowed_algorithms não pode ser vazio"
        );
        // HMAC com segredo compartilhado permitiria forjar tokens com a chave pública do JWKS.
        if self
            .oidc
            .allowed_algorithms
            .iter()
            .any(|alg| matches!(alg, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512))
        {
            bail!("oidc.allowed_algorithms não aceita algoritmos HMAC");
        }
        if let Some(metrics) = &self.metrics {
            ensure!(
                metrics.listen.ip().is_loopback(),
                "metrics.listen deve escutar somente em loopback"
            );
        }
        if let Some(channel) = &self.channel {
            ensure!(
                !channel.trusted_keys.is_empty(),
                "channel.trusted_keys não pode ser vazio: o CP não distribui arquivo que não consiga conferir"
            );
            let mut keys = everydesk_core::matrix::TrustedKeys::new();
            for key in &channel.trusted_keys {
                keys.add_base64(key)
                    .with_context(|| "channel.trusted_keys contém chave minisign inválida")?;
            }
        }
        Ok(())
    }

    pub fn redirect_uri(&self) -> String {
        format!("{}/console/callback", self.public_url.trim_end_matches('/'))
    }

    pub fn issuer(&self) -> &str {
        self.public_url.trim_end_matches('/')
    }
}

/// Exige HTTPS; HTTP só em loopback, para desenvolvimento e testes.
fn check_url(field: &str, value: &str) -> anyhow::Result<()> {
    let url = Url::parse(value).with_context(|| format!("{field} não é uma URL válida"))?;
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    match url.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        _ => bail!("{field} deve usar https"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
listen = "127.0.0.1:8443"
public_url = "https://cp.example.com"
signing_key_path = "/etc/everydesk-cp/cp_ed25519.pem"
trusted_proxies = ["127.0.0.1/32"]

database_url = "postgres://everydesk_app@localhost/everydesk"

[oidc]
issuer = "https://idp.example.com/realms/everydesk"
audience = "everydesk-cp"
client_id = "everydesk-console"
roles_claim = "realm_access.roles"

[oidc.role_mapping]
admin = ["everydesk-admin"]
operator = ["everydesk-operator"]
"#;

    #[test]
    fn sample_config_parses_with_spec_defaults() {
        let config: Config = toml::from_str(SAMPLE).unwrap();
        config.validate().unwrap();
        assert_eq!(config.retention.ip_truncate_days, 90);
        assert_eq!(config.retention.events_days, 180);
        assert_eq!(config.policy_validity_minutes, 15);
        assert_eq!(
            config.redirect_uri(),
            "https://cp.example.com/console/callback"
        );
        assert!(config.oidc.mfa_required_roles.contains(&Role::Admin));
    }

    #[test]
    fn debug_never_prints_database_url() {
        let config: Config = toml::from_str(SAMPLE).unwrap();
        let text = format!("{config:?}");
        assert!(!text.contains("everydesk_app@localhost"));
    }

    #[test]
    fn rejects_hmac_and_plain_http() {
        let mut config: Config = toml::from_str(SAMPLE).unwrap();
        config.oidc.allowed_algorithms = vec![Algorithm::HS256];
        assert!(config.validate().is_err());
        let mut config: Config = toml::from_str(SAMPLE).unwrap();
        config.public_url = "http://cp.example.com".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn parse_errors_do_not_echo_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cp.toml");
        std::fs::write(
            &path,
            format!("{SAMPLE}\ndatabase_url = \"postgres://u:segredo-123@db/x\" sobra\n"),
        )
        .unwrap();
        let err = format!("{:#}", Config::load(&path).unwrap_err());
        assert!(!err.contains("segredo-123"), "{err}");
        assert!(err.contains("linha"), "{err}");
    }

    #[test]
    fn example_config_is_valid() {
        let config: Config = toml::from_str(include_str!("../cp.example.toml")).unwrap();
        config.validate().unwrap();
        assert!(config.tls.is_some());
        assert_eq!(config.oidc.roles_claim, "realm_access.roles");
    }

    #[test]
    fn channel_requires_valid_trusted_keys() {
        let mut config: Config = toml::from_str(SAMPLE).unwrap();
        let channel = |keys: Vec<String>| ChannelConfig {
            dir: "/var/lib/everydesk-cp/channel".into(),
            trusted_keys: keys,
        };
        config.channel = Some(channel(vec![]));
        assert!(
            config.validate().is_err(),
            "sem chave não há o que conferir"
        );
        config.channel = Some(channel(vec!["não é chave".into()]));
        assert!(config.validate().is_err());
        let keypair = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        config.channel = Some(channel(vec![keypair.pk.to_base64()]));
        config.validate().unwrap();
    }

    #[test]
    fn metrics_must_be_loopback() {
        let mut config: Config = toml::from_str(SAMPLE).unwrap();
        config.metrics = Some(MetricsConfig {
            listen: "0.0.0.0:9464".parse().unwrap(),
        });
        assert!(config.validate().is_err());
    }
}
