//! Administração do Keycloak pela linha de comando da imagem do CP (`create-user` e
//! `configure-keycloak`). A senha é digitada no terminal, sem eco, e vai direto para a API do
//! Keycloak: nenhuma senha de primeiro acesso fica em arquivo.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use reqwest::{Client, Method, Response, StatusCode, Url};
use serde::Deserialize;
use serde_json::{Value, json};

/// Validade do método no `amr`: sem ela o OTP só entra no token emitido no mesmo segundo do login, e o
/// app pede o token no intervalo seguinte do device code; 10 h é a sessão máxima padrão do Keycloak.
const AMR_MAX_AGE_SECS: &str = "36000";
const AMR_REFERENCES: [(&str, &str); 2] = [
    ("auth-username-password-form", "pwd"),
    ("auth-otp-form", "otp"),
];
/// Grupo do realm do kit, usado em concessões por grupo.
pub const DEFAULT_GROUP: &str = "everydesk-usuarios";

/// O que os comandos leem do cp.toml: emissor, URL pública e mapa de papéis, nada secreto.
#[derive(Debug)]
pub struct CliConfig {
    pub public_url: Url,
    pub issuer: Url,
    role_mapping: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
struct RawConfig {
    public_url: String,
    oidc: RawOidc,
}

#[derive(Deserialize)]
struct RawOidc {
    issuer: String,
    #[serde(default)]
    role_mapping: BTreeMap<String, Vec<String>>,
}

impl CliConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("não foi possível ler {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("{} inválido", path.display()))
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let raw: RawConfig = toml::from_str(text)?;
        Ok(Self {
            public_url: Url::parse(&raw.public_url).context("public_url")?,
            issuer: Url::parse(&raw.oidc.issuer).context("oidc.issuer")?,
            role_mapping: raw.oidc.role_mapping,
        })
    }

    /// Papel do realm que o CP traduz para o papel do EveryDesk: o primeiro da lista do cp.toml.
    pub fn realm_role(&self, role: EveryDeskRole) -> Option<String> {
        let key = match role {
            EveryDeskRole::Admin => "admin",
            EveryDeskRole::Operator => "operator",
            EveryDeskRole::None => return None,
        };
        Some(
            self.role_mapping
                .get(key)
                .and_then(|roles| roles.first())
                .cloned()
                .unwrap_or_else(|| format!("everydesk-{key}")),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum EveryDeskRole {
    /// Console completo.
    Admin,
    /// Console de operação.
    #[value(alias = "operador")]
    Operator,
    /// Só conecta pelo app.
    #[value(alias = "nenhum")]
    None,
}

/// Onde o Keycloak e o realm estão, deduzido do emissor configurado no CP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeycloakTarget {
    base: Url,
    pub realm: String,
}

impl KeycloakTarget {
    pub fn from_issuer(issuer: &Url) -> anyhow::Result<Self> {
        let segments: Vec<&str> = issuer
            .path_segments()
            .map(Iterator::collect)
            .unwrap_or_default();
        let position = segments.iter().position(|s| *s == "realms");
        let realm = position
            .and_then(|p| segments.get(p + 1))
            .filter(|r| !r.is_empty());
        let (Some(position), Some(realm)) = (position, realm) else {
            bail!(
                "o emissor {issuer} não é de um Keycloak (esperado …/realms/<realm>): crie os \
                 usuários no IdP configurado"
            );
        };
        let mut base = issuer.clone();
        base.set_query(None);
        base.set_fragment(None);
        base.path_segments_mut()
            .map_err(|()| anyhow!("emissor sem caminho: {issuer}"))?
            .clear()
            .extend(&segments[..position]);
        Ok(Self {
            base,
            realm: (*realm).to_owned(),
        })
    }

    pub fn base(&self) -> &Url {
        &self.base
    }

    fn endpoint(&self, segments: &[&str]) -> anyhow::Result<Url> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|()| anyhow!("URL do Keycloak sem caminho"))?
            .pop_if_empty()
            .extend(segments);
        Ok(url)
    }
}

/// Usuário a criar. Senha fica fora: é passada à parte e nunca guardada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewUser {
    pub realm: String,
    pub username: String,
    pub email: String,
    pub first_name: String,
    pub last_name: String,
    pub realm_role: Option<String>,
    pub group: Option<String>,
    pub require_otp: bool,
    pub temporary_password: bool,
}

/// Resultado para a mensagem final.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Created {
    pub group_added: bool,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

/// Sessão administrativa no Keycloak com o cliente de serviço do realm master.
pub struct KeycloakAdmin {
    http: Client,
    target: KeycloakTarget,
    token: String,
}

impl std::fmt::Debug for KeycloakAdmin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeycloakAdmin")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl KeycloakAdmin {
    /// A primeira subida do Keycloak importa o realm e leva até minutos: espera até `wait`, mas falha
    /// na hora quando o problema não se resolve esperando (credencial recusada, certificado).
    pub async fn connect(
        http: Client,
        target: KeycloakTarget,
        client_id: &str,
        secret: &str,
        wait: Duration,
    ) -> anyhow::Result<Self> {
        let url = target.endpoint(&["realms", "master", "protocol", "openid-connect", "token"])?;
        let deadline = Instant::now() + wait;
        let mut announced = false;
        loop {
            let attempt = http
                .post(url.clone())
                .form(&[
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id),
                    ("client_secret", secret),
                ])
                .send()
                .await;
            let last = match attempt {
                Ok(response) if response.status().is_success() => {
                    let token: TokenResponse = response
                        .json()
                        .await
                        .context("resposta de token do Keycloak inválida")?;
                    return Ok(Self {
                        http,
                        target,
                        token: token.access_token,
                    });
                }
                Ok(response)
                    if matches!(
                        response.status(),
                        StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED
                    ) =>
                {
                    let message = error_message(response).await;
                    bail!(
                        "o Keycloak recusou o cliente de serviço {client_id} ({message}); confira o \
                         segredo montado no contêiner"
                    );
                }
                Ok(response) => format!("HTTP {}", response.status()),
                Err(err) if tls_failure(&err) => bail!(
                    "certificado do Keycloak não confiável em {}: monte a CA em /etc/everydesk-cp/trust \
                     ({err:#})",
                    target.base
                ),
                Err(err) => format!("{err:#}"),
            };
            if Instant::now() >= deadline {
                bail!("o Keycloak não respondeu em {} s ({last})", wait.as_secs());
            }
            if !announced {
                eprintln!("aguardando o Keycloak em {}…", target.base);
                announced = true;
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }

    pub fn target(&self) -> &KeycloakTarget {
        &self.target
    }

    async fn send(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(&str, &str)],
        body: Option<&Value>,
    ) -> anyhow::Result<Response> {
        let mut url = self.target.endpoint(segments)?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let mut request = self.http.request(method, url).bearer_auth(&self.token);
        if let Some(body) = body {
            request = request.json(body);
        }
        request
            .send()
            .await
            .context("falha ao falar com o Keycloak")
    }

    async fn expect_success(response: Response, action: &str) -> anyhow::Result<Response> {
        if response.status().is_success() {
            return Ok(response);
        }
        let status = response.status();
        bail!(
            "{action}: {} (HTTP {status})",
            error_message(response).await
        )
    }

    async fn get_json(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
        action: &str,
    ) -> anyhow::Result<Value> {
        let response = self.send(Method::GET, segments, query, None).await?;
        Self::expect_success(response, action)
            .await?
            .json()
            .await
            .with_context(|| format!("{action}: resposta inválida"))
    }

    async fn write(
        &self,
        method: Method,
        segments: &[&str],
        body: &Value,
        action: &str,
    ) -> anyhow::Result<Response> {
        let response = self.send(method, segments, &[], Some(body)).await?;
        Self::expect_success(response, action).await
    }

    /// Marca usuário/senha como `pwd` e o OTP como `otp` no `amr` do fluxo de navegador, que também
    /// atende o device code dos apps; sem isso o CP não reconhece o MFA. Devolve se mudou algo.
    pub async fn configure_mfa_references(&self) -> anyhow::Result<bool> {
        let realm = self.target.realm.as_str();
        let executions = self
            .get_json(
                &[
                    "admin",
                    "realms",
                    realm,
                    "authentication",
                    "flows",
                    "browser",
                    "executions",
                ],
                &[],
                "leitura do fluxo browser",
            )
            .await?;
        let executions = executions
            .as_array()
            .context("fluxo browser: lista de etapas inválida")?;
        let mut changed = false;
        for (provider, reference) in AMR_REFERENCES {
            let matching: Vec<&Value> = executions
                .iter()
                .filter(|e| e["providerId"] == provider)
                .collect();
            if matching.is_empty() {
                bail!("etapa {provider} ausente no fluxo browser do realm {realm}");
            }
            let wanted = BTreeMap::from([
                ("default.reference.value", reference),
                ("default.reference.maxAge", AMR_MAX_AGE_SECS),
            ]);
            for execution in matching {
                if let Some(config_id) = execution["authenticationConfig"].as_str() {
                    let segments = [
                        "admin",
                        "realms",
                        realm,
                        "authentication",
                        "config",
                        config_id,
                    ];
                    let mut current = self
                        .get_json(&segments, &[], "leitura da configuração da etapa")
                        .await?;
                    if wanted.iter().all(|(k, v)| current["config"][*k] == *v) {
                        continue;
                    }
                    if !current["config"].is_object() {
                        current["config"] = json!({});
                    }
                    for (k, v) in &wanted {
                        current["config"][*k] = json!(v);
                    }
                    self.write(
                        Method::PUT,
                        &segments,
                        &current,
                        "gravação da referência do amr",
                    )
                    .await?;
                } else {
                    let id = execution["id"].as_str().context("etapa sem id")?;
                    let body =
                        json!({ "alias": format!("everydesk-amr-{reference}"), "config": wanted });
                    self.write(
                        Method::POST,
                        &[
                            "admin",
                            "realms",
                            realm,
                            "authentication",
                            "executions",
                            id,
                            "config",
                        ],
                        &body,
                        "gravação da referência do amr",
                    )
                    .await?;
                }
                changed = true;
            }
        }
        Ok(changed)
    }

    /// Qual identificador já está em uso no realm, para avisar antes de pedir a senha.
    pub async fn taken(&self, realm: &str, field: &str, value: &str) -> anyhow::Result<bool> {
        let found = self
            .get_json(
                &["admin", "realms", realm, "users"],
                &[
                    (field, value),
                    ("exact", "true"),
                    ("briefRepresentation", "true"),
                ],
                "busca de usuário",
            )
            .await?;
        Ok(found.as_array().is_some_and(|users| !users.is_empty()))
    }

    /// Cria o usuário e só então grava a senha: se a política do realm recusar a senha (ou qualquer
    /// passo seguinte falhar), o usuário recém-criado é apagado para não sobrar conta pela metade.
    pub async fn create_user(&self, user: &NewUser, password: &str) -> anyhow::Result<Created> {
        let realm = user.realm.as_str();
        let required_actions: Vec<&str> = if user.require_otp {
            vec!["CONFIGURE_TOTP"]
        } else {
            Vec::new()
        };
        let representation = json!({
            "username": user.username,
            "email": user.email,
            "firstName": user.first_name,
            "lastName": user.last_name,
            "enabled": true,
            "emailVerified": true,
            "requiredActions": required_actions,
        });
        let response = self
            .send(
                Method::POST,
                &["admin", "realms", realm, "users"],
                &[],
                Some(&representation),
            )
            .await?;
        if response.status() == StatusCode::CONFLICT {
            bail!(
                "já existe um usuário com esse nome ou e-mail no realm {realm} ({})",
                error_message(response).await
            );
        }
        let response = Self::expect_success(response, "criação do usuário").await?;
        let id = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|location| location.rsplit('/').next())
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
            .context("o Keycloak não devolveu o id do usuário criado")?;
        match self.finish_user(&id, user, password).await {
            Ok(created) => Ok(created),
            Err(err) => {
                let _ = self
                    .send(
                        Method::DELETE,
                        &["admin", "realms", realm, "users", &id],
                        &[],
                        None,
                    )
                    .await;
                Err(err.context("usuário não criado"))
            }
        }
    }

    async fn finish_user(
        &self,
        id: &str,
        user: &NewUser,
        password: &str,
    ) -> anyhow::Result<Created> {
        let realm = user.realm.as_str();
        let credential = json!({
            "type": "password",
            "value": password,
            "temporary": user.temporary_password,
        });
        self.write(
            Method::PUT,
            &["admin", "realms", realm, "users", id, "reset-password"],
            &credential,
            "senha recusada pela política do realm",
        )
        .await?;
        if let Some(role) = &user.realm_role {
            let representation = self
                .get_json(
                    &["admin", "realms", realm, "roles", role],
                    &[],
                    &format!("papel {role} do realm {realm}"),
                )
                .await?;
            self.write(
                Method::POST,
                &[
                    "admin",
                    "realms",
                    realm,
                    "users",
                    id,
                    "role-mappings",
                    "realm",
                ],
                &json!([representation]),
                "atribuição do papel",
            )
            .await?;
        }
        let mut group_added = false;
        if let Some(group) = &user.group {
            let groups = self
                .get_json(
                    &["admin", "realms", realm, "groups"],
                    &[
                        ("search", group),
                        ("exact", "true"),
                        ("briefRepresentation", "true"),
                    ],
                    "busca do grupo",
                )
                .await?;
            let group_id = groups.as_array().and_then(|list| {
                list.iter()
                    .find(|g| g["name"] == group.as_str())
                    .and_then(|g| g["id"].as_str())
            });
            if let Some(group_id) = group_id {
                self.write(
                    Method::PUT,
                    &["admin", "realms", realm, "users", id, "groups", group_id],
                    &json!({}),
                    "inclusão no grupo",
                )
                .await?;
                group_added = true;
            }
        }
        Ok(Created { group_added })
    }
}

async fn error_message(response: Response) -> String {
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|v| {
            ["errorMessage", "error_description", "error"]
                .iter()
                .find_map(|k| v.get(*k).and_then(Value::as_str).map(str::to_owned))
        })
        .unwrap_or_else(|| format!("HTTP {status}"))
}

/// Erro de TLS em algum ponto da cadeia: esperar não resolve, então o comando falha na hora.
fn tls_failure(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(err);
    while let Some(e) = current {
        if e.is::<rustls::Error>() {
            return true;
        }
        if let Some(io) = e.downcast_ref::<std::io::Error>()
            && io
                .get_ref()
                .is_some_and(|inner| inner.is::<rustls::Error>())
        {
            return true;
        }
        current = e.source();
    }
    false
}

/// Pergunta no terminal o que não veio por argumento, repetindo enquanto a resposta for inválida.
#[derive(Debug)]
pub struct Prompter<R, W> {
    input: R,
    output: W,
}

impl<R: BufRead, W: Write> Prompter<R, W> {
    pub fn new(input: R, output: W) -> Self {
        Self { input, output }
    }

    pub fn ask(
        &mut self,
        label: &str,
        default: Option<&str>,
        validate: impl Fn(&str) -> Result<String, String>,
    ) -> anyhow::Result<String> {
        loop {
            match default {
                Some(d) => write!(self.output, "{label} [{d}]: ")?,
                None => write!(self.output, "{label}: ")?,
            }
            self.output.flush()?;
            let mut line = String::new();
            if self.input.read_line(&mut line)? == 0 {
                bail!("entrada encerrada antes de responder \"{label}\"");
            }
            let answer = match (line.trim(), default) {
                ("", Some(d)) => d,
                (answer, _) => answer,
            };
            match validate(answer) {
                Ok(value) => return Ok(value),
                Err(message) => writeln!(self.output, "  {message}")?,
            }
        }
    }

    /// Uma linha crua, sem pergunta (senha por --password-stdin); só o fim de linha sai.
    pub fn read_line(&mut self) -> anyhow::Result<String> {
        let mut line = String::new();
        if self.input.read_line(&mut line)? == 0 {
            bail!("entrada encerrada antes da senha");
        }
        Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    }
}

pub fn validate_username(value: &str) -> Result<String, String> {
    let value = value.trim().to_lowercase();
    let mut chars = value.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let rest_ok =
        chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'));
    if first_ok && rest_ok && (3..=64).contains(&value.len()) {
        Ok(value)
    } else {
        Err("use de 3 a 64 caracteres: letras minúsculas, números, ponto, _ ou -, começando por letra ou número".into())
    }
}

pub fn validate_email(value: &str) -> Result<String, String> {
    let value = value.trim();
    let valid = value.len() <= 254
        && !value.chars().any(char::is_whitespace)
        && value.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && !domain.contains('@')
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        });
    if valid {
        Ok(value.to_owned())
    } else {
        Err("e-mail inválido".into())
    }
}

pub fn validate_name(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > 100 || value.chars().any(char::is_control) {
        Err("informe de 1 a 100 caracteres".into())
    } else {
        Ok(value.to_owned())
    }
}

pub fn validate_role(value: &str) -> Result<EveryDeskRole, String> {
    use clap::ValueEnum;
    EveryDeskRole::from_str(value.trim(), true)
        .map_err(|_| "responda admin, operator ou none".to_owned())
}

/// Segredo do cliente de serviço; um volume de Secret do Kubernetes chega legível pelo grupo do pod,
/// por isso aqui não se exige 0600 como na chave de assinatura.
pub fn read_secret(path: &Path) -> anyhow::Result<String> {
    let secret = std::fs::read_to_string(path).with_context(|| {
        format!(
            "não foi possível ler {}: este comando roda no contêiner `cli` do kit, que recebe o segredo",
            path.display()
        )
    })?;
    let secret = secret.trim().to_owned();
    if secret.is_empty() {
        bail!("{} está vazio", path.display());
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn issuer_gives_keycloak_base_and_realm() {
        let target =
            KeycloakTarget::from_issuer(&url("https://cp.lab:8444/realms/everydesk")).unwrap();
        assert_eq!(target.realm, "everydesk");
        assert_eq!(
            target
                .endpoint(&["realms", "master", "protocol", "openid-connect", "token"])
                .unwrap()
                .as_str(),
            "https://cp.lab:8444/realms/master/protocol/openid-connect/token"
        );
        let legacy =
            KeycloakTarget::from_issuer(&url("https://sso.empresa.com/auth/realms/ed/")).unwrap();
        assert_eq!(legacy.realm, "ed");
        assert_eq!(
            legacy
                .endpoint(&["admin", "realms", "ed", "users"])
                .unwrap()
                .as_str(),
            "https://sso.empresa.com/auth/admin/realms/ed/users"
        );
    }

    #[test]
    fn non_keycloak_issuer_is_refused() {
        let err =
            KeycloakTarget::from_issuer(&url("https://login.microsoftonline.com/tenant/v2.0"))
                .unwrap_err()
                .to_string();
        assert!(err.contains("não é de um Keycloak"), "{err}");
        assert!(KeycloakTarget::from_issuer(&url("https://sso.lab/realms/")).is_err());
    }

    #[test]
    fn endpoint_encodes_segments() {
        let target = KeycloakTarget::from_issuer(&url("https://sso.lab/realms/everydesk")).unwrap();
        let encoded = target
            .endpoint(&["admin", "realms", "everydesk", "roles", "a b/c"])
            .unwrap();
        assert_eq!(encoded.path(), "/admin/realms/everydesk/roles/a%20b%2Fc");
    }

    #[test]
    fn usernames_follow_the_kit_rule() {
        assert_eq!(validate_username(" Ana.Souza ").unwrap(), "ana.souza");
        assert!(validate_username("ab").is_err());
        assert!(validate_username("-ana").is_err());
        assert!(validate_username("ana souza").is_err());
        assert!(validate_username(&"a".repeat(65)).is_err());
    }

    #[test]
    fn emails_and_names_are_checked() {
        assert_eq!(
            validate_email(" ana@empresa.com.br ").unwrap(),
            "ana@empresa.com.br"
        );
        for bad in [
            "ana",
            "ana@",
            "@empresa.com",
            "ana@empresa",
            "ana @empresa.com",
            "a@b@c.com",
            "ana@.com",
        ] {
            assert!(validate_email(bad).is_err(), "{bad}");
        }
        assert_eq!(validate_name(" Ana ").unwrap(), "Ana");
        assert!(validate_name("").is_err());
        assert!(validate_name("a\u{7}b").is_err());
    }

    #[test]
    fn roles_accept_portuguese_aliases() {
        assert_eq!(validate_role("ADMIN").unwrap(), EveryDeskRole::Admin);
        assert_eq!(validate_role("operador").unwrap(), EveryDeskRole::Operator);
        assert_eq!(validate_role("nenhum").unwrap(), EveryDeskRole::None);
        assert!(validate_role("root").is_err());
    }

    #[test]
    fn prompter_uses_default_and_repeats_invalid_answers() {
        let mut output = Vec::new();
        let mut prompter = Prompter::new(Cursor::new("x\nana.souza\n\n"), &mut output);
        assert_eq!(
            prompter.ask("Usuário", None, validate_username).unwrap(),
            "ana.souza"
        );
        assert_eq!(
            prompter
                .ask("Papel", Some("admin"), |v| Ok(v.to_owned()))
                .unwrap(),
            "admin"
        );
        let err = prompter
            .ask("E-mail", None, validate_email)
            .unwrap_err()
            .to_string();
        assert!(err.contains("entrada encerrada"), "{err}");
        let shown = String::from_utf8(output).unwrap();
        assert!(
            shown.contains("Usuário: ") && shown.contains("Papel [admin]: "),
            "{shown}"
        );
        assert!(shown.contains("use de 3 a 64 caracteres"), "{shown}");
    }

    #[test]
    fn kit_config_maps_roles() {
        let text = include_str!("../../../packaging/oci/kit/cp.toml.in")
            .replace("@CP_URL@", "https://cp.lab:8443")
            .replace("@ISSUER@", "https://cp.lab:8444/realms/everydesk");
        let config = CliConfig::parse(&text).unwrap();
        assert_eq!(
            config.realm_role(EveryDeskRole::Admin).as_deref(),
            Some("everydesk-admin")
        );
        assert_eq!(
            config.realm_role(EveryDeskRole::Operator).as_deref(),
            Some("everydesk-operator")
        );
        assert_eq!(config.realm_role(EveryDeskRole::None), None);
        let bare = CliConfig::parse(
            "public_url = \"https://cp.lab\"\n[oidc]\nissuer = \"https://sso.lab/realms/x\"\n",
        )
        .unwrap();
        assert_eq!(
            bare.realm_role(EveryDeskRole::Admin).as_deref(),
            Some("everydesk-admin")
        );
    }

    #[test]
    fn secret_file_must_have_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        std::fs::write(&path, "  abc\n").unwrap();
        assert_eq!(read_secret(&path).unwrap(), "abc");
        std::fs::write(&path, "\n").unwrap();
        assert!(read_secret(&path).is_err());
        assert!(
            read_secret(&dir.path().join("ausente"))
                .unwrap_err()
                .to_string()
                .contains("contêiner `cli`")
        );
    }
}
