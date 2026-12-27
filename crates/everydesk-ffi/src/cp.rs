//! Control Plane na UI: registro do dispositivo, login por device code, hosts
//! liberados, autorização com certificado pré-fixado e estado de privacidade da sessão.
//!
//! As chamadas HTTP rodam no runtime da FFI com `block_on`, a partir do isolate de comandos do Dart
//! (nunca de uma thread do runtime). O login espera a confirmação em segundo plano e avisa por evento.

use std::sync::Arc;

use everydesk_client_core::cp::{self, CpClient, CpError};
use everydesk_core::cert::normalize_fingerprint;
use everydesk_core::{ReasonCode, SessionMode};
use serde::Serialize;
use uuid::Uuid;

use crate::api::{FfiError, FfiEvent};
use crate::broker::lock;
use crate::state::FfiCore;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CpStatusInfo {
    pub enrolled: bool,
    /// Decide entre "Entrar" e "Sair" na UI; a validade do login só o IdP confirma.
    pub logged_in: bool,
    pub base_url: Option<String>,
    pub device_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CpLoginInfo {
    pub user_code: String,
    pub verification_uri: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CpConnectInfo {
    pub profile_id: String,
    pub session_id: String,
    pub mode: String,
    pub expires_at: String,
    pub host_notified: bool,
    /// `SessionControls` do acesso: escopos (sem `control`, somente visualização), fim do acesso e
    /// inatividade da política do host.
    pub controls: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CpSessionInfo {
    pub id: String,
    pub privacy_state: Option<String>,
    pub result: String,
    pub ended_at: Option<String>,
    pub deny_reason_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CpShareInfo {
    pub request_id: String,
    pub status: String,
    pub host_notified: bool,
}

/// Categoria estável por variante; o texto do `CpError` não carrega token nem URL com query.
pub(crate) fn map_error(error: CpError) -> FfiError {
    let message = error.to_string();
    match error {
        CpError::MissingPin => {
            // No fluxo corporativo a fixação vem do CP; sem ela a conexão é recusada (ED-CLI-003).
            let mut e = FfiError::coded(ReasonCode::PinForbidden);
            e.kind = Some("missing_pin".to_owned());
            e
        }
        CpError::InsecureUrl(_) => FfiError::kind("insecure_url", message),
        CpError::NotEnrolled => FfiError::kind("not_enrolled", message),
        CpError::LoginRequired => FfiError::kind("login_required", message),
        CpError::LoginExpired => FfiError::kind("login_expired", message),
        CpError::LoginDenied => FfiError::kind("login_denied", message),
        CpError::NoNativeClient => FfiError::kind("no_native_client", message),
        CpError::Refused { .. } => FfiError::kind("refused", message),
        CpError::Http(_) => FfiError::kind("network", message),
        CpError::Vault(_) => {
            let mut e = FfiError::coded(ReasonCode::VaultUnavailable);
            e.kind = Some("vault".to_owned());
            e
        }
        CpError::Store(_) | CpError::Protocol(_) => FfiError::kind("protocol", message),
    }
}

fn parse_uuid(value: &str, what: &str) -> Result<Uuid, FfiError> {
    Uuid::parse_str(value.trim()).map_err(|_| FfiError::invalid(format!("{what} inválido")))
}

impl FfiCore {
    fn cp_client(&self) -> Result<Arc<CpClient>, FfiError> {
        lock(&self.cp)
            .clone()
            .ok_or_else(|| map_error(CpError::NotEnrolled))
    }

    pub fn cp_status(&self) -> CpStatusInfo {
        match lock(&self.cp).as_ref() {
            Some(client) => CpStatusInfo {
                enrolled: true,
                logged_in: client.has_login(),
                base_url: Some(client.base_url().to_owned()),
                device_id: Some(client.device_id().to_string()),
            },
            None => CpStatusInfo {
                enrolled: false,
                logged_in: false,
                base_url: None,
                device_id: None,
            },
        }
    }

    pub fn cp_enroll(
        &self,
        url: &str,
        token: &str,
        device_name: Option<&str>,
    ) -> Result<CpStatusInfo, FfiError> {
        let name = device_name.map(str::trim).filter(|n| !n.is_empty());
        let client = self
            .runtime
            .block_on(CpClient::enroll(
                self.repo.root(),
                Arc::clone(&self.vault),
                url,
                token,
                name,
            ))
            .map_err(map_error)?;
        *lock(&self.cp) = Some(Arc::new(client));
        Ok(self.cp_status())
    }

    pub fn cp_start_login(&self) -> Result<CpLoginInfo, FfiError> {
        let client = self.cp_client()?;
        let login = self
            .runtime
            .block_on(client.start_login())
            .map_err(map_error)?;
        let info = CpLoginInfo {
            user_code: login.user_code.clone(),
            verification_uri: login.verification_uri.clone(),
        };
        let queue = Arc::clone(&self.queue);
        let task = self.runtime.spawn(async move {
            let event = match client.finish_login(&login).await {
                Ok(()) => FfiEvent::CpLoginFinished {
                    ok: true,
                    kind: None,
                    message: None,
                },
                Err(e) => {
                    let e = map_error(e);
                    FfiEvent::CpLoginFinished {
                        ok: false,
                        kind: e.kind,
                        message: Some(e.message),
                    }
                }
            };
            queue.push(event);
        });
        // Um login por vez: começar outro descarta a espera do anterior.
        if let Some(previous) = lock(&self.cp_login).replace(task.abort_handle()) {
            previous.abort();
        }
        Ok(info)
    }

    pub fn cp_cancel_login(&self) {
        if let Some(task) = lock(&self.cp_login).take() {
            task.abort();
        }
    }

    pub fn cp_logout(&self) -> Result<(), FfiError> {
        self.cp_cancel_login();
        let client = self.cp_client()?;
        self.runtime.block_on(client.logout()).map_err(map_error)
    }

    pub fn cp_hosts_json(&self) -> Result<String, FfiError> {
        let client = self.cp_client()?;
        let hosts = self.runtime.block_on(client.hosts()).map_err(map_error)?;
        serde_json::to_string(&hosts).map_err(|e| FfiError::internal(e.to_string()))
    }

    pub fn cp_connect(
        &self,
        host_id: &str,
        endpoint_id: &str,
        name: &str,
        mode: Option<SessionMode>,
    ) -> Result<CpConnectInfo, FfiError> {
        let client = self.cp_client()?;
        let host = parse_uuid(host_id, "host")?;
        let endpoint = parse_uuid(endpoint_id, "endpoint")?;
        let auth = self
            .runtime
            .block_on(client.authorize(host, endpoint, mode))
            .map_err(map_error)?;
        let (mut profile, gateway_pin) = cp::profile_from(&auth, name).map_err(map_error)?;
        // Reaproveita o perfil do mesmo destino para não acumular cópias a cada acesso e manter a
        // conta que a pessoa já informou. O destino é o par do CP, não nome, endereço e porta
        // anunciados pelo host: outro host que repetisse esses valores levaria a conta lembrada.
        if let Some(existing) = self.repo.cp_profile(host, endpoint)? {
            profile.id = existing.id;
            profile.host_account = existing.host_account;
        }
        self.repo.save(&profile)?;
        self.repo.set_cp_profile(host, endpoint, profile.id)?;
        if let Some(pin) = gateway_pin {
            self.repo
                .set_gateway_pin(profile.id, &normalize_fingerprint(&pin))?;
        }
        let controls = auth.controls();
        Ok(CpConnectInfo {
            profile_id: profile.id.to_string(),
            session_id: auth.session_id.to_string(),
            mode: auth.mode.as_str().to_owned(),
            expires_at: auth.expires_at.clone(),
            host_notified: auth.host_notified,
            controls: serde_json::to_value(controls)
                .map_err(|e| FfiError::internal(e.to_string()))?,
        })
    }

    pub fn cp_session(&self, session_id: &str) -> Result<CpSessionInfo, FfiError> {
        let client = self.cp_client()?;
        let id = parse_uuid(session_id, "sessão")?;
        let view = self
            .runtime
            .block_on(client.session(id))
            .map_err(map_error)?;
        Ok(CpSessionInfo {
            id: view.id.to_string(),
            privacy_state: view.privacy_state,
            result: view.result,
            ended_at: view.ended_at,
            deny_reason_code: view.deny_reason_code,
        })
    }

    pub fn cp_share(
        &self,
        session_id: &str,
        scope: &str,
        minutes: u32,
    ) -> Result<CpShareInfo, FfiError> {
        if !matches!(scope, "view_only" | "control") {
            return Err(FfiError::invalid("escopo deve ser view_only ou control"));
        }
        if !(1..=480).contains(&minutes) {
            return Err(FfiError::invalid("duração entre 1 e 480 minutos"));
        }
        let client = self.cp_client()?;
        let id = parse_uuid(session_id, "sessão")?;
        let response = self
            .runtime
            .block_on(client.share(id, scope, minutes))
            .map_err(map_error)?;
        Ok(CpShareInfo {
            request_id: response.request_id.to_string(),
            status: response.status,
            host_notified: response.host_notified,
        })
    }

    pub fn cp_stop_share(&self, session_id: &str) -> Result<(), FfiError> {
        let client = self.cp_client()?;
        let id = parse_uuid(session_id, "sessão")?;
        self.runtime
            .block_on(client.stop_share(id))
            .map_err(map_error)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use everydesk_client_core::{CredentialVault as _, MemoryVault, VaultKey};
    use everydesk_core::Identity;
    use everydesk_core::cert::CertPolicy;
    use everydesk_rdp::fake::{FakeEngine, FakeScript};
    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn errors_keep_stable_kinds_and_codes() {
        let pin = map_error(CpError::MissingPin);
        assert_eq!(pin.code.as_deref(), Some("ED-CLI-003"));
        assert_eq!(pin.kind.as_deref(), Some("missing_pin"));
        assert_eq!(
            map_error(CpError::LoginRequired).kind.as_deref(),
            Some("login_required")
        );
        let refused = map_error(CpError::Refused {
            status: 403,
            code: "forbidden".into(),
        });
        assert_eq!(refused.kind.as_deref(), Some("refused"));
        assert!(refused.message.contains("forbidden"));
        assert_eq!(
            map_error(CpError::Vault("x".into())).code.as_deref(),
            Some("ED-VLT-001")
        );
    }

    /// CP mínimo em loopback: renova o login e autoriza com o corpo do host pedido.
    fn fake_cp(replies: Vec<(Uuid, Value)>) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                let mut length = 0;
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header == "\r\n" {
                        break;
                    }
                    if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:")
                    {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let reply = if request.starts_with("POST /idp/token ") {
                    json!({ "access_token": "at", "expires_in": 300 })
                } else {
                    let asked: Value = serde_json::from_slice(&body).unwrap();
                    let (_, reply) = replies
                        .iter()
                        .find(|(host, _)| asked["host_device_id"] == host.to_string())
                        .unwrap();
                    reply.clone()
                };
                let text = reply.to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                     connection: close\r\n\r\n{text}",
                    text.len()
                )
                .unwrap();
            }
        });
        base
    }

    fn authorization(pin: &str) -> Value {
        json!({
            "session_id": Uuid::new_v4(), "connection_token": "t",
            "expires_at": "2026-12-07T12:00:00Z", "mode": "PRIVATE_EXISTING",
            "scopes": ["view", "control"], "host_notified": true, "gateway": null,
            "endpoint": { "address": "fedora", "port": 3389, "cert_sha256": pin }
        })
    }

    #[test]
    fn cp_profile_follows_the_cp_pair_not_what_the_host_announces() {
        let (host_a, endpoint_a) = (Uuid::new_v4(), Uuid::new_v4());
        let (host_b, endpoint_b) = (Uuid::new_v4(), Uuid::new_v4());
        let pin_a = "aa".repeat(32);
        // B anuncia o mesmo nome, endereço e porta de A, com o próprio certificado.
        let base = fake_cp(vec![
            (host_a, authorization(&pin_a)),
            (host_b, authorization(&"bb".repeat(32))),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let device = Uuid::new_v4();
        std::fs::write(
            CpClient::store_path(dir.path()),
            json!({ "url": base, "device_id": device }).to_string(),
        )
        .unwrap();
        let vault = Arc::new(MemoryVault::new());
        vault
            .store(VaultKey::cp_device(device), &STANDARD.encode([7u8; 32]))
            .unwrap();
        let login = json!({ "refresh_token": "rt", "token_endpoint": format!("{base}/idp/token"),
            "client_id": "everydesk-app" });
        vault
            .store(VaultKey::cp_token(device), &login.to_string())
            .unwrap();
        let core = FfiCore::open(
            Some(dir.path().to_owned()),
            Arc::new(FakeEngine::new(FakeScript::default())),
            vault,
        )
        .unwrap();
        let connect = |host: Uuid, endpoint: Uuid| {
            let info = core
                .cp_connect(
                    &host.to_string(),
                    &endpoint.to_string(),
                    "fedora · privado",
                    None,
                )
                .unwrap();
            Uuid::parse_str(&info.profile_id).unwrap()
        };

        let a = connect(host_a, endpoint_a);
        let mut profile = core.repo.get(a).unwrap();
        profile.host_account = Some(Identity::parse("CORP\\vitima").unwrap());
        core.repo.save(&profile).unwrap();

        let b = connect(host_b, endpoint_b);
        assert_ne!(a, b, "B não pode herdar o perfil (e a conta lembrada) de A");
        assert_eq!(core.repo.get(b).unwrap().host_account, None);
        assert_eq!(
            core.repo.get(a).unwrap().cert_policy,
            CertPolicy::Pinned { sha256: pin_a }
        );

        assert_eq!(connect(host_a, endpoint_a), a);
        assert_eq!(core.repo.get(a).unwrap().host_account, profile.host_account);

        core.delete_profile(&a.to_string()).unwrap();
        assert_ne!(connect(host_a, endpoint_a), a);
    }
}
