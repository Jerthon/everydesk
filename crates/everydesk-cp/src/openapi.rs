//! Contrato OpenAPI 3.1 gerado do código e versionado em `openapi/v1.json`.

use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

use crate::api;

#[derive(OpenApi)]
#[openapi(
    info(
        title = "EveryDesk Control Plane",
        version = "1",
        description = "API REST v1 do Control Plane self-hosted. Usuários usam bearer \
OIDC; dispositivos assinam cada requisição com Ed25519 nos cabeçalhos X-EveryDesk-Device, \
X-EveryDesk-Timestamp, X-EveryDesk-Nonce e X-EveryDesk-Signature, sobre \
\"EDv1\\n{METHOD}\\n{path_and_query}\\n{timestamp}\\n{nonce}\\n{sha256_hex(body)}\"."
    ),
    paths(
        api::devices::enroll,
        api::devices::capabilities,
        api::devices::endpoints,
        api::sessions::authorize,
        api::sessions::list,
        api::sessions::get_one,
        api::sessions::revoke,
        api::sessions::share,
        api::sessions::stop_share,
        api::policies::list,
        api::policies::get_one,
        api::policies::put,
        api::agents::policy,
        api::agents::stream,
        api::agents::heartbeat,
        api::agents::events,
        api::agents::session_ended,
        api::me::export,
        api::me::hosts,
        api::me::oidc_discovery,
        api::admin::create_enrollment_token,
        api::admin::revoke_device,
        api::admin::assign_policy,
        api::admin::create_grant,
        api::admin::revoke_grant,
        api::admin::anonymize_user,
        api::admin::disable_user_route,
        api::admin::enable_user_route,
        api::gateways::list,
        api::gateways::create,
        api::gateways::update,
        api::gateways::delete,
        api::gateways::assign,
        api::certificates::pin,
        api::public_key,
        crate::channel::index,
        crate::channel::file,
    ),
    modifiers(&SecuritySchemes),
    tags(
        (name = "devices", description = "Enrollment e inventário de dispositivos"),
        (name = "sessions", description = "Autorização, revogação e compartilhamento"),
        (name = "policies", description = "Políticas versionadas"),
        (name = "agents", description = "Canal do agente do host (requisições assinadas)"),
        (name = "admin", description = "Operações administrativas (MFA obrigatório)"),
        (name = "me", description = "Direitos do titular (LGPD)"),
        (name = "cp", description = "Metadados do Control Plane e canal de arquivos assinados"),
    )
)]
struct ApiDoc;

struct SecuritySchemes;

impl Modify for SecuritySchemes {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .description(Some("Access token OIDC validado contra o JWKS do emissor"))
                    .build(),
            ),
        );
        components.add_security_scheme(
            "device_signature",
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
                "X-EveryDesk-Signature",
                "Assinatura Ed25519 (base64) da requisição; acompanha X-EveryDesk-Device, \
                 X-EveryDesk-Timestamp (±60 s) e X-EveryDesk-Nonce (16 bytes em hex minúsculo, uso único em 5 min)",
            ))),
        );
    }
}

pub fn document() -> utoipa::openapi::OpenApi {
    ApiDoc::openapi()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTRACT_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/openapi/v1.json");

    #[test]
    fn document_is_openapi_31_with_all_routes() {
        let json = serde_json::to_value(document()).unwrap();
        assert_eq!(json["openapi"], "3.1.0");
        for path in [
            "/v1/devices/enroll",
            "/v1/sessions/authorize",
            "/v1/agents/me/stream",
            "/v1/policies/{id}",
            "/v1/me/export",
            "/v1/admin/gateways",
            "/v1/admin/devices/{id}/gateway",
            "/v1/admin/endpoints/{id}/pin",
            "/v1/admin/users/{id}/disable",
            "/v1/channel/{file}",
        ] {
            assert!(
                json["paths"].get(path).is_some(),
                "rota ausente no contrato: {path}"
            );
        }
    }

    /// O contrato versionado precisa acompanhar o código; para atualizar, rode os testes com
    /// `EVERYDESK_UPDATE_OPENAPI=1`.
    #[test]
    fn versioned_contract_matches_code() {
        let generated = document().to_pretty_json().unwrap() + "\n";
        if std::env::var_os("EVERYDESK_UPDATE_OPENAPI").is_some() {
            std::fs::create_dir_all(std::path::Path::new(CONTRACT_PATH).parent().unwrap()).unwrap();
            std::fs::write(CONTRACT_PATH, &generated).unwrap();
        }
        let stored = std::fs::read_to_string(CONTRACT_PATH)
            .expect("openapi/v1.json ausente; gere com EVERYDESK_UPDATE_OPENAPI=1");
        assert!(
            stored == generated,
            "openapi/v1.json desatualizado; gere com EVERYDESK_UPDATE_OPENAPI=1"
        );
    }
}
