//! RD Gateways: endereço, transporte, certificado e política de rota que o
//! cliente EveryDesk recebe na autorização. Nenhuma credencial de gateway passa pelo CP: a
//! identidade do gateway é separada da do host e fica no cofre do cliente (SEC-12).

use std::net::IpAddr;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use everydesk_core::cert::normalize_fingerprint;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiJson, check_text};
use crate::AppState;
use crate::auth::{ADMIN, STAFF, UserAuth};
use crate::error::{ApiError, is_foreign_key_violation, is_unique_violation};
use crate::model::{GatewayRoute, GatewayTransport};

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GatewayInput {
    pub name: String,
    /// FQDN ou IP do RD Gateway, como os clientes o alcançam.
    pub host: String,
    /// Padrão 443 (HTTPS).
    #[serde(default)]
    pub port: Option<u16>,
    /// Padrão `auto`.
    #[serde(default)]
    pub transport: Option<GatewayTransport>,
    /// Padrão `gateway_always`.
    #[serde(default)]
    pub route: Option<GatewayRoute>,
    /// SHA-256 do certificado TLS do gateway, com ou sem `:`; vazio deixa a validação à cadeia de CA.
    #[serde(default)]
    pub cert_sha256: Option<String>,
}

/// Entrada já validada, pronta para gravar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidGateway {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub transport: GatewayTransport,
    pub route: GatewayRoute,
    pub cert_sha256: Option<String>,
}

impl GatewayInput {
    pub fn validate(self) -> Result<ValidGateway, ApiError> {
        let name = self.name.trim().to_owned();
        check_text("name", &name, 100)?;
        let host = self.host.trim().to_ascii_lowercase();
        check_gateway_host(&host)?;
        let port = self.port.unwrap_or(443);
        if port == 0 {
            return Err(ApiError::Unprocessable(
                "port deve estar entre 1 e 65535".into(),
            ));
        }
        let cert_sha256 = match self.cert_sha256.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(raw) => Some(parse_fingerprint(raw)?),
        };
        Ok(ValidGateway {
            name,
            host,
            port,
            transport: self.transport.unwrap_or(GatewayTransport::Auto),
            route: self.route.unwrap_or(GatewayRoute::GatewayAlways),
            cert_sha256,
        })
    }
}

/// Impressão SHA-256 em hex, com ou sem `:`. O core descarta qualquer caractere que não seja hex,
/// então aqui o texto bruto é conferido antes, para "zz:…" não virar uma impressão mais curta.
pub fn parse_fingerprint(raw: &str) -> Result<String, ApiError> {
    let normalized = normalize_fingerprint(raw);
    let only_hex = raw.chars().all(|c| c.is_ascii_hexdigit() || c == ':');
    if only_hex && normalized.len() == 64 {
        Ok(normalized)
    } else {
        Err(ApiError::Unprocessable(
            "cert_sha256 deve ser um SHA-256 em hexadecimal (64 dígitos, com ou sem ':')".into(),
        ))
    }
}

fn check_gateway_host(host: &str) -> Result<(), ApiError> {
    let hostname_ok = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    if hostname_ok || host.parse::<IpAddr>().is_ok() {
        Ok(())
    } else {
        Err(ApiError::Unprocessable(
            "host deve ser um FQDN ou endereço IP".into(),
        ))
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct GatewayView {
    pub id: Uuid,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub transport: GatewayTransport,
    pub route: GatewayRoute,
    pub cert_sha256: Option<String>,
    /// Hosts ativos atribuídos a este gateway.
    pub hosts: i64,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct GatewayRow {
    id: Uuid,
    name: String,
    host: String,
    port: i32,
    transport: String,
    route: String,
    cert_sha256: Option<String>,
    hosts: i64,
    updated_at: OffsetDateTime,
}

impl TryFrom<GatewayRow> for GatewayView {
    type Error = ApiError;

    fn try_from(row: GatewayRow) -> Result<Self, ApiError> {
        let invalid = |err: &dyn std::fmt::Display| {
            ApiError::Internal(anyhow::anyhow!(
                "gateway {} inválido no banco: {err}",
                row.id
            ))
        };
        Ok(Self {
            port: u16::try_from(row.port).map_err(|err| invalid(&err))?,
            transport: row.transport.parse().map_err(|err| invalid(&err))?,
            route: row.route.parse().map_err(|err| invalid(&err))?,
            id: row.id,
            name: row.name,
            host: row.host,
            cert_sha256: row.cert_sha256,
            hosts: row.hosts,
            updated_at: row.updated_at,
        })
    }
}

macro_rules! gateway_select_sql {
    () => {
        "SELECT g.id, g.name, g.host, g.port, g.transport, g.route, g.cert_sha256, g.updated_at, \
                (SELECT count(*) FROM devices d WHERE d.gateway_id = g.id AND d.status = 'active') AS hosts \
         FROM gateways g"
    };
}

pub async fn list_gateways(state: &AppState) -> Result<Vec<GatewayView>, ApiError> {
    let rows: Vec<GatewayRow> =
        sqlx::query_as(concat!(gateway_select_sql!(), " ORDER BY g.name LIMIT 500"))
            .fetch_all(&state.db)
            .await?;
    rows.into_iter().map(GatewayView::try_from).collect()
}

pub async fn get_gateway(state: &AppState, id: Uuid) -> Result<GatewayView, ApiError> {
    let row: GatewayRow = sqlx::query_as(concat!(gateway_select_sql!(), " WHERE g.id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound)?;
    row.try_into()
}

fn duplicate_name(err: sqlx::Error) -> ApiError {
    if is_unique_violation(&err) {
        ApiError::Conflict("já existe um gateway com esse nome".into())
    } else {
        err.into()
    }
}

fn audit_data(gateway: &ValidGateway) -> serde_json::Value {
    serde_json::json!({
        "name": gateway.name, "host": gateway.host, "port": gateway.port,
        "transport": gateway.transport, "route": gateway.route,
        "cert_sha256": gateway.cert_sha256,
    })
}

pub async fn create_gateway(
    state: &AppState,
    actor: Uuid,
    gateway: ValidGateway,
) -> Result<Uuid, ApiError> {
    let mut tx = state.db.begin().await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO gateways (name, host, port, transport, route, cert_sha256, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(&gateway.name)
    .bind(&gateway.host)
    .bind(i32::from(gateway.port))
    .bind(gateway.transport.as_str())
    .bind(gateway.route.as_str())
    .bind(&gateway.cert_sha256)
    .bind(actor)
    .fetch_one(&mut *tx)
    .await
    .map_err(duplicate_name)?;
    crate::audit::record(
        &mut *tx,
        &format!("user:{actor}"),
        "gateway.created",
        Some(&format!("gateway:{id}")),
        audit_data(&gateway),
        None,
    )
    .await?;
    tx.commit().await?;
    Ok(id)
}

pub async fn update_gateway(
    state: &AppState,
    actor: Uuid,
    id: Uuid,
    gateway: ValidGateway,
) -> Result<(), ApiError> {
    let mut tx = state.db.begin().await?;
    let updated = sqlx::query(
        "UPDATE gateways SET name = $2, host = $3, port = $4, transport = $5, route = $6, \
             cert_sha256 = $7, updated_at = now() \
         WHERE id = $1",
    )
    .bind(id)
    .bind(&gateway.name)
    .bind(&gateway.host)
    .bind(i32::from(gateway.port))
    .bind(gateway.transport.as_str())
    .bind(gateway.route.as_str())
    .bind(&gateway.cert_sha256)
    .execute(&mut *tx)
    .await
    .map_err(duplicate_name)?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    crate::audit::record(
        &mut *tx,
        &format!("user:{actor}"),
        "gateway.updated",
        Some(&format!("gateway:{id}")),
        audit_data(&gateway),
        None,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Só apaga gateway sem hosts: retirar o gateway de um host é decisão explícita, porque o
/// cliente passaria a tentar a rota direta.
pub async fn delete_gateway(state: &AppState, actor: Uuid, id: Uuid) -> Result<(), ApiError> {
    let in_use: i64 = sqlx::query_scalar("SELECT count(*) FROM devices WHERE gateway_id = $1")
        .bind(id)
        .fetch_one(&state.db)
        .await?;
    let in_use_error = |count: i64| {
        ApiError::Conflict(format!(
            "gateway atribuído a {count} dispositivo(s); remova as atribuições antes de excluir"
        ))
    };
    if in_use > 0 {
        return Err(in_use_error(in_use));
    }
    let mut tx = state.db.begin().await?;
    let deleted = sqlx::query("DELETE FROM gateways WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|err| {
            if is_foreign_key_violation(&err) {
                in_use_error(1)
            } else {
                err.into()
            }
        })?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    crate::audit::record(
        &mut *tx,
        &format!("user:{actor}"),
        "gateway.deleted",
        Some(&format!("gateway:{id}")),
        serde_json::json!({}),
        None,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn assign_gateway(
    state: &AppState,
    actor: Uuid,
    host_id: Uuid,
    gateway_id: Option<Uuid>,
) -> Result<(), ApiError> {
    let mut tx = state.db.begin().await?;
    let updated: Option<Uuid> = sqlx::query_scalar(
        "UPDATE devices SET gateway_id = $2 \
         WHERE id = $1 AND kind = 'host' \
           AND ($2::uuid IS NULL OR EXISTS (SELECT 1 FROM gateways WHERE id = $2)) \
         RETURNING id",
    )
    .bind(host_id)
    .bind(gateway_id)
    .fetch_optional(&mut *tx)
    .await?;
    if updated.is_none() {
        return Err(ApiError::NotFound);
    }
    crate::audit::record(
        &mut *tx,
        &format!("user:{actor}"),
        "device.gateway_assigned",
        Some(&format!("device:{host_id}")),
        serde_json::json!({ "gateway_id": gateway_id }),
        None,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CreatedGateway {
    pub id: Uuid,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AssignGateway {
    /// `null` remove o gateway do host: os clientes passam a usar a rota direta.
    pub gateway_id: Option<Uuid>,
}

/// Gateways cadastrados (admin/operador).
#[utoipa::path(get, path = "/v1/admin/gateways", tag = "admin",
    security(("bearer" = [])),
    responses((status = 200, body = Vec<GatewayView>), (status = 403, body = crate::error::ErrorBody)))]
pub async fn list(
    State(state): State<AppState>,
    user: UserAuth,
) -> Result<Json<Vec<GatewayView>>, ApiError> {
    user.require(STAFF)?;
    Ok(Json(list_gateways(&state).await?))
}

#[utoipa::path(post, path = "/v1/admin/gateways", tag = "admin",
    request_body = GatewayInput,
    security(("bearer" = [])),
    responses(
        (status = 201, body = CreatedGateway),
        (status = 409, description = "Nome já usado", body = crate::error::ErrorBody),
        (status = 422, body = crate::error::ErrorBody)))]
pub async fn create(
    State(state): State<AppState>,
    user: UserAuth,
    ApiJson(body): ApiJson<GatewayInput>,
) -> Result<(StatusCode, Json<CreatedGateway>), ApiError> {
    user.require(ADMIN)?;
    let id = create_gateway(&state, user.user_id, body.validate()?).await?;
    Ok((StatusCode::CREATED, Json(CreatedGateway { id })))
}

#[utoipa::path(put, path = "/v1/admin/gateways/{id}", tag = "admin",
    params(("id" = Uuid, Path)),
    request_body = GatewayInput,
    security(("bearer" = [])),
    responses((status = 204), (status = 404, body = crate::error::ErrorBody), (status = 409, body = crate::error::ErrorBody)))]
pub async fn update(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
    ApiJson(body): ApiJson<GatewayInput>,
) -> Result<StatusCode, ApiError> {
    user.require(ADMIN)?;
    update_gateway(&state, user.user_id, id, body.validate()?).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(delete, path = "/v1/admin/gateways/{id}", tag = "admin",
    params(("id" = Uuid, Path)),
    security(("bearer" = [])),
    responses(
        (status = 204),
        (status = 404, body = crate::error::ErrorBody),
        (status = 409, description = "Gateway ainda atribuído a hosts", body = crate::error::ErrorBody)))]
pub async fn delete(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    user.require(ADMIN)?;
    delete_gateway(&state, user.user_id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(put, path = "/v1/admin/devices/{id}/gateway", tag = "admin",
    params(("id" = Uuid, Path, description = "Id do host")),
    request_body = AssignGateway,
    security(("bearer" = [])),
    responses((status = 204), (status = 404, description = "Host ou gateway inexistente", body = crate::error::ErrorBody)))]
pub async fn assign(
    State(state): State<AppState>,
    user: UserAuth,
    Path(id): Path<Uuid>,
    ApiJson(body): ApiJson<AssignGateway>,
) -> Result<StatusCode, ApiError> {
    user.require(ADMIN)?;
    assign_gateway(&state, user.user_id, id, body.gateway_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(host: &str, cert: Option<&str>) -> GatewayInput {
        GatewayInput {
            name: " Gateway sede ".into(),
            host: host.into(),
            port: None,
            transport: None,
            route: None,
            cert_sha256: cert.map(str::to_owned),
        }
    }

    #[test]
    fn defaults_follow_rd_gateway_conventions() {
        let gateway = input("GW.Corp.Example", None).validate().unwrap();
        assert_eq!(gateway.name, "Gateway sede");
        assert_eq!(gateway.host, "gw.corp.example");
        assert_eq!(gateway.port, 443);
        assert_eq!(gateway.transport, GatewayTransport::Auto);
        assert_eq!(gateway.route, GatewayRoute::GatewayAlways);
        assert_eq!(gateway.cert_sha256, None);
    }

    #[test]
    fn fingerprint_accepts_colons_and_rejects_garbage() {
        let colons = vec!["AB"; 32].join(":");
        let gateway = input("10.0.0.5", Some(&colons)).validate().unwrap();
        assert_eq!(gateway.cert_sha256.unwrap(), "ab".repeat(32));
        assert!(
            input("10.0.0.5", Some(&"zz".repeat(32)))
                .validate()
                .is_err()
        );
        assert!(input("10.0.0.5", Some("abcd")).validate().is_err());
        let with_junk = format!("{}xx", "ab".repeat(32));
        assert!(input("10.0.0.5", Some(&with_junk)).validate().is_err());
    }

    #[test]
    fn host_must_be_fqdn_or_ip() {
        for bad in [
            "",
            "gw corp",
            "-gw.example",
            "gw..example",
            "https://gw.example",
            "gw/x",
        ] {
            assert!(input(bad, None).validate().is_err(), "{bad}");
        }
        assert!(input("2001:db8::1", None).validate().is_ok());
        let mut zero_port = input("gw.example", None);
        zero_port.port = Some(0);
        assert!(zero_port.validate().is_err());
    }
}
