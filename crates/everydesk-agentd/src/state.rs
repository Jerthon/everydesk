use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use everydesk_audit::{AuditEvent, AuditLog, Severity};
use everydesk_broker::{BrokerHandle, BrokerInput, Inputs};
use everydesk_core::backend::ProvisionMaterial;
use everydesk_core::capability::{HostCapabilities, Remediation};
use everydesk_core::endpoint::{EndpointError, EndpointSpec};
use everydesk_core::matrix::{BackendRuntime, Matrix, RuntimeFacts};
use everydesk_core::mode::{BackendId, SessionMode};
use everydesk_core::policy::PolicyDocument;
use everydesk_core::reason::ReasonCode;
use everydesk_core::session::LogindSession;
use everydesk_core::unattended::{SourceGrant, UnattendedConfig};
use everydesk_probe::exec::CommandRunner;
use everydesk_probe::logind::Logind;
use everydesk_probe::{ProbeContext, ProbeReport, certs, firewall, net, sysinfo};
use serde::Serialize;

use crate::config::{self, AgentConfig};
use crate::effects::Backends;

/// Agentes de sessão registrados: o vínculo nome D-Bus ↔ UID ↔ sessão é o que autoriza relatórios e comandos.
#[derive(Debug, Default)]
pub struct SessionRegistry {
    inner: Mutex<Registrations>,
}

#[derive(Debug, Default)]
struct Registrations {
    seq: u64,
    /// sessão → (UID, nome único, ordem do registro)
    by_session: HashMap<String, (u32, String, u64)>,
}

impl SessionRegistry {
    pub fn register(&self, session_id: &str, uid: u32, unique_name: &str) {
        if let Ok(mut reg) = self.inner.lock() {
            reg.seq += 1;
            let seq = reg.seq;
            reg.by_session
                .insert(session_id.to_owned(), (uid, unique_name.to_owned(), seq));
        }
    }

    pub fn is_registered(&self, session_id: &str, unique_name: &str) -> bool {
        self.inner
            .lock()
            .map(|r| {
                r.by_session
                    .get(session_id)
                    .is_some_and(|(_, n, _)| n == unique_name)
            })
            .unwrap_or(false)
    }

    /// Sessão encerrada continua no mapa (o agente morre sem avisar) e seu nome não recebe mais nada;
    /// o registro mais recente da conta é o do login atual.
    pub fn name_for_uid(&self, uid: u32) -> Option<String> {
        self.inner
            .lock()
            .ok()?
            .by_session
            .values()
            .filter(|(u, _, _)| *u == uid)
            .max_by_key(|(_, _, seq)| *seq)
            .map(|(_, n, _)| n.clone())
    }
}

#[derive(Debug, Serialize)]
pub struct ProvisionResult {
    pub endpoint: String,
    pub certificate_sha256: Option<String>,
    /// Exibida uma única vez ao administrador; o agente não a guarda em claro (ADR-023).
    pub transport_password: Option<String>,
    /// Usuário NLA que acompanha a senha de transporte (no KRdp, a conta própria do titular).
    pub transport_username: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Diagnosis {
    pub capabilities: HostCapabilities,
    pub matrix_entries: usize,
    pub matrix_error: Option<String>,
    pub endpoints: Vec<EndpointDiagnosis>,
    pub unmanaged_listeners: Vec<u16>,
    pub power: everydesk_probe::power::PowerReport,
    pub firewall: crate::firewall::FirewallStatus,
    pub vpn: everydesk_probe::vpn::VpnReport,
    pub remediation: Vec<Remediation>,
}

#[derive(Debug, Serialize)]
pub struct EndpointDiagnosis {
    pub id: String,
    pub mode: SessionMode,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra_modes: Vec<SessionMode>,
    pub backend: BackendId,
    pub port: u16,
    pub enabled: bool,
    pub listening: bool,
    pub capability_problem: Option<ReasonCode>,
    pub exposure: Option<firewall::Exposure>,
}

/// Por que o NLA da conta não teve como ser conferido.
#[derive(Debug)]
pub enum NtlmUnavailable {
    /// A conta não entra pelo NLA, qualquer que seja a senha: sem endpoint habilitado ou sem hash legível
    /// (senha ainda não confirmada).
    NotGranted(String),
    Failed(String),
}

pub struct AgentState {
    pub config: AgentConfig,
    pub broker: BrokerHandle,
    pub backends: Backends,
    pub audit: Arc<AuditLog>,
    pub logind: Logind,
    pub runner: Arc<dyn CommandRunner>,
    pub inputs: Mutex<Inputs>,
    pub report: Mutex<ProbeReport>,
    /// Trocável em runtime: o canal da matriz instala série nova sem reiniciar o agente.
    pub matrix: std::sync::RwLock<Matrix>,
    pub matrix_error: std::sync::RwLock<Option<String>>,
    pub registry: Arc<SessionRegistry>,
    pub bridge: Arc<crate::dbus::DbusBridge>,
    pub cp_status: Mutex<crate::cp::CpStatus>,
    pub firewall: Arc<crate::firewall::FirewallManager>,
    /// Ciclo, matriz nova e política nova disparam `reprobe`: em série, uma avaliação começada antes
    /// da troca não grava capacidades velhas por cima da nova.
    pub reprobe_lock: tokio::sync::Mutex<()>,
    pub ntlm: crate::ntlm::NtlmStore,
    pub ntlm_pacing: crate::ntlm::Pacing,
    pub kerberos: crate::kerberos::KeytabStore,
    /// Som e microfone do servidor próprio que cada conta desliga para si (T-242).
    pub media: crate::media::MediaStore,
    /// O `/etc/passwd`, que separa a conta local da de domínio; outro arquivo só nos testes.
    pub passwd: std::path::PathBuf,
    /// Raiz de onde se leem as conexões em `/proc/net`; outra só nos testes.
    pub root: std::path::PathBuf,
    /// Também está em `backends`; aqui para os eventos do servidor e a limpeza no $HOME do titular.
    pub rdpd: Arc<everydesk_backend_rdpd::RdpdBackend>,
    /// Contas com reaplicação dos endpoints por usuário em curso; `true` quando chegou registro do
    /// agente de sessão durante ela.
    pub user_endpoint_runs: Mutex<HashMap<u32, bool>>,
}

impl std::fmt::Debug for AgentState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentState").finish_non_exhaustive()
    }
}

pub fn generate_transport_password() -> std::io::Result<String> {
    let mut bytes = [0u8; 18];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Sessão gráfica no seat0 que serve de referência para desktop/compositor na impressão do ambiente.
pub fn reference_session(sessions: &[LogindSession]) -> Option<&LogindSession> {
    sessions
        .iter()
        .filter(|s| s.is_user_class() && s.is_graphical() && s.on_physical_seat())
        .max_by_key(|s| s.active)
}

pub async fn evaluate_capabilities(
    matrix: &Matrix,
    backends: &Backends,
    report: &ProbeReport,
) -> HostCapabilities {
    let mut runtime = RuntimeFacts::default();
    for backend in backends.values() {
        let probe = backend.probe().await;
        if probe.installed {
            runtime.backends.push(BackendRuntime {
                backend: probe.backend,
                version: probe.version,
                probe: probe.result,
                curtain_mechanism: probe.curtain_mechanism,
                modes: probe.modes,
                features: probe.features,
                transport_nla: probe.transport_nla,
            });
        }
    }
    runtime.backends.sort_by_key(|b| b.backend);
    matrix.evaluate(&report.fingerprint, &runtime)
}

impl AgentState {
    pub fn record(&self, event: AuditEvent) {
        if let Err(e) = self.audit.record(event) {
            tracing::error!(error = %e, "falha ao gravar auditoria");
        }
    }

    /// Evento que a conta `origin_uid` dispara à vontade, sem privilégio: com o limite por origem.
    pub fn record_limited(&self, event: AuditEvent, origin_uid: u32) {
        if let Err(e) = self.audit.record_limited(event, origin_uid) {
            tracing::error!(error = %e, "falha ao gravar auditoria");
        }
    }

    pub fn capabilities(&self) -> HostCapabilities {
        self.inputs
            .lock()
            .map(|i| i.capabilities.clone())
            .unwrap_or_else(|p| p.into_inner().capabilities.clone())
    }

    fn snapshot_inputs(&self) -> Option<Inputs> {
        self.inputs.lock().ok().map(|i| i.clone())
    }

    async fn push_inputs(&self) {
        if let Some(inputs) = self.snapshot_inputs() {
            self.broker
                .send(BrokerInput::InputsChanged(Box::new(inputs)))
                .await;
        }
        self.reconcile_firewall(false).await;
    }

    /// Leva ao firewall o estado atual de endpoints, acesso não assistido e liberações do CP.
    pub async fn reconcile_firewall(&self, full: bool) {
        let Some(inputs) = self.snapshot_inputs() else {
            return;
        };
        let interfaces = net::interface_addresses();
        let (weekday, minute) = crate::observer::local_time();
        let changes = self
            .firewall
            .reconcile(
                &crate::firewall::Desired {
                    endpoints: &inputs.endpoints,
                    unattended: &inputs.unattended,
                    grants: &inputs.grants,
                    interfaces: &interfaces,
                    weekday,
                    minute,
                    now_unix: unix_now(),
                },
                full,
            )
            .await;
        // Só contagens: as origens já constam nos eventos de grant e de configuração.
        if changes.added + changes.removed > 0 {
            self.record(
                AuditEvent::new("agentd", "firewall_updated", Severity::Info)
                    .field("added", changes.added)
                    .field("removed", changes.removed),
            );
        }
    }

    pub async fn add_grant(&self, grant: SourceGrant) {
        if let Ok(mut inputs) = self.inputs.lock() {
            inputs.grants.retain(|g| g.session_id != grant.session_id);
            inputs.grants.push(grant);
        }
        self.push_inputs().await;
    }

    /// Sem a liberação, a reautorização do broker derruba a sessão e o firewall fecha a origem.
    pub async fn remove_grant(&self, session_id: &str) {
        if let Ok(mut inputs) = self.inputs.lock() {
            inputs.grants.retain(|g| g.session_id != session_id);
        }
        self.push_inputs().await;
    }

    pub async fn clear_grants(&self) {
        if let Ok(mut inputs) = self.inputs.lock() {
            inputs.grants.clear();
        }
        self.push_inputs().await;
    }

    /// Grant vencido só sai quando nenhuma sessão viva entrou por ele: até lá ainda autoriza quem já está dentro.
    pub async fn gc_grants(&self) {
        let now = unix_now();
        let statuses = self.broker.status();
        let changed = match self.inputs.lock() {
            Ok(mut guard) => {
                let inputs = &mut *guard;
                let endpoints = &inputs.endpoints;
                let before = inputs.grants.len();
                inputs.grants.retain(|g| {
                    g.valid_until_unix > now
                        || statuses.iter().any(|s| {
                            let port = s
                                .endpoint
                                .as_deref()
                                .and_then(|id| endpoints.get(id))
                                .map(|e| e.port);
                            let ip = s
                                .remote
                                .as_deref()
                                .and_then(|r| r.parse::<std::net::SocketAddr>().ok())
                                .map(|a| a.ip());
                            matches!((ip, port), (Some(ip), Some(port)) if g.admits(ip, port, now, false))
                        })
                });
                before != inputs.grants.len()
            }
            Err(_) => false,
        };
        if changed {
            self.push_inputs().await;
        }
    }

    pub fn endpoints_json(&self) -> String {
        self.snapshot_inputs()
            .map(|i| {
                serde_json::to_string(&i.endpoints.iter().collect::<Vec<_>>()).unwrap_or_default()
            })
            .unwrap_or_else(|| "[]".to_owned())
    }

    pub async fn diagnose(&self) -> Diagnosis {
        let inputs = self.snapshot_inputs();
        let source_networks = inputs
            .as_ref()
            .map(|i| i.unattended.source_networks.clone())
            .unwrap_or_default();
        let report = self.report.lock().map(|r| r.clone()).ok();
        let root = std::path::Path::new("/");
        let sockets = net::tcp_sockets(root).unwrap_or_default();
        let interfaces = net::interface_addresses();
        let mut endpoints = Vec::new();
        let mut managed_ports = Vec::new();
        let mut shadowed = Vec::new();
        let mut taken = Vec::new();
        if let Some(inputs) = &inputs {
            for (ep, winner) in inputs.endpoints.shadowed() {
                shadowed.push(Remediation::new(
                    ReasonCode::PortServerShared,
                    Some(format!(
                        "endpoint {} (porta {}) fora do ar: o servidor escuta na porta {} de '{}'",
                        ep.id, ep.port, winner.port, winner.id
                    )),
                ));
            }
            let lost: HashMap<String, ReasonCode> = inputs
                .endpoints
                .revalidate(&inputs.capabilities)
                .into_iter()
                .collect();
            for ep in inputs.endpoints.iter() {
                managed_ports.push(ep.port);
                let exposure = firewall::exposure(self.logind.connection(), ep.port, &interfaces)
                    .await
                    .ok()
                    .flatten();
                let listeners = net::listeners_on(&sockets, ep.port);
                let holder = listeners
                    .first()
                    .and_then(|l| port_holder(root, ep.backend, ep.owner_uid, l.uid));
                if let Some(holder) = &holder {
                    taken.push(Remediation::new(
                        ReasonCode::PortInUse,
                        Some(format!(
                            "endpoint {} (porta {}) fora do ar: a porta está com {holder}. Desligue-o ou troque a porta do endpoint.",
                            ep.id, ep.port
                        )),
                    ));
                }
                endpoints.push(EndpointDiagnosis {
                    id: ep.id.clone(),
                    mode: ep.mode,
                    extra_modes: ep.extra_modes.clone(),
                    backend: ep.backend,
                    port: ep.port,
                    enabled: ep.enabled,
                    listening: !listeners.is_empty() && holder.is_none(),
                    capability_problem: lost.get(&ep.id).copied(),
                    exposure,
                });
            }
        }
        // Servidor RDP escutando fora do controle do agente pode estar espelhando a console.
        let unmanaged_listeners: Vec<u16> = [3389u16, 3390]
            .into_iter()
            .filter(|p| !managed_ports.contains(p) && !net::listeners_on(&sockets, *p).is_empty())
            .collect();
        let capabilities = inputs
            .map(|i| i.capabilities)
            .unwrap_or_else(|| self.capabilities());
        let mut remediation = capabilities.remediation.clone();
        if let Some(err) = self.matrix_error.read().ok().and_then(|e| e.clone()) {
            remediation.push(Remediation::new(
                ReasonCode::MatrixSignatureInvalid,
                Some(err),
            ));
        }
        for port in &unmanaged_listeners {
            remediation.push(Remediation::new(
                ReasonCode::PortInUse,
                Some(format!("porta {port} escutando sem ser endpoint do EveryDesk (possível espelhamento da console)")),
            ));
        }
        remediation.extend(shadowed);
        remediation.extend(taken);
        for ep in &endpoints {
            if ep.exposure.as_ref().is_some_and(|e| e.publicly_exposed) {
                remediation.push(Remediation::new(
                    ReasonCode::PortPubliclyExposed,
                    Some(format!("endpoint {}", ep.id)),
                ));
            }
        }
        let vpn =
            everydesk_probe::vpn::report(std::path::Path::new("/"), &interfaces, &source_networks);
        for net in &vpn.networks_outside_vpn {
            remediation.push(Remediation::new(
                ReasonCode::VpnRecommended,
                Some(net.to_string()),
            ));
        }
        let firewall = self.firewall.status().await;
        for conflict in &firewall.conflicts {
            remediation.push(Remediation::new(
                ReasonCode::PortZoneWideOpen,
                Some(conflict.clone()),
            ));
        }
        if !firewall.managed {
            remediation.push(Remediation::new(
                ReasonCode::FirewallUnmanaged,
                firewall.error.clone(),
            ));
        }
        let power = report.map(|r| r.power).unwrap_or_default();
        if power.will_suspend {
            remediation.push(Remediation::new(
                ReasonCode::PowerWillSuspend,
                power.idle_action.clone(),
            ));
        }
        Diagnosis {
            capabilities,
            matrix_entries: self.matrix.read().map(|m| m.entries.len()).unwrap_or(0),
            matrix_error: self.matrix_error.read().ok().and_then(|e| e.clone()),
            endpoints,
            unmanaged_listeners,
            power,
            firewall,
            vpn,
            remediation,
        }
    }

    fn persist_endpoints(&self, inputs: &Inputs) -> Result<(), String> {
        config::write_toml(&self.config.endpoints_path(), &inputs.endpoints)
            .map_err(|e| e.to_string())
    }

    /// Impressão do certificado que o endpoint apresenta, anunciada ao CP para a fixação no cliente.
    /// O par do sistema é o que `provision_endpoint` gerou; o do KRdp fica no $HOME do titular e vem do
    /// agente de sessão, nunca de um caminho que o usuário controla lido como root.
    pub fn endpoint_certificate(&self, spec: &EndpointSpec) -> Option<String> {
        if spec.backend.is_per_user() {
            return self.backends.get(&spec.backend)?.served_certificate(spec);
        }
        let pem = std::fs::read_to_string(self.config.certs_dir().join(format!("{}.crt", spec.id)))
            .ok()?;
        certs::fingerprint_pem(&pem)
    }

    pub async fn provision_endpoint(
        &self,
        spec: EndpointSpec,
        actor_uid: u32,
    ) -> Result<ProvisionResult, String> {
        // Conta de domínio entra só com Kerberos: o hash NT dela valeria contra o domínio inteiro (SPEC
        // §6.18).
        if spec.backend == BackendId::Everydesk
            && let Some(uid) = spec.owner_uid
            && !self.is_local_account(uid)?
            && !matches!(self.kerberos.load(), Ok(Some(_)))
        {
            return Err(
                "conta de domínio: o servidor próprio a aceita só com Kerberos, que pede a keytab do \
                 TERMSRV deste host (everydeskctl domain termsrv-keytab <arquivo>)"
                    .to_owned(),
            );
        }
        let caps = self.capabilities();
        {
            let inputs = self.inputs.lock().map_err(|_| "estado envenenado")?;
            inputs
                .endpoints
                .validate_provision(&spec, &caps)
                .map_err(describe_endpoint_error)?;
        }
        // A exposição pública impede o endpoint no perfil corporativo.
        let interfaces = net::interface_addresses();
        let exposure = firewall::exposure(self.logind.connection(), spec.port, &interfaces)
            .await
            .ok()
            .flatten();
        let corporate = self
            .snapshot_inputs()
            .is_some_and(|i| i.policy.profile == everydesk_core::policy::PolicyProfile::Corporate);
        if corporate && exposure.as_ref().is_some_and(|e| e.publicly_exposed) {
            return Err(ReasonCode::PortPubliclyExposed.to_string());
        }
        let backend = self
            .backends
            .get(&spec.backend)
            .ok_or_else(|| ReasonCode::BackendMissing.to_string())?;
        let needs_system_material = !spec.backend.is_per_user();
        // Sem NLA (xrdp) não há credencial de transporte: quem autentica é a conta, no login do próprio
        // servidor. O servidor próprio tem NLA, mas com a senha da conta.
        let transport_credential = spec.backend != BackendId::Everydesk
            && caps.backend(spec.backend).and_then(|b| b.transport_nla) != Some(false);
        // Backend por usuário (KRdp) usa conta própria com o nome do titular e certificado gerado no $HOME dele.
        let transport_username = if needs_system_material {
            Some("everydesk".to_owned())
        } else {
            spec.owner_uid.and_then(crate::observer::user_name)
        };
        let password = match (transport_credential, &transport_username) {
            (true, Some(_)) => {
                let password = generate_transport_password().map_err(|e| e.to_string())?;
                self.audit.register_secret(&password);
                Some(password)
            }
            _ => None,
        };
        let (cert_path, key_path, fingerprint) = if needs_system_material {
            let (cert, key, fp) =
                certs::ensure_pair(&self.config.certs_dir(), &spec.id, vec![hostname()])
                    .map_err(|e| e.to_string())?;
            (cert, key, Some(fp))
        } else {
            (Default::default(), Default::default(), None)
        };
        let material = ProvisionMaterial {
            cert_path,
            key_path,
            transport_username: transport_username.clone().unwrap_or_default(),
            transport_password: password.clone().unwrap_or_default(),
        };
        backend
            .provision(&spec, &material)
            .await
            .map_err(|e| e.to_string())?;
        // Par gerado no $HOME do titular: a impressão vem do agente de sessão.
        let fingerprint = fingerprint.or_else(|| backend.served_certificate(&spec));
        if spec.enabled {
            backend
                .set_enabled(&spec, true)
                .await
                .map_err(|e| e.to_string())?;
        }
        {
            let mut inputs = self.inputs.lock().map_err(|_| "estado envenenado")?;
            inputs
                .endpoints
                .add(spec.clone(), &caps)
                .map_err(describe_endpoint_error)?;
            self.persist_endpoints(&inputs)?;
        }
        self.push_inputs().await;
        self.record(
            AuditEvent::new("agentd", "endpoint_provisioned", Severity::Warning)
                .uid(actor_uid)
                .field("endpoint", spec.id.as_str())
                .field("mode", spec.modes_label())
                .field("backend", spec.backend.as_str())
                .field("port", spec.port)
                .field("cert_sha256", fingerprint.clone().unwrap_or_default()),
        );
        Ok(ProvisionResult {
            endpoint: spec.id,
            certificate_sha256: fingerprint,
            transport_username: password.as_ref().and(transport_username),
            transport_password: password,
        })
    }

    pub async fn set_endpoint_enabled(
        &self,
        id: &str,
        enabled: bool,
        actor_uid: u32,
    ) -> Result<(), String> {
        let spec = self
            .snapshot_inputs()
            .and_then(|i| i.endpoints.get(id).cloned())
            .ok_or_else(|| format!("endpoint inexistente: {id}"))?;
        if enabled {
            if let Some(instance) = spec.server_instance()
                && let Some(other) = self.snapshot_inputs().and_then(|i| {
                    i.endpoints
                        .iter()
                        .find(|e| {
                            e.id != spec.id && e.enabled && e.server_instance() == Some(instance)
                        })
                        .map(|e| e.id.clone())
                })
            {
                return Err(describe_endpoint_error(EndpointError::SingleInstance {
                    instance,
                    existing: other,
                }));
            }
            everydesk_core::endpoint::capability_check(&spec, &self.capabilities())
                .map_err(|r| r.to_string())?;
        }
        // Servidor da conta: a configuração no $HOME pode ser a de outro endpoint da instância, de antes
        // da regra de instância única. Reaplicar, como no login, a põe na porta e no modo deste.
        if enabled && spec.server_instance().is_some_and(|i| i.owner.is_some()) {
            self.reprovision_user_endpoint(&spec).await?;
        } else {
            self.backends
                .get(&spec.backend)
                .ok_or_else(|| ReasonCode::BackendMissing.to_string())?
                .set_enabled(&spec, enabled)
                .await
                .map_err(|e| e.to_string())?;
        }
        {
            let mut inputs = self.inputs.lock().map_err(|_| "estado envenenado")?;
            inputs.endpoints.set_enabled(id, enabled);
            self.persist_endpoints(&inputs)?;
        }
        if !enabled {
            self.reapply_instance(&spec).await;
        }
        self.push_inputs().await;
        self.record(
            AuditEvent::new(
                "agentd",
                if enabled {
                    "endpoint_enabled"
                } else {
                    "endpoint_disabled"
                },
                Severity::Warning,
            )
            .uid(actor_uid)
            .field("endpoint", id),
        );
        Ok(())
    }

    pub async fn remove_endpoint(&self, id: &str, actor_uid: u32) -> Result<(), String> {
        if self
            .snapshot_inputs()
            .and_then(|i| i.endpoints.get(id).cloned())
            .is_some_and(|e| e.enabled)
        {
            self.set_endpoint_enabled(id, false, actor_uid).await?;
        }
        let hash_removed = {
            let mut inputs = self.inputs.lock().map_err(|_| "estado envenenado")?;
            let removed = inputs
                .endpoints
                .remove(id)
                .ok_or_else(|| format!("endpoint inexistente: {id}"))?;
            self.persist_endpoints(&inputs)?;
            let last_owner = removed.owner_uid.filter(|uid| {
                removed.backend == BackendId::Everydesk
                    && inputs
                        .endpoints
                        .owned_by(*uid, BackendId::Everydesk)
                        .next()
                        .is_none()
            });
            // Sob a trava dos endpoints, como a gravação: hash entregue durante a remoção não sobra.
            last_owner.map(|uid| (uid, self.ntlm.remove(uid)))
        };
        self.push_inputs().await;
        self.record(
            AuditEvent::new("agentd", "endpoint_removed", Severity::Warning)
                .uid(actor_uid)
                .field("endpoint", id),
        );
        let last_owner = hash_removed.as_ref().map(|(uid, _)| *uid);
        match hash_removed {
            Some((uid, Ok(true))) => {
                self.record(AuditEvent::new("agentd", "ntlm_hash_removed", Severity::Info).uid(uid))
            }
            Some((uid, Err(e))) => tracing::error!(uid, error = %e, "falha ao apagar o hash NT"),
            Some((_, Ok(false))) | None => {}
        }
        // Certificado, configuração e pré-autorização do portal moram no $HOME do titular. Com a sessão
        // fora do ar, saem quando o agente de sessão se registrar de novo.
        if let Some(uid) = last_owner
            && let Err(e) = self.rdpd.remove_owner(uid).await
        {
            tracing::warn!(uid, error = %e, "limpeza do servidor próprio pendente");
        }
        Ok(())
    }

    /// Portas dos endpoints habilitados do servidor próprio da conta, em que a unit dela escuta: só quem
    /// tem um relata conexões.
    pub fn rdpd_ports(&self, uid: u32) -> Vec<u16> {
        self.inputs
            .lock()
            .map(|inputs| {
                inputs
                    .endpoints
                    .owned_by(uid, BackendId::Everydesk)
                    .filter(|e| e.enabled)
                    .map(|e| e.port)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Canais que a política em vigor libera a uma conexão nova do servidor próprio da conta, só com
    /// endpoint habilitado, menos o que a conta desligou para si. Chave que faltar o servidor trata
    /// como proibida.
    pub fn rdpd_channels(&self, uid: u32) -> Option<HashMap<String, bool>> {
        let inputs = self.inputs.lock().ok()?;
        let enabled = inputs
            .endpoints
            .owned_by(uid, BackendId::Everydesk)
            .any(|e| e.enabled);
        let policy = &inputs.policy;
        let prefs = self.media.get(uid);
        enabled.then(|| {
            HashMap::from([
                (
                    "clipboard_client_to_host".to_owned(),
                    policy.clipboard.client_to_host,
                ),
                (
                    "clipboard_host_to_client".to_owned(),
                    policy.clipboard.host_to_client,
                ),
                ("audio_out".to_owned(), policy.audio_out && prefs.audio_out),
                (
                    "microphone_in".to_owned(),
                    policy.microphone_in && prefs.microphone_in,
                ),
                ("camera_in".to_owned(), policy.camera_in && prefs.camera_in),
            ])
        })
    }

    /// Som, microfone e câmera do servidor próprio: o teto da política e a escolha da conta.
    pub fn media_settings(&self, uid: u32) -> serde_json::Value {
        let (audio_out, microphone_in, camera_in) = self
            .inputs
            .lock()
            .map(|i| {
                (
                    i.policy.audio_out,
                    i.policy.microphone_in,
                    i.policy.camera_in,
                )
            })
            .unwrap_or((false, false, false));
        serde_json::json!({
            "policy": { "audio_out": audio_out, "microphone_in": microphone_in, "camera_in": camera_in },
            "account": self.media.get(uid),
        })
    }

    /// Vale para as conexões novas; a aberta segue com os canais que negociou.
    pub fn set_media(&self, uid: u32, prefs: crate::media::MediaPrefs) -> Result<(), String> {
        if !self.media.set(uid, prefs).map_err(|e| e.to_string())? {
            return Ok(());
        }
        self.record_limited(
            AuditEvent::new("agentd", "media_settings_changed", Severity::Info)
                .uid(uid)
                .field("audio_out", prefs.audio_out)
                .field("microphone_in", prefs.microphone_in)
                .field("camera_in", prefs.camera_in),
            uid,
        );
        Ok(())
    }

    /// Conta local com endpoint do servidor próprio, habilitado ou não: só então o hash NT interessa.
    pub fn wants_ntlm_hash(&self, uid: u32) -> bool {
        self.inputs.lock().is_ok_and(|i| {
            i.endpoints
                .owned_by(uid, BackendId::Everydesk)
                .next()
                .is_some()
        }) && self.is_local_account(uid).is_ok_and(|local| local)
    }

    /// Conta local com endpoint do servidor próprio; devolve a trava dos endpoints presa.
    fn ntlm_owner(&self, uid: u32) -> Result<std::sync::MutexGuard<'_, Inputs>, String> {
        let inputs = self.inputs.lock().map_err(|_| "estado envenenado")?;
        if inputs
            .endpoints
            .owned_by(uid, BackendId::Everydesk)
            .next()
            .is_none()
        {
            return Err("conta sem endpoint do servidor próprio".to_owned());
        }
        if !self.is_local_account(uid)? {
            return Err(
                "só conta local guarda o hash NT; conta de domínio entra com Kerberos".to_owned(),
            );
        }
        Ok(inputs)
    }

    /// `source` diz de onde veio a senha (pilha PAM ou confirmação), nunca o hash. A selagem bloqueia:
    /// chamar fora dos workers do runtime.
    pub fn store_ntlm_hash(
        &self,
        uid: u32,
        hash: &[u8; crate::ntlm::HASH_LEN],
        source: &str,
    ) -> Result<(), String> {
        drop(self.ntlm_owner(uid)?);
        // A selagem roda sem a trava dos endpoints, que o agente inteiro usa; a troca do arquivo volta
        // para ela, reconferida, para a remoção do último endpoint não perder para esta gravação.
        let saved = match self.ntlm.prepare(uid, hash) {
            Ok(Some(staged)) => {
                let _inputs = self.ntlm_owner(uid)?;
                self.ntlm.commit(uid, hash, &staged)
            }
            Ok(None) => Ok(false),
            Err(e) => Err(e),
        };
        match saved {
            Ok(true) => {
                self.record(
                    AuditEvent::new("agentd", "ntlm_hash_updated", Severity::Info)
                        .uid(uid)
                        .field("source", source),
                );
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(e) => {
                tracing::error!(uid, error = %e, "falha ao gravar o hash NT");
                Err(format!("falha ao gravar o hash NT: {e}"))
            }
        }
    }

    /// Conferência do NLA para o servidor próprio do titular (T-193), só com endpoint habilitado: o hash
    /// não sai do agente, volta só a SessionBaseKey, e `None` quando a resposta não confere. Sem hash, o
    /// NLA não tem como ser conferido e a conexão é recusada.
    pub fn ntlm_session_key(
        &self,
        uid: u32,
        user: &str,
        domain: &str,
        server_challenge: &[u8; 8],
        nt_response: &[u8],
    ) -> Result<Option<zeroize::Zeroizing<[u8; 16]>>, NtlmUnavailable> {
        let enabled = self.inputs.lock().is_ok_and(|i| {
            i.endpoints
                .owned_by(uid, BackendId::Everydesk)
                .any(|e| e.enabled)
        });
        if !enabled {
            return Err(NtlmUnavailable::NotGranted(
                "conta sem endpoint do servidor próprio habilitado".to_owned(),
            ));
        }
        let hash = match self.ntlm.load(uid) {
            Ok(Some(hash)) => hash,
            Ok(None)
                if !self
                    .is_local_account(uid)
                    .map_err(NtlmUnavailable::Failed)? =>
            {
                return Err(NtlmUnavailable::Failed(
                    "conta de domínio: o servidor próprio só a aceita com Kerberos".to_owned(),
                ));
            }
            Ok(None) => {
                return Err(NtlmUnavailable::NotGranted(
                    "senha da conta ainda não confirmada".to_owned(),
                ));
            }
            // Confirmar a senha de novo grava um hash legível no lugar.
            Err(e) => {
                tracing::error!(uid, error = %e, "falha ao ler o hash NT");
                return Err(NtlmUnavailable::NotGranted(format!(
                    "falha ao ler o hash NT: {e}"
                )));
            }
        };
        Ok(everydesk_pam_client::ntlm_v2_session_key(
            &hash,
            user,
            domain,
            server_challenge,
            nt_response,
        ))
    }

    pub fn is_local_account(&self, uid: u32) -> Result<bool, String> {
        crate::ntlm::is_local_account(&self.passwd, uid).map_err(|e| {
            tracing::error!(error = %e, "falha ao ler a lista de contas locais");
            format!("falha ao ler a lista de contas locais: {e}")
        })
    }

    /// Conferência do ticket Kerberos do NLA para o servidor próprio do titular de domínio (T-191), com o
    /// critério do `ntlm_session_key`. Volta só a parte cifrada do ticket, e `None` quando ele não abre
    /// com a keytab ou é de outra conta. Conta local fica no NTLM: o `maria` do host não é o do domínio.
    pub fn kerberos_ticket(
        &self,
        uid: u32,
        token: &[u8],
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
        let enabled = self.inputs.lock().is_ok_and(|i| {
            i.endpoints
                .owned_by(uid, BackendId::Everydesk)
                .any(|e| e.enabled)
        });
        if !enabled {
            return Err("conta sem endpoint do servidor próprio habilitado".to_owned());
        }
        if self.is_local_account(uid)? {
            return Err("conta local: o servidor próprio a aceita com o NTLM".to_owned());
        }
        let keytab = match self.kerberos.load() {
            Ok(Some(keytab)) => keytab,
            Ok(None) => return Err("sem a keytab do TERMSRV deste host".to_owned()),
            Err(e) => {
                tracing::error!(error = %e, "falha ao ler a keytab do TERMSRV");
                return Err(format!("falha ao ler a keytab do TERMSRV: {e}"));
            }
        };
        // O nome como o NSS o mostra, `conta@domínio` quando o SSSD qualifica.
        let account = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
            .ok()
            .flatten()
            .ok_or_else(|| format!("UID {uid} sem nome no sistema"))?
            .name;
        match everydesk_kerberos::verify(&keytab, token, time::OffsetDateTime::now_utc()) {
            Ok(ticket) if ticket.is_account(&account) => Ok(Some(ticket.enc_part)),
            Ok(ticket) => {
                tracing::warn!(uid, ?ticket, "ticket Kerberos de outra conta");
                Ok(None)
            }
            Err(e) => {
                tracing::info!(uid, error = %e, "ticket Kerberos recusado");
                Ok(None)
            }
        }
    }

    /// Keytab do TERMSRV entregue pelo administrador. Devolve os principais guardados; a chave não sai
    /// daqui.
    pub fn set_termsrv_keytab(&self, bytes: &[u8], actor_uid: u32) -> Result<Vec<String>, String> {
        let (keytab, changed) = self.kerberos.save(bytes).map_err(|e| {
            if e.kind() == std::io::ErrorKind::InvalidInput {
                return e.to_string();
            }
            tracing::error!(error = %e, "falha ao gravar a keytab do TERMSRV");
            format!("falha ao gravar a keytab do TERMSRV: {e}")
        })?;
        let principals = keytab.principals();
        if changed {
            self.record(
                AuditEvent::new("agentd", "termsrv_keytab_installed", Severity::Warning)
                    .uid(actor_uid)
                    .field("principals", serde_json::json!(principals)),
            );
        }
        Ok(principals)
    }

    pub fn remove_termsrv_keytab(&self, actor_uid: u32) -> Result<bool, String> {
        let removed = self.kerberos.remove().map_err(|e| {
            tracing::error!(error = %e, "falha ao apagar a keytab do TERMSRV");
            format!("falha ao apagar a keytab do TERMSRV: {e}")
        })?;
        if removed {
            self.record(
                AuditEvent::new("agentd", "termsrv_keytab_removed", Severity::Warning)
                    .uid(actor_uid),
            );
        }
        Ok(removed)
    }

    pub async fn set_unattended(
        &self,
        cfg: UnattendedConfig,
        actor_uid: u32,
    ) -> Result<(), String> {
        cfg.validate().map_err(|e| e.to_string())?;
        config::write_toml(&self.config.unattended_path(), &cfg).map_err(|e| e.to_string())?;
        {
            let mut inputs = self.inputs.lock().map_err(|_| "estado envenenado")?;
            inputs.unattended = cfg.clone();
        }
        self.push_inputs().await;
        self.record(
            AuditEvent::new(
                "agentd",
                if cfg.enabled {
                    "unattended_enabled"
                } else {
                    "unattended_disabled"
                },
                Severity::Warning,
            )
            .uid(actor_uid)
            .field("allowed_uids", serde_json::json!(cfg.allowed_uids))
            .field("allowed_gids", serde_json::json!(cfg.allowed_gids))
            .field("source_networks", serde_json::json!(cfg.source_networks))
            .field(
                "ack_text_sha256",
                cfg.acknowledgement
                    .as_ref()
                    .map(|a| a.text_sha256.clone())
                    .unwrap_or_default(),
            ),
        );
        Ok(())
    }

    /// Matriz nova do canal (já verificada pelo `matrix_update`); a reavaliação seguinte aplica.
    pub fn install_matrix(&self, active: crate::matrix_update::ActiveMatrix) {
        if let Ok(mut m) = self.matrix.write() {
            *m = active.matrix;
        }
        if let Ok(mut e) = self.matrix_error.write() {
            *e = active.error.map(|e| e.to_string());
        }
        self.record(
            AuditEvent::new("agentd", "matrix_installed", Severity::Warning)
                .field("serial", active.serial),
        );
    }

    /// Reavalia ambiente e capacidades; endpoints que perderam a capacidade fecham na hora (fail-closed).
    pub async fn reprobe(&self) -> bool {
        let _serial = self.reprobe_lock.lock().await;
        let sessions = self.logind.sessions().await.unwrap_or_default();
        let idle = self.logind.idle_action().await.ok();
        let ctx = ProbeContext::system(self.runner.as_ref());
        let report = everydesk_probe::collect(&ctx, reference_session(&sessions), idle).await;
        let Some(matrix) = self.matrix.read().ok().map(|m| m.clone()) else {
            return false;
        };
        let caps = evaluate_capabilities(&matrix, &self.backends, &report).await;
        if let Ok(mut r) = self.report.lock() {
            *r = report;
        }
        let (changed, lost) = {
            let Ok(mut inputs) = self.inputs.lock() else {
                return false;
            };
            let changed = inputs.capabilities != caps;
            inputs.capabilities = caps;
            let lost = inputs.endpoints.revalidate(&inputs.capabilities);
            (changed, lost)
        };
        for (id, reason) in lost {
            if let Some(spec) = self
                .snapshot_inputs()
                .and_then(|i| i.endpoints.get(&id).cloned())
                && let Some(backend) = self.backends.get(&spec.backend)
            {
                let _ = backend.set_enabled(&spec, false).await;
            }
            if let Ok(mut inputs) = self.inputs.lock() {
                inputs.endpoints.set_enabled(&id, false);
                let _ = self.persist_endpoints(&inputs);
            }
            self.record(
                AuditEvent::new(
                    "agentd",
                    "endpoint_closed_capability_lost",
                    Severity::Critical,
                )
                .code(reason)
                .field("endpoint", id.as_str()),
            );
        }
        if changed {
            self.push_inputs().await;
        }
        changed
    }

    /// Política vinda do Control Plane substitui a local; invariantes já foram validados na verificação.
    pub async fn replace_policy(&self, policy: PolicyDocument) {
        if let Ok(mut inputs) = self.inputs.lock() {
            inputs.policy = policy;
        }
        self.push_inputs().await;
    }

    pub async fn enroll(
        &self,
        url: &str,
        token: &str,
        actor_uid: u32,
    ) -> Result<crate::cp::Enrollment, String> {
        self.enroll_as(url, token, Some(actor_uid))
            .await
            .map_err(|e| e.message().to_owned())
    }

    /// `actor_uid` é quem pediu pelo D-Bus; sem ele, o token veio do arquivo deixado no host
    /// (`enroll_dropin`).
    pub async fn enroll_as(
        &self,
        url: &str,
        token: &str,
        actor_uid: Option<u32>,
    ) -> Result<crate::cp::Enrollment, crate::cp::EnrollError> {
        let env = self.capabilities().environment;
        let host = crate::cp::HostIdentity {
            os: env.distro_id,
            os_version: env.distro_version,
            hostname: hostname(),
        };
        let paths = crate::cp::CpPaths::new(&self.config.state_dir);
        let enrollment = crate::cp::enroll_classified(&paths, url, token, &host).await?;
        let event = AuditEvent::new("agentd", "cp_enrolled", Severity::Warning)
            .field("cp_url", enrollment.url.as_str())
            .field("device_id", enrollment.device_id.to_string());
        self.record(match actor_uid {
            Some(uid) => event.uid(uid),
            None => event.field("via", "enroll.toml"),
        });
        Ok(enrollment)
    }

    /// Material vazio: a credencial e o par já estão no $HOME do titular.
    async fn reprovision_user_endpoint(&self, spec: &EndpointSpec) -> Result<(), String> {
        let backend = self
            .backends
            .get(&spec.backend)
            .ok_or_else(|| ReasonCode::BackendMissing.to_string())?;
        let empty = ProvisionMaterial {
            cert_path: Default::default(),
            key_path: Default::default(),
            transport_username: String::new(),
            transport_password: String::new(),
        };
        backend
            .provision(spec, &empty)
            .await
            .map_err(|e| e.to_string())?;
        backend
            .set_enabled(spec, true)
            .await
            .map_err(|e| e.to_string())
    }

    /// Endpoint desabilitado (ou removido, que desabilita antes): o outro da mesma instância,
    /// que só a configuração de antes da regra de instância única tem, passa a valer na hora, em vez de
    /// esperar o próximo login com o servidor parado ou na porta do que saiu.
    async fn reapply_instance(&self, gone: &EndpointSpec) {
        let Some(instance) = gone.server_instance().filter(|i| i.owner.is_some()) else {
            return;
        };
        let next = self.snapshot_inputs().and_then(|i| {
            i.endpoints
                .iter()
                .filter(|e| e.enabled && e.server_instance() == Some(instance))
                .last()
                .cloned()
        });
        if let Some(next) = next
            && let Err(e) = self.reprovision_user_endpoint(&next).await
        {
            tracing::warn!(endpoint = %next.id, error = %e, "falha ao reaplicar endpoint por usuário");
        }
    }

    /// A conta registra o agente de sessão quantas vezes quiser, sem polkit: uma reaplicação por vez por
    /// conta, e os registros que chegam durante ela viram uma rodada só a mais, que vê o estado novo.
    pub fn schedule_user_endpoints(self: &Arc<Self>, uid: u32) {
        {
            let mut runs = self
                .user_endpoint_runs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(again) = runs.get_mut(&uid) {
                *again = true;
                return;
            }
            runs.insert(uid, false);
        }
        let state = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                state.apply_user_endpoints(uid).await;
                let mut runs = state
                    .user_endpoint_runs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if runs.get(&uid) != Some(&true) {
                    runs.remove(&uid);
                    return;
                }
                runs.insert(uid, false);
            }
        });
    }

    /// Ao registrar o agente de sessão, reaplica os endpoints servidos no contexto do usuário (KRdp e o
    /// perfil headless do GRD) que dependiam dele.
    pub async fn apply_user_endpoints(&self, uid: u32) {
        let Some(inputs) = self.snapshot_inputs() else {
            return;
        };
        // O encoberto por outro da mesma instância (ver `EndpointSet::shadowed`) trocaria a porta dele.
        let specs: Vec<&EndpointSpec> = inputs
            .endpoints
            .iter()
            .filter(|e| {
                e.enabled
                    && e.backend.is_per_user_mode(e.mode)
                    && e.owner_uid == Some(uid)
                    && !inputs.endpoints.is_shadowed(&e.id)
            })
            .collect();
        // A unit do servidor próprio escuta nas portas de todos os endpoints da conta (T-198).
        self.rdpd.track(
            specs
                .iter()
                .copied()
                .filter(|e| e.backend == BackendId::Everydesk),
        );
        for spec in specs {
            if let Err(e) = self.reprovision_user_endpoint(spec).await {
                tracing::warn!(endpoint = %spec.id, error = %e, "falha ao reaplicar endpoint por usuário");
            }
        }
        // Último endpoint do servidor próprio removido com a sessão fora do ar, ou desinstalação sem
        // ela: o agente não enxerga o $HOME, então pergunta sempre. Sem nada a apagar, o agente de
        // sessão só confere.
        if inputs
            .endpoints
            .owned_by(uid, BackendId::Everydesk)
            .next()
            .is_none()
            && let Err(e) = self.rdpd.remove_owner(uid).await
        {
            tracing::debug!(uid, error = %e, "limpeza do servidor próprio pendente");
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct DeprovisionReport {
    pub endpoints_closed: Vec<String>,
    pub restored_user_configs: Vec<u32>,
    pub pending_user_configs: Vec<u32>,
    pub firewall_rules_removed: usize,
    pub ntlm_hashes_removed: usize,
    pub termsrv_keytab_removed: bool,
    pub errors: Vec<String>,
}

impl AgentState {
    pub async fn deprovision(&self, actor_uid: u32) -> DeprovisionReport {
        let mut report = DeprovisionReport::default();
        let Some(inputs) = self.snapshot_inputs() else {
            report.errors.push("estado envenenado".to_owned());
            return report;
        };
        let mut owners = Vec::new();
        let mut rdpd_owners = Vec::new();
        for spec in inputs.endpoints.iter() {
            if let Some(backend) = self.backends.get(&spec.backend) {
                match backend.set_enabled(spec, false).await {
                    Ok(()) => report.endpoints_closed.push(spec.id.clone()),
                    Err(e) => report.errors.push(format!("{}: {e}", spec.id)),
                }
            }
            if let (BackendId::Krdp, Some(uid)) = (spec.backend, spec.owner_uid)
                && !owners.contains(&uid)
            {
                owners.push(uid);
            }
            if let (BackendId::Everydesk, Some(uid)) = (spec.backend, spec.owner_uid)
                && !rdpd_owners.contains(&uid)
            {
                rdpd_owners.push(uid);
            }
        }
        // A configuração do KRdp mora no $HOME do usuário: só o agente de sessão consegue devolvê-la.
        for uid in owners {
            use everydesk_backend_krdp::{KrdpBridge, KrdpCommand};
            match self
                .bridge
                .send(
                    uid,
                    KrdpCommand::RestoreConfig,
                    std::time::Duration::from_secs(3),
                )
                .await
            {
                Ok(_) => report.restored_user_configs.push(uid),
                Err(_) => report.pending_user_configs.push(uid),
            }
        }
        for uid in rdpd_owners {
            let list = match self.rdpd.remove_owner(uid).await {
                Ok(()) => &mut report.restored_user_configs,
                Err(_) => &mut report.pending_user_configs,
            };
            if !list.contains(&uid) {
                list.push(uid);
            }
        }
        // O que os adaptadores geraram fora do estado do agente (xrdp, perfil headless do GRD).
        for backend in self.backends.values() {
            if let Err(e) = backend.deprovision().await {
                report.errors.push(format!("{}: {e}", backend.id()));
            }
        }
        match self.firewall.remove_all().await {
            Ok(n) => report.firewall_rules_removed = n,
            Err(e) => report.errors.push(format!("firewall: {e}")),
        }
        if let Ok(mut current) = self.inputs.lock() {
            current.endpoints = Default::default();
            current.unattended = UnattendedConfig::default();
            current.grants.clear();
            if let Err(e) = self.persist_endpoints(&current) {
                report.errors.push(e);
            }
            // Junto com os endpoints, sob a mesma trava da gravação do hash.
            match self.ntlm.remove_all() {
                Ok(n) => report.ntlm_hashes_removed = n,
                Err(e) => report.errors.push(format!("hash NT: {e}")),
            }
        }
        match self.kerberos.remove() {
            Ok(removed) => report.termsrv_keytab_removed = removed,
            Err(e) => report.errors.push(format!("keytab do TERMSRV: {e}")),
        }
        if let Err(e) =
            config::write_toml(&self.config.unattended_path(), &UnattendedConfig::default())
        {
            report.errors.push(e.to_string());
        }
        self.push_inputs().await;
        self.record(
            AuditEvent::new("agentd", "deprovisioned", Severity::Warning)
                .uid(actor_uid)
                .field(
                    "endpoints_closed",
                    serde_json::json!(report.endpoints_closed),
                )
                .field(
                    "pending_user_configs",
                    serde_json::json!(report.pending_user_configs),
                ),
        );
        report
    }
}

/// Quem está com a porta de um endpoint do servidor próprio, quando não é ele: o `everydesk-rdpd` sai
/// quando não consegue a porta, como com a Área de trabalho remota do KDE ligada antes (T-228). O agente
/// sem privilégios não lê o `fd` dos processos da conta, só o `comm` e o `status`.
fn port_holder(
    root: &std::path::Path,
    backend: BackendId,
    owner_uid: Option<u32>,
    socket_uid: u32,
) -> Option<String> {
    let owner = owner_uid.filter(|_| backend == BackendId::Everydesk)?;
    if !sysinfo::pids_named(root, "everydesk-rdpd", owner).is_empty() {
        return None;
    }
    let known = [
        (
            "krdpserver",
            "krdpserver, a Área de trabalho remota das Configurações do KDE",
        ),
        (
            "gnome-remote-de",
            "gnome-remote-desktop, a Área de Trabalho Remota das Configurações do GNOME",
        ),
        ("xrdp", "xrdp"),
    ];
    let named = known
        .into_iter()
        .find(|(comm, _)| !sysinfo::pids_named(root, comm, socket_uid).is_empty());
    Some(named.map_or_else(
        || format!("outro programa (UID {socket_uid})"),
        |(_, name)| name.to_owned(),
    ))
}

fn describe_endpoint_error(e: EndpointError) -> String {
    match e.reason() {
        Some(code) => format!("{e} ({})", code.code()),
        None => e.to_string(),
    }
}

pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

pub fn hostname() -> String {
    nix::unistd::gethostname()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "localhost".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_password_is_strong_and_random() {
        let a = generate_transport_password().unwrap();
        let b = generate_transport_password().unwrap();
        assert_eq!(a.len(), 24);
        assert_ne!(a, b);
    }

    #[test]
    fn port_of_the_own_server_held_by_another_program() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let process = |pid: &str, comm: &str, uid: u32| {
            let p = root.join("proc").join(pid);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("comm"), format!("{comm}\n")).unwrap();
            std::fs::write(
                p.join("status"),
                format!("Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
            )
            .unwrap();
        };
        process("10", "krdpserver", 1000);
        let holder = port_holder(root, BackendId::Everydesk, Some(1000), 1000).unwrap();
        assert!(holder.starts_with("krdpserver, "), "{holder}");
        assert_eq!(
            port_holder(root, BackendId::Everydesk, Some(1000), 0).as_deref(),
            Some("outro programa (UID 0)")
        );
        // Só o servidor próprio: dele se sabe que sai quando não consegue a porta.
        assert_eq!(port_holder(root, BackendId::Krdp, Some(1000), 1000), None);
        // O servidor de outra conta não é o do titular.
        process("11", "everydesk-rdpd", 1001);
        assert!(port_holder(root, BackendId::Everydesk, Some(1000), 1000).is_some());
        process("12", "everydesk-rdpd", 1000);
        assert_eq!(
            port_holder(root, BackendId::Everydesk, Some(1000), 1000),
            None
        );
    }

    #[test]
    fn registry_binds_name_to_session() {
        let reg = SessionRegistry::default();
        reg.register("2", 1000, ":1.42");
        assert!(reg.is_registered("2", ":1.42"));
        assert!(!reg.is_registered("2", ":1.43"));
        assert_eq!(reg.name_for_uid(1000).as_deref(), Some(":1.42"));
        assert_eq!(reg.name_for_uid(1001), None);
    }

    #[test]
    fn commands_go_to_the_latest_login_of_the_account() {
        // Logout não tira a sessão do registro: os nomes antigos morreram com os agentes.
        let reg = SessionRegistry::default();
        for session in 0..64 {
            reg.register(&format!("old-{session}"), 1000, &format!(":1.{session}"));
        }
        reg.register("2", 1001, ":1.500");
        reg.register("70", 1000, ":1.900");
        assert_eq!(reg.name_for_uid(1000).as_deref(), Some(":1.900"));
        assert_eq!(reg.name_for_uid(1001).as_deref(), Some(":1.500"));
        // Agente da mesma sessão reiniciado: vale o nome novo.
        reg.register("old-3", 1000, ":1.901");
        assert_eq!(reg.name_for_uid(1000).as_deref(), Some(":1.901"));
        assert!(!reg.is_registered("old-3", ":1.3"));
    }
}
