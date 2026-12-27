use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use everydesk_core::profile::{AudioOutput, ConnectionProfile, Target};
use everydesk_rdp::{
    CameraChoice, CertContext, CertTarget, CertVerdict, ChannelId, ChannelSet, ChannelState,
    ClipboardDirections, ConnectError, ConnectRequest, DesktopSpec, DisconnectReason,
    EngineCallbacks, EngineMetrics, EngineStage, FrameUpdate, GatewayRequest, InputEvent, Monitor,
    MonitorLayout, PeerCertificate, RdpEngine, RemoteCursor, SessionHandle,
};
use serde::Serialize;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use uuid::Uuid;

use crate::certs::{self, CertOutcome, CertificateIssue};
use crate::controls::{self, Admission, ControlSink, SessionControls, SessionGate};
use crate::credentials::{self, Note, Resolution};
use crate::diagnostics::Diagnostics;
use crate::events::{AuditKind, AuditRecord, ClientEvent, ClipboardText, Stage, StageStatus};
use crate::framebuffer::SharedFramebuffer;
use crate::profiles::{ProfileRepository, RepoError};
use crate::prompt::UserPrompt;
use crate::reconnect::ReconnectPolicy;
use crate::route::{NetworkSnapshot, Route, decide_route};
use crate::settings::ClientSettings;
use crate::vault::{CredentialVault, Namespace};
use everydesk_core::{ReasonCode, SessionMode};

pub type EventSender = mpsc::UnboundedSender<ClientEvent>;

/// Permissão de microfone concedida pelo SO, informada pela UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MicPermission {
    #[default]
    Unknown,
    Granted,
    Denied,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ConnectOptions {
    pub mic_permission: MicPermission,
    /// Tela de quem conecta, em pixels físicos (o celular). Com resolução dinâmica no perfil, a sessão já
    /// nasce nesse tamanho, sem depender do `disp` para corrigir depois.
    pub desktop: Option<DesktopSpec>,
    /// Modo escolhido ao conectar, entre os do perfil (T-255). `None`: o padrão do perfil.
    pub mode: Option<SessionMode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[error("{code} (etapa {stage:?}): {message}")]
pub struct ConnectFailure {
    pub stage: Stage,
    pub code: ReasonCode,
    pub message: String,
    pub certificate: Option<Box<CertificateIssue>>,
    pub retryable: bool,
}

impl ConnectFailure {
    fn new(stage: Stage, code: impl Into<ReasonCode>, message: impl Into<String>) -> Self {
        Self {
            stage,
            code: code.into(),
            message: message.into(),
            certificate: None,
            retryable: false,
        }
    }
}

/// Orquestra a conexão sobre um [`RdpEngine`]: rota → gateway → TLS → NLA →
/// canais → sessão, com eventos `ED-*`, prompt sob demanda e reconexão automática.
pub struct ConnectionManager {
    engine: Arc<dyn RdpEngine>,
    vault: Arc<dyn CredentialVault>,
    repo: Arc<ProfileRepository>,
    settings: ClientSettings,
    prompt: Arc<dyn UserPrompt>,
    reconnect: ReconnectPolicy,
    network: Option<NetworkSnapshot>,
}

impl fmt::Debug for ConnectionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionManager")
            .field("engine", &self.engine.name())
            .field("settings", &self.settings)
            .field("reconnect", &self.reconnect)
            .finish_non_exhaustive()
    }
}

impl ConnectionManager {
    pub fn new(
        engine: Arc<dyn RdpEngine>,
        vault: Arc<dyn CredentialVault>,
        repo: Arc<ProfileRepository>,
        settings: ClientSettings,
        prompt: Arc<dyn UserPrompt>,
    ) -> Self {
        Self {
            engine,
            vault,
            repo,
            settings,
            prompt,
            reconnect: ReconnectPolicy::default(),
            network: None,
        }
    }

    pub fn with_reconnect_policy(mut self, policy: ReconnectPolicy) -> Self {
        self.reconnect = policy;
        self
    }

    /// Fixa as interfaces de rede em vez de detectá-las (testes e diagnóstico).
    pub fn with_network_snapshot(mut self, snapshot: NetworkSnapshot) -> Self {
        self.network = Some(snapshot);
        self
    }

    pub fn settings(&self) -> &ClientSettings {
        &self.settings
    }

    /// A primeira tentativa falha direto para quem chamou; a reconexão automática só existe
    /// depois que uma sessão chegou a ser estabelecida.
    pub async fn connect(
        &self,
        profile_id: Uuid,
        options: ConnectOptions,
        events: EventSender,
    ) -> Result<Connection, ConnectFailure> {
        self.connect_with_controls(profile_id, options, SessionControls::default(), events)
            .await
    }

    /// Como `connect`, com os controles do acesso concedido. A política do cliente
    /// também entra, e vale sempre a mais restritiva das duas.
    pub async fn connect_with_controls(
        &self,
        profile_id: Uuid,
        options: ConnectOptions,
        requested: SessionControls,
        events: EventSender,
    ) -> Result<Connection, ConnectFailure> {
        let session_ref = Uuid::new_v4().simple().to_string();
        let engine_name = self.engine.name();
        let audit = |kind| AuditRecord::new(kind, &session_ref, profile_id, engine_name, 1);
        let emit = |event| {
            // Receptor fechado: a UI saiu, e a conexão segue sem eventos.
            let _ = events.send(event);
        };
        emit(ClientEvent::Audit(audit(AuditKind::ConnectRequested)));
        emit(stage_event(1, Stage::Route, StageStatus::Started));

        let controls =
            SessionControls::from_policy(&self.settings.policy_document()).stricter(requested);
        let remaining = controls.remaining(time::OffsetDateTime::now_utc().unix_timestamp());
        let refused = match controls.validate() {
            Err(e) => Some(ConnectFailure::new(
                Stage::Route,
                ReasonCode::PolInvalid,
                e.to_string(),
            )),
            Ok(()) if remaining == Some(Duration::ZERO) => Some(ConnectFailure::new(
                Stage::Route,
                ReasonCode::SessionExpired,
                ReasonCode::SessionExpired.message(),
            )),
            Ok(()) => None,
        };
        if let Some(failure) = refused {
            emit(stage_event(1, failure.stage, failed_status(&failure)));
            closing_events(&failure).into_iter().for_each(emit);
            return Err(failure);
        }

        let prepared = self.prepare(profile_id).await;
        let (mut profile, gateway_pin, route) = match prepared {
            Ok(prepared) => prepared,
            Err(failure) => {
                emit(stage_event(1, failure.stage, failed_status(&failure)));
                closing_events(&failure).into_iter().for_each(emit);
                return Err(failure);
            }
        };
        let mode = match requested_mode(&profile.target, options.mode) {
            Ok(mode) => mode,
            Err(failure) => {
                emit(stage_event(1, failure.stage, failed_status(&failure)));
                closing_events(&failure).into_iter().for_each(emit);
                return Err(failure);
            }
        };
        emit(stage_event(1, Stage::Route, StageStatus::Succeeded));
        let mut record = audit(AuditKind::RouteDecided);
        record.route = Some(route);
        emit(ClientEvent::Audit(record));

        let via_gateway = route == Route::ViaGateway;
        let resolution =
            match credentials::resolve(&profile, via_gateway, &self.vault, self.prompt.as_ref())
                .await
            {
                Ok(resolution) => resolution,
                Err((namespace, code)) => {
                    let stage = match namespace {
                        Namespace::Gateway => Stage::Gateway,
                        // O resolvedor do RDP só devolve Host ou Gateway; SSH e CP têm fluxo próprio.
                        Namespace::Host
                        | Namespace::Ssh
                        | Namespace::CpDevice
                        | Namespace::CpToken
                        | Namespace::LanIdentity => Stage::Nla,
                    };
                    let failure = ConnectFailure::new(stage, code, code.message());
                    emit(stage_event(1, stage, failed_status(&failure)));
                    closing_events(&failure).into_iter().for_each(emit);
                    return Err(failure);
                }
            };
        self.apply_notes(&mut profile, &resolution.notes, &emit, &audit)
            .await;

        let (channels, local_channels) = plan_channels(
            &profile,
            &self.settings,
            options,
            self.engine.supports_camera(),
        );
        let mut request =
            build_request(&profile, &self.settings, resolution, via_gateway, channels);
        request.mode = mode;
        let device_layout = options
            .desktop
            .filter(|_| profile.display.dynamic_resolution)
            .map(|d| MonitorLayout::single(d.width.into(), d.height.into(), d.scale_percent));
        // Falha ao criar a pasta segue sem redireção de unidade: é o lado seguro. Motor que não
        // redireciona unidade nem cria a pasta.
        let transfer = if self.engine.supports_drive() {
            crate::transfer::TransferArea::prepare(
                &self.repo.root().join("transferencias"),
                &session_ref,
                self.settings.policy_document().file_transfer,
            )
            .unwrap_or_else(|e| {
                emit(ClientEvent::Warning {
                    code: ReasonCode::ProfileInvalid,
                    message: format!("pasta de troca indisponível: {e}"),
                });
                None
            })
        } else {
            None
        };
        let clipboard = if self.engine.supports_clipboard() {
            request.clipboard
        } else {
            ClipboardDirections::default()
        };
        if let Some(area) = &transfer {
            request.drive = Some(area.drive_share());
        }
        let watch_transfers = transfer.is_some();
        let microphone_barrier = if !self.settings.policy_document().microphone_in {
            Some(ChannelState::BlockedByPolicy)
        } else if !self.engine.supports_microphone() {
            Some(ChannelState::UnsupportedByEngine)
        } else {
            None
        };
        let ctx = Arc::new(SessionContext {
            session_ref,
            profile_id,
            engine_name,
            events,
            framebuffer: Arc::new(SharedFramebuffer::default()),
            repo: Arc::clone(&self.repo),
            prompt: Arc::clone(&self.prompt),
            allow_tofu: self.settings.allow_tofu(),
            profile: Mutex::new(profile),
            gateway_pin: Mutex::new(gateway_pin),
            local_channels,
            transfer: Mutex::new(transfer),
            clipboard,
            audin: AtomicBool::new(request.channels.audin),
            microphone_barrier,
            sound_volume: AtomicU8::new(FULL_VOLUME),
        });
        let (drops_tx, drops_rx) = mpsc::unbounded_channel();
        let layout = Arc::new(Mutex::new(device_layout));
        let runner = Runner {
            engine: Arc::clone(&self.engine),
            ctx: Arc::clone(&ctx),
            request,
            layout: Arc::clone(&layout),
            drops: drops_tx,
            via_gateway,
        };
        let handle = match runner.attempt(1, None).await {
            Ok(handle) => handle,
            Err(failure) => {
                closing_events(&failure)
                    .into_iter()
                    .for_each(|event| ctx.emit(event));
                return Err(failure);
            }
        };

        let slot = Arc::new(Mutex::new(Some(handle)));
        let mic_muted = Arc::new(AtomicBool::new(false));
        let hidden = Arc::new(AtomicBool::new(false));
        let (commands_tx, commands_rx) = mpsc::unbounded_channel();
        // Medido de novo: perguntas de credencial e de certificado podem ter levado minutos desde
        // a conferência do início, e o prazo absoluto não conta a partir da sessão aberta.
        let remaining = controls.remaining(time::OffsetDateTime::now_utc().unix_timestamp());
        let gate = Arc::new(SessionGate::new(controls, Instant::now(), remaining));
        let supervisor = Supervisor {
            runner,
            gate: Arc::clone(&gate),
            slot: Arc::clone(&slot),
            commands: commands_rx,
            drops: drops_rx,
            mic_muted: Arc::clone(&mic_muted),
            hidden: Arc::clone(&hidden),
            policy: self.reconnect,
            auto_reconnect: self.settings.auto_reconnect,
            attempt: 1,
            rng: fastrand::Rng::new(),
        };
        let task = tokio::spawn(supervisor.run());
        if watch_transfers {
            // Referência fraca: a varredura termina sozinha quando a sessão inteira acaba.
            let weak = Arc::downgrade(&ctx);
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(3));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tick.tick().await;
                    let Some(ctx) = weak.upgrade() else { break };
                    // Leitura e hash em disco, e a espera de um envio em curso, fora das threads do
                    // runtime, que também servem a sessão.
                    if tokio::task::spawn_blocking(move || ctx.reconcile_transfers())
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
        tokio::spawn(controls::watchdog(
            Arc::clone(&gate),
            Arc::new(ControlBridge {
                ctx: Arc::clone(&ctx),
                commands: commands_tx.downgrade(),
            }),
        ));
        Ok(Connection {
            ctx,
            slot,
            commands: commands_tx,
            mic_muted,
            hidden,
            gate,
            layout,
            task,
        })
    }

    async fn prepare(
        &self,
        profile_id: Uuid,
    ) -> Result<(ConnectionProfile, Option<String>, Route), ConnectFailure> {
        let repo = Arc::clone(&self.repo);
        let (profile, gateway_pin) = blocking(move || {
            Ok::<_, crate::profiles::RepoError>((
                repo.get(profile_id)?,
                repo.gateway_pin(profile_id)?,
            ))
        })
        .await
        .map_err(|e| {
            ConnectFailure::new(Stage::Route, ReasonCode::ProfileInvalid, e.to_string())
        })?;
        let network = self.network.clone().unwrap_or_else(NetworkSnapshot::detect);
        let decision = decide_route(
            profile.route,
            profile.gateway.is_some(),
            &self.settings,
            &network,
        )
        .map_err(|e| {
            ConnectFailure::new(Stage::Route, ReasonCode::GatewayRequired, e.to_string())
        })?;
        Ok((profile, gateway_pin, decision.route))
    }

    async fn apply_notes(
        &self,
        profile: &mut ConnectionProfile,
        notes: &[Note],
        emit: &impl Fn(ClientEvent),
        audit: &impl Fn(AuditKind) -> AuditRecord,
    ) {
        let mut host_account = None;
        let mut gateway_account = None;
        for note in notes {
            match note {
                Note::VaultUnavailable(detail) => {
                    emit(ClientEvent::Warning {
                        code: ReasonCode::VaultUnavailable,
                        message: detail.clone(),
                    });
                    emit(ClientEvent::Audit(audit(AuditKind::VaultUnavailable)));
                }
                Note::Saved(_) => emit(ClientEvent::Audit(audit(AuditKind::CredentialsSaved))),
                Note::AccountChanged(Namespace::Host, identity) => {
                    profile.host_account = Some(identity.clone());
                    host_account = Some(identity.clone());
                }
                Note::AccountChanged(Namespace::Gateway, identity) => {
                    if let Some(gateway) = profile.gateway.as_mut() {
                        gateway.account = Some(identity.clone());
                        gateway_account = Some(identity.clone());
                    }
                }
                Note::AccountChanged(
                    Namespace::Ssh
                    | Namespace::CpDevice
                    | Namespace::CpToken
                    | Namespace::LanIdentity,
                    _,
                ) => {}
            }
        }
        if host_account.is_some() || gateway_account.is_some() {
            let repo = Arc::clone(&self.repo);
            let id = profile.id;
            let saved = blocking(move || {
                update_stored(&repo, id, |stored| {
                    if host_account.is_some() {
                        stored.host_account = host_account;
                    }
                    if let (Some(identity), Some(gateway)) =
                        (gateway_account, stored.gateway.as_mut())
                    {
                        gateway.account = Some(identity);
                    }
                })
            })
            .await;
            if let Err(e) = saved {
                emit(ClientEvent::Warning {
                    code: ReasonCode::ProfileInvalid,
                    message: format!("conta informada não foi salva no perfil: {e}"),
                });
            }
        }
    }
}

fn stage_event(attempt: u32, stage: Stage, status: StageStatus) -> ClientEvent {
    ClientEvent::Stage {
        attempt,
        stage,
        status,
    }
}

/// A falha vem antes do `Closed` para quem só lê a fila de eventos (FFI) saber o motivo.
fn closing_events(failure: &ConnectFailure) -> [ClientEvent; 2] {
    [
        ClientEvent::ConnectFailed {
            failure: failure.clone(),
        },
        ClientEvent::Closed,
    ]
}

fn failed_status(failure: &ConnectFailure) -> StageStatus {
    StageStatus::Failed {
        code: failure.code,
        message: failure.message.clone(),
    }
}

/// Grava só o que a conexão aprendeu, sobre o perfil como está agora: a cópia da conexão é do início
/// dela, e gravá-la inteira desfaria edições feitas nesse meio tempo ou recriaria um perfil apagado.
fn update_stored(
    repo: &ProfileRepository,
    id: Uuid,
    change: impl FnOnce(&mut ConnectionProfile),
) -> Result<(), RepoError> {
    let mut stored = match repo.get(id) {
        Ok(profile) => profile,
        Err(RepoError::NotFound(_)) => return Ok(()),
        Err(e) => return Err(e),
    };
    change(&mut stored);
    repo.save(&stored)
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(work).await {
        Ok(value) => value,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

/// Canais pedidos ao servidor e os estados decididos localmente.
fn plan_channels(
    profile: &ConnectionProfile,
    settings: &ClientSettings,
    options: ConnectOptions,
    engine_camera: bool,
) -> (ChannelSet, Vec<(ChannelId, ChannelState)>) {
    let policy = settings.policy_document();
    let mut channels = ChannelSet {
        rdpgfx: true,
        ..ChannelSet::default()
    };
    let mut local = Vec::new();

    if profile.display.dynamic_resolution {
        channels.disp = true;
    } else {
        local.push((ChannelId::Disp, ChannelState::NotRequested));
    }

    match profile.audio.output {
        AudioOutput::Local if policy.audio_out => channels.rdpsnd = true,
        AudioOutput::Local => local.push((ChannelId::Rdpsnd, ChannelState::BlockedByPolicy)),
        AudioOutput::Remote | AudioOutput::Off => {
            local.push((ChannelId::Rdpsnd, ChannelState::NotRequested));
        }
    }

    if !profile.audio.microphone {
        local.push((ChannelId::Audin, ChannelState::NotRequested));
    } else if !policy.microphone_in {
        local.push((ChannelId::Audin, ChannelState::BlockedByPolicy));
    } else if options.mic_permission != MicPermission::Granted {
        local.push((ChannelId::Audin, ChannelState::NoOsPermission));
    } else {
        channels.audin = true;
    }

    if !profile.camera.enabled {
        local.push((ChannelId::Camera, ChannelState::NotRequested));
    } else if !policy.camera_in {
        local.push((ChannelId::Camera, ChannelState::BlockedByPolicy));
    } else if !engine_camera {
        local.push((ChannelId::Camera, ChannelState::UnsupportedByEngine));
    } else {
        channels.camera = true;
    }

    let wanted = profile.clipboard;
    let allowed = (wanted.client_to_host && policy.clipboard.client_to_host)
        || (wanted.host_to_client && policy.clipboard.host_to_client);
    if !(wanted.client_to_host || wanted.host_to_client) {
        local.push((ChannelId::Cliprdr, ChannelState::NotRequested));
    } else if !allowed {
        local.push((ChannelId::Cliprdr, ChannelState::BlockedByPolicy));
    } else {
        channels.cliprdr = true;
    }
    (channels, local)
}

fn build_request(
    profile: &ConnectionProfile,
    settings: &ClientSettings,
    resolution: Resolution,
    via_gateway: bool,
    channels: ChannelSet,
) -> ConnectRequest {
    let knobs = profile.network_profile.knobs();
    let (width, height) = desktop_size(profile, knobs.max_resolution_scale_percent);
    let Resolution { host, gateway, .. } = resolution;
    let mut request = ConnectRequest::new(profile.target.host.clone(), profile.target.port, host);
    request.knobs = knobs;
    request.channels = channels;
    // A câmera escolhida só segue quando o canal dela segue.
    request.camera = (profile.camera.device.clone())
        .filter(|_| channels.camera)
        .map(CameraChoice);
    // O motor recebe as direções já cruzadas com a política e as aplica de novo no canal.
    let policy = settings.clipboard_policy();
    request.clipboard = ClipboardDirections {
        client_to_host: profile.clipboard.client_to_host && policy.client_to_host,
        host_to_client: profile.clipboard.host_to_client && policy.host_to_client,
    };
    request.desktop = DesktopSpec {
        width,
        height,
        scale_percent: profile.display.scale_percent,
    };
    request.client_name = settings.client_name.clone();
    request.allow_tls_login = profile.system_login;
    request.gateway = match (via_gateway, &profile.gateway, gateway) {
        (true, Some(config), Some(credentials)) => Some(GatewayRequest {
            host: config.host.clone(),
            port: config.port,
            transport: config.transport,
            credentials,
        }),
        _ => None,
    };
    request
}

/// O modo do perfil vai no pedido também quando é o único: o endpoint pode oferecer outros, e sem pedido o
/// servidor daria o padrão dele, o privado, a quem marcou só o compartilhado (T-266). `Auto` não pede nada.
/// Recusar aqui evita pedir a senha para uma conexão que o servidor recusaria (T-255).
fn requested_mode(
    target: &Target,
    chosen: Option<SessionMode>,
) -> Result<Option<SessionMode>, ConnectFailure> {
    match chosen {
        Some(mode) if !mode.is_endpoint_mode() || !target.offers(mode) => Err(ConnectFailure::new(
            Stage::Route,
            ReasonCode::BackendModeUnavailable,
            format!("o perfil não oferece o modo {mode}"),
        )),
        Some(mode) => Ok(Some(mode)),
        None => Ok(target.mode.is_endpoint_mode().then_some(target.mode)),
    }
}

/// O perfil "Economia" reduz a resolução pedida e o cliente escala na tela.
fn desktop_size(profile: &ConnectionProfile, scale_percent: u8) -> (u16, u16) {
    let scale =
        |value: u32| (value.saturating_mul(u32::from(scale_percent)) / 100).clamp(200, 8192);
    let width = scale(profile.display.width.unwrap_or(1280)) & !1;
    let height = scale(profile.display.height.unwrap_or(800));
    (
        u16::try_from(width).unwrap_or(8192),
        u16::try_from(height).unwrap_or(8192),
    )
}

/// Estado compartilhado pelas tentativas de uma mesma conexão.
struct SessionContext {
    session_ref: String,
    profile_id: Uuid,
    engine_name: &'static str,
    events: EventSender,
    framebuffer: Arc<SharedFramebuffer>,
    repo: Arc<ProfileRepository>,
    prompt: Arc<dyn UserPrompt>,
    allow_tofu: bool,
    profile: Mutex<ConnectionProfile>,
    gateway_pin: Mutex<Option<String>>,
    local_channels: Vec<(ChannelId, ChannelState)>,
    transfer: Mutex<Option<crate::transfer::TransferArea>>,
    /// Direções do clipboard cruzadas com a política e com o motor.
    clipboard: ClipboardDirections,
    /// O microfone vai no pedido das próximas tentativas; muda com `Connection::enable_microphone`.
    audin: AtomicBool,
    /// O que impede o microfone mesmo com a permissão do sistema: a política ou o motor.
    microphone_barrier: Option<ChannelState>,
    /// Vale também para as reconexões: a ligação telefônica não acaba porque a rede caiu.
    sound_volume: AtomicU8,
}

const FULL_VOLUME: u8 = 100;

impl SessionContext {
    fn emit(&self, event: ClientEvent) {
        let _ = self.events.send(event);
    }

    fn audit_transfer(&self, record: crate::transfer::TransferRecord) {
        let kind = match (&record.violation, record.direction) {
            (Some(_), _) => AuditKind::FileRefused,
            (None, everydesk_core::transfer::TransferDirection::ClientToHost) => {
                AuditKind::FileSent
            }
            (None, everydesk_core::transfer::TransferDirection::HostToClient) => {
                AuditKind::FileReceived
            }
        };
        self.audit(kind, 1, |r| r.transfer = Some(record));
    }

    fn reconcile_transfers(&self) {
        let records = match lock(&self.transfer).as_mut() {
            Some(area) => area.reconcile(),
            None => return,
        };
        records.into_iter().for_each(|r| self.audit_transfer(r));
    }

    fn channel_changed(&self, attempt: u32, channel: ChannelId, state: ChannelState) {
        self.audit(AuditKind::ChannelChanged, attempt, |r| {
            r.channel = Some(channel)
        });
        self.emit(ClientEvent::ChannelState { channel, state });
    }

    fn audit(&self, kind: AuditKind, attempt: u32, fill: impl FnOnce(&mut AuditRecord)) {
        let mut record = AuditRecord::new(
            kind,
            &self.session_ref,
            self.profile_id,
            self.engine_name,
            attempt,
        );
        fill(&mut record);
        self.emit(ClientEvent::Audit(record));
    }

    fn policy_for(&self, target: CertTarget) -> everydesk_core::cert::CertPolicy {
        match target {
            CertTarget::Host => lock(&self.profile).cert_policy.clone(),
            CertTarget::Gateway => certs::gateway_policy(lock(&self.gateway_pin).clone()),
        }
    }

    /// A fixação vale já para esta sessão e para as reconexões, mesmo que gravar falhe.
    async fn persist_pin(&self, target: CertTarget, sha256: &str) {
        let repo = Arc::clone(&self.repo);
        let result = match target {
            CertTarget::Host => {
                let policy = everydesk_core::cert::CertPolicy::Pinned {
                    sha256: sha256.to_owned(),
                };
                lock(&self.profile).cert_policy = policy.clone();
                let id = self.profile_id;
                blocking(move || update_stored(&repo, id, |stored| stored.cert_policy = policy))
                    .await
            }
            CertTarget::Gateway => {
                *lock(&self.gateway_pin) = Some(sha256.to_owned());
                let (id, sha) = (self.profile_id, sha256.to_owned());
                blocking(move || repo.set_gateway_pin(id, &sha)).await
            }
        };
        if let Err(e) = result {
            self.emit(ClientEvent::Warning {
                code: ReasonCode::ProfileInvalid,
                message: format!("fixação vale só para esta sessão: {e}"),
            });
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// O vigia dos controles avisa e encerra pela mesma fila de comandos da UI. A referência fraca
/// preserva a regra de que soltar a `Connection` encerra a sessão.
struct ControlBridge {
    ctx: Arc<SessionContext>,
    commands: mpsc::WeakUnboundedSender<Command>,
}

impl ControlSink for ControlBridge {
    fn warn(&self, code: ReasonCode, message: String) {
        self.ctx
            .audit(AuditKind::SessionExpiring, 0, |r| r.code = Some(code));
        self.ctx.emit(ClientEvent::Warning { code, message });
    }

    fn end(&self, code: ReasonCode) {
        let kind = if code == ReasonCode::SessionIdle {
            AuditKind::SessionIdle
        } else {
            AuditKind::SessionExpired
        };
        self.ctx.audit(kind, 0, |r| r.code = Some(code));
        self.ctx.emit(ClientEvent::Warning {
            code,
            message: code.message().to_owned(),
        });
        if let Some(commands) = self.commands.upgrade() {
            let _ = commands.send(Command::Disconnect);
        }
    }
}

struct AttemptCallbacks {
    ctx: Arc<SessionContext>,
    attempt: u32,
    current: Mutex<Stage>,
    certificate: Mutex<Option<CertificateIssue>>,
    diagnostics: Mutex<Diagnostics>,
    /// Última forma enviada à UI: servidores repetem o mesmo ponteiro a cada atualização.
    cursor: Mutex<Option<RemoteCursor>>,
    drops: mpsc::UnboundedSender<(u32, DisconnectReason)>,
}

impl AttemptCallbacks {
    fn begin(&self, via_gateway: bool) {
        if via_gateway {
            self.start(Stage::Gateway);
        } else {
            self.ctx.emit(stage_event(
                self.attempt,
                Stage::Gateway,
                StageStatus::Skipped,
            ));
            self.start(Stage::Tls);
        }
    }

    fn start(&self, stage: Stage) {
        *lock(&self.current) = stage;
        self.ctx
            .emit(stage_event(self.attempt, stage, StageStatus::Started));
    }

    fn advance(&self, done: Stage, next: Option<Stage>) {
        self.ctx
            .emit(stage_event(self.attempt, done, StageStatus::Succeeded));
        self.ctx
            .audit(AuditKind::StageSucceeded, self.attempt, |r| {
                r.stage = Some(done)
            });
        if let Some(next) = next {
            self.start(next);
        }
    }

    fn current_stage(&self) -> Stage {
        *lock(&self.current)
    }
}

#[async_trait]
impl EngineCallbacks for AttemptCallbacks {
    async fn verify_certificate(&self, cert: &PeerCertificate, ctx: &CertContext) -> CertVerdict {
        let policy = self.ctx.policy_for(ctx.target);
        let outcome = certs::evaluate(
            &policy,
            cert,
            ctx,
            self.ctx.allow_tofu,
            self.ctx.profile_id,
            self.ctx.prompt.as_ref(),
        )
        .await;
        match outcome {
            CertOutcome::Accept { pinned_now: None } => CertVerdict::Accept,
            CertOutcome::Accept {
                pinned_now: Some(sha256),
            } => {
                self.ctx.persist_pin(ctx.target, &sha256).await;
                self.ctx
                    .audit(AuditKind::CertificatePinned, self.attempt, |r| {
                        r.cert_sha256 = Some(sha256.clone());
                    });
                self.ctx.emit(ClientEvent::CertificatePinned {
                    target: ctx.target,
                    sha256: everydesk_core::cert::format_fingerprint(&sha256),
                });
                CertVerdict::Accept
            }
            CertOutcome::Reject { code, issue } => {
                *lock(&self.certificate) = Some(issue.clone());
                self.ctx
                    .audit(AuditKind::CertificateRejected, self.attempt, |r| {
                        r.code = Some(code);
                        r.cert_sha256 = Some(cert.sha256.clone());
                    });
                self.ctx
                    .emit(ClientEvent::CertificateRejected { code, issue });
                CertVerdict::Reject(code)
            }
        }
    }

    fn on_stage(&self, stage: EngineStage) {
        match stage {
            EngineStage::Gateway => self.advance(Stage::Gateway, Some(Stage::Tls)),
            EngineStage::Transport => {}
            EngineStage::Tls => self.advance(Stage::Tls, Some(Stage::Nla)),
            EngineStage::Nla => self.advance(Stage::Nla, Some(Stage::Channels)),
            EngineStage::Channels => {
                let records = self.ctx.audin.load(Ordering::SeqCst);
                for (channel, state) in &self.ctx.local_channels {
                    if !(records && *channel == ChannelId::Audin) {
                        self.on_channel_state(*channel, state.clone());
                    }
                }
                self.advance(Stage::Channels, Some(Stage::Session));
            }
            EngineStage::Active => self.advance(Stage::Session, None),
        }
    }

    fn on_frame(&self, update: FrameUpdate) {
        if self.ctx.framebuffer.apply(&update) {
            self.ctx.emit(ClientEvent::FrameReady { seq: update.seq });
        }
    }

    fn on_channel_state(&self, channel: ChannelId, state: ChannelState) {
        self.ctx.channel_changed(self.attempt, channel, state);
    }

    fn on_sound(&self, playing: bool) {
        self.ctx.emit(ClientEvent::SoundPlaying { playing });
    }

    fn on_metrics(&self, metrics: EngineMetrics) {
        let diagnosis = lock(&self.diagnostics).push(metrics.clone());
        self.ctx.emit(ClientEvent::Metrics { metrics, diagnosis });
    }

    fn on_clipboard_text(&self, text: String) {
        // O motor já filtra pela direção; a regra vale de novo antes de o texto chegar à UI.
        if self.ctx.clipboard.host_to_client {
            self.ctx.emit(ClientEvent::ClipboardText {
                text: ClipboardText::new(text),
            });
        }
    }

    fn on_cursor(&self, cursor: RemoteCursor) {
        // O `rdpd` esconde o cursor com um ponteiro transparente: o `ironrdp-server` não envia o
        // ponteiro escondido do protocolo.
        let cursor = match cursor {
            RemoteCursor::Image(image) if image.is_invisible() => RemoteCursor::Hidden,
            other => other,
        };
        let mut last = lock(&self.cursor);
        if last.as_ref() != Some(&cursor) {
            *last = Some(cursor.clone());
            self.ctx.emit(ClientEvent::Cursor { cursor });
        }
    }

    fn on_remote_monitors(&self, monitors: Vec<Monitor>) {
        self.ctx.emit(ClientEvent::RemoteMonitors { monitors });
    }

    fn on_disconnect(&self, reason: DisconnectReason) {
        let _ = self.drops.send((self.attempt, reason));
    }
}

fn failure_code(error: &ConnectError) -> ReasonCode {
    match error {
        ConnectError::CertificateRejected(code) | ConnectError::Auth(code) => *code,
        ConnectError::Gateway { code, .. } => *code,
        ConnectError::Resolve(_) => ReasonCode::NameResolution,
        ConnectError::Network(_) => ReasonCode::NetUnreachable,
        ConnectError::Timeout => ReasonCode::NetTimeout,
        ConnectError::Tls(_) | ConnectError::Protocol(_) => ReasonCode::Protocol,
        ConnectError::Negotiation(_) => ReasonCode::NegotiationRefused,
        ConnectError::Unsupported(_) => ReasonCode::EngineUnsupported,
        ConnectError::Cancelled => ReasonCode::Cancelled,
    }
}

/// Executa tentativas com o mesmo pedido; guarda a credencial em memória (`Zeroizing`) só
/// enquanto a conexão existe, porque o IronRDP não tem cookie de reconexão (ARC).
struct Runner {
    engine: Arc<dyn RdpEngine>,
    ctx: Arc<SessionContext>,
    request: ConnectRequest,
    /// Último tamanho pedido pela janela; `None` até a primeira medida.
    layout: Arc<Mutex<Option<MonitorLayout>>>,
    drops: mpsc::UnboundedSender<(u32, DisconnectReason)>,
    via_gateway: bool,
}

impl Runner {
    /// Depois que a janela informou um tamanho, toda tentativa (reconexão automática, manual ou por
    /// redimensionamento) pede esse tamanho, e não o do perfil, e o anuncia pelo `disp`.
    fn request_for_attempt(&self) -> ConnectRequest {
        let mut request = self.request.clone();
        request.channels.audin = self.ctx.audin.load(Ordering::SeqCst);
        let monitor = lock(&self.layout)
            .as_ref()
            .and_then(|l| l.monitors.first().copied());
        if let Some(monitor) = monitor {
            // Mesma redução do perfil "Economia" que o tamanho inicial recebe.
            let percent = u32::from(request.knobs.max_resolution_scale_percent);
            let fit = |value: u32| (value.saturating_mul(percent) / 100).clamp(200, 8192);
            request.desktop = DesktopSpec {
                width: u16::try_from(fit(monitor.width) & !1).unwrap_or(8192),
                height: u16::try_from(fit(monitor.height)).unwrap_or(8192),
                scale_percent: monitor.scale_percent,
            };
            request.announce_layout = true;
        }
        request
    }

    async fn attempt(
        &self,
        attempt: u32,
        limit: Option<Duration>,
    ) -> Result<Arc<dyn SessionHandle>, ConnectFailure> {
        let callbacks = Arc::new(AttemptCallbacks {
            ctx: Arc::clone(&self.ctx),
            attempt,
            current: Mutex::new(Stage::Gateway),
            certificate: Mutex::new(None),
            diagnostics: Mutex::new(Diagnostics::default()),
            cursor: Mutex::new(None),
            drops: self.drops.clone(),
        });
        callbacks.begin(self.via_gateway);
        let connect = self.engine.connect(
            self.request_for_attempt(),
            Arc::clone(&callbacks) as Arc<dyn EngineCallbacks>,
        );
        let result = match limit {
            Some(limit) => tokio::time::timeout(limit, connect)
                .await
                .unwrap_or(Err(ConnectError::Timeout)),
            None => connect.await,
        };
        match result {
            Ok(handle) => {
                self.ctx.emit(ClientEvent::Connected { attempt });
                self.ctx
                    .audit(AuditKind::SessionEstablished, attempt, |_| {});
                Ok(Arc::from(handle))
            }
            Err(error) => {
                let stage = callbacks.current_stage();
                let code = failure_code(&error);
                let failure = ConnectFailure {
                    stage,
                    code,
                    message: error.to_string(),
                    certificate: lock(&callbacks.certificate).take().map(Box::new),
                    retryable: error.is_retryable(),
                };
                self.ctx
                    .emit(stage_event(attempt, stage, failed_status(&failure)));
                self.ctx.audit(AuditKind::StageFailed, attempt, |r| {
                    r.stage = Some(stage);
                    r.code = Some(code);
                });
                Err(failure)
            }
        }
    }
}

#[derive(Debug)]
enum Command {
    Disconnect,
    ReconnectNow,
    /// O servidor não muda a resolução de uma sessão aberta: reconectar no tamanho novo.
    ResizeReconnect,
    /// O canal do microfone é combinado na conexão: refazê-la com o pedido novo.
    Renegotiate,
}

/// O que acordou a supervisão com a sessão de pé.
enum Wake {
    Dropped(DisconnectReason),
    Stopped,
    Resize,
    Renegotiate,
}

/// A janela costuma mudar várias vezes num arrasto; só reconecta depois que ela para.
const RESIZE_SETTLE: Duration = Duration::from_millis(800);

enum Recovery {
    Reconnected,
    GaveUp,
    Stopped,
}

struct Supervisor {
    runner: Runner,
    gate: Arc<SessionGate>,
    slot: Arc<Mutex<Option<Arc<dyn SessionHandle>>>>,
    commands: mpsc::UnboundedReceiver<Command>,
    drops: mpsc::UnboundedReceiver<(u32, DisconnectReason)>,
    mic_muted: Arc<AtomicBool>,
    hidden: Arc<AtomicBool>,
    policy: ReconnectPolicy,
    auto_reconnect: bool,
    attempt: u32,
    rng: fastrand::Rng,
}

impl Supervisor {
    async fn run(mut self) {
        self.supervise().await;
        *lock(&self.slot) = None;
        self.runner
            .ctx
            .audit(AuditKind::SessionEnded, self.attempt, |_| {});
        self.runner.ctx.emit(ClientEvent::Closed);
        self.gate.mark_closed();
    }

    async fn supervise(&mut self) {
        loop {
            let replaced = match self.wait_for_drop().await {
                Wake::Stopped => return,
                Wake::Dropped(reason) => Err(reason),
                Wake::Resize => self.reconnect_for_resize().await,
                Wake::Renegotiate => self.renegotiate().await,
            };
            let recovery = match replaced {
                Ok(recovery) => recovery,
                Err(reason) => {
                    *lock(&self.slot) = None;
                    let recover = reason.is_recoverable() && self.auto_reconnect;
                    self.runner.ctx.emit(ClientEvent::Disconnected {
                        reason,
                        will_reconnect: recover,
                    });
                    if !recover {
                        return;
                    }
                    self.recover(Some(self.policy.attempt_timeout)).await
                }
            };
            match recovery {
                Recovery::Reconnected => {}
                Recovery::Stopped => return,
                Recovery::GaveUp => {
                    if !self.wait_for_manual_reconnect().await {
                        return;
                    }
                }
            }
        }
    }

    async fn wait_for_drop(&mut self) -> Wake {
        loop {
            tokio::select! {
                Some((attempt, reason)) = self.drops.recv() => {
                    if attempt == self.attempt {
                        return Wake::Dropped(reason);
                    }
                }
                command = self.commands.recv() => match command {
                    Some(Command::ReconnectNow) => {}
                    Some(Command::ResizeReconnect) => return Wake::Resize,
                    Some(Command::Renegotiate) => return Wake::Renegotiate,
                    Some(Command::Disconnect) | None => {
                        self.stop_session().await;
                        return Wake::Stopped;
                    }
                },
            }
        }
    }

    /// O KRdp cria a tela virtual só na conexão e depois apenas escala o vídeo: espera a janela
    /// parar de mudar e reconecta no tamanho novo, sem a sequência de bloqueio do fim de sessão.
    async fn reconnect_for_resize(&mut self) -> Result<Recovery, DisconnectReason> {
        loop {
            tokio::select! {
                () = tokio::time::sleep(RESIZE_SETTLE) => break,
                Some((attempt, reason)) = self.drops.recv() => {
                    if attempt == self.attempt {
                        return Err(reason);
                    }
                }
                command = self.commands.recv() => match command {
                    Some(Command::ResizeReconnect) => {}
                    Some(Command::ReconnectNow | Command::Renegotiate) => break,
                    Some(Command::Disconnect) | None => {
                        self.stop_session().await;
                        return Ok(Recovery::Stopped);
                    }
                },
            }
        }
        let monitor = lock(&self.runner.layout)
            .as_ref()
            .and_then(|l| l.monitors.first().copied());
        if let Some(m) = monitor {
            self.runner.ctx.emit(ClientEvent::ResolutionChanging {
                width: m.width,
                height: m.height,
            });
        }
        self.replace_session().await
    }

    async fn renegotiate(&mut self) -> Result<Recovery, DisconnectReason> {
        self.runner.ctx.emit(ClientEvent::Reconnecting {
            attempt: 1,
            delay_ms: 0,
        });
        self.replace_session().await
    }

    /// Troca a sessão por outra com o pedido de agora; o erro é uma queda comum, para a reconexão automática.
    async fn replace_session(&mut self) -> Result<Recovery, DisconnectReason> {
        let started = Instant::now();
        self.close_current().await;
        match self.try_connect(Some(self.policy.attempt_timeout)).await {
            Ok(()) => Ok(Recovery::Reconnected),
            Err(failure) if !failure.retryable => Ok(self.give_up(1, started, Some(failure))),
            Err(failure) => Err(DisconnectReason::NetworkLost {
                detail: failure.message,
            }),
        }
    }

    /// Espera o motor confirmar o encerramento para canais e dispositivos serem liberados antes
    /// do evento final; um motor travado não segura a UI por mais de 5 s.
    async fn stop_session(&mut self) {
        let handle = lock(&self.slot).clone();
        if let Some(handle) = handle
            && self.gate.lock_on_disconnect()
        {
            for event in controls::lock_sequence() {
                handle.send_input(event);
            }
            self.runner
                .ctx
                .audit(AuditKind::RemoteLocked, self.attempt, |_| {});
            // O motor envia input de forma assíncrona: dá tempo de a sequência sair antes do fim.
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let reason = self
            .close_current()
            .await
            .unwrap_or(DisconnectReason::UserRequested);
        self.runner.ctx.emit(ClientEvent::Disconnected {
            reason,
            will_reconnect: false,
        });
    }

    /// Encerra a tentativa atual; devolve o motivo confirmado pelo motor, se veio a tempo.
    async fn close_current(&mut self) -> Option<DisconnectReason> {
        let handle = lock(&self.slot).take()?;
        handle.disconnect();
        let current = self.attempt;
        let drops = &mut self.drops;
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some((attempt, reason)) = drops.recv().await {
                if attempt == current {
                    return Some(reason);
                }
            }
            None
        })
        .await
        .ok()
        .flatten()
    }

    async fn recover(&mut self, attempt_timeout: Option<Duration>) -> Recovery {
        let started = Instant::now();
        let mut tries = 0u32;
        let mut last = None;
        loop {
            let delay = self.policy.delay(tries, &mut self.rng);
            if started.elapsed() + delay >= self.policy.budget {
                return self.give_up(tries, started, last);
            }
            self.runner.ctx.emit(ClientEvent::Reconnecting {
                attempt: tries + 1,
                delay_ms: u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            });
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                command = self.commands.recv() => match command {
                    // Redimensionar ou ligar o microfone durante a espera só antecipa a tentativa, que já leva o
                    // pedido novo.
                    Some(
                        Command::ReconnectNow | Command::ResizeReconnect | Command::Renegotiate,
                    ) => {}
                    Some(Command::Disconnect) | None => {
                        self.runner.ctx.emit(ClientEvent::Disconnected {
                            reason: DisconnectReason::UserRequested,
                            will_reconnect: false,
                        });
                        return Recovery::Stopped;
                    }
                },
            }
            tries += 1;
            let remaining = self.policy.budget.saturating_sub(started.elapsed());
            match self
                .try_connect(attempt_timeout.map(|limit| limit.min(remaining)))
                .await
            {
                Ok(()) => return Recovery::Reconnected,
                // Credencial ou certificado recusados não melhoram insistindo: volta para a pessoa.
                Err(failure) if !failure.retryable => {
                    return self.give_up(tries, started, Some(failure));
                }
                Err(failure) => last = Some(failure),
            }
        }
    }

    fn give_up(&self, tries: u32, started: Instant, failure: Option<ConnectFailure>) -> Recovery {
        self.runner
            .ctx
            .audit(AuditKind::ReconnectGaveUp, self.attempt, |_| {});
        self.runner.ctx.emit(ClientEvent::ReconnectGaveUp {
            attempts: tries,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            failure,
        });
        Recovery::GaveUp
    }

    async fn try_connect(&mut self, limit: Option<Duration>) -> Result<(), ConnectFailure> {
        // Acesso vencido não volta por reconexão, nem automática nem manual.
        if self.gate.expired(Instant::now()) {
            return Err(ConnectFailure::new(
                Stage::Route,
                ReasonCode::SessionExpired,
                ReasonCode::SessionExpired.message(),
            ));
        }
        let attempt = self.attempt + 1;
        self.attempt = attempt;
        self.runner
            .ctx
            .audit(AuditKind::ReconnectAttempt, attempt, |_| {});
        let handle = self.runner.attempt(attempt, limit).await?;
        if self.runner.ctx.audin.load(Ordering::SeqCst) && self.mic_muted.load(Ordering::SeqCst) {
            handle.set_mic_enabled(false);
        }
        // Com a trava na mão: um `set_visible` ou volume simultâneo sai depois deste, e a imagem não fica parada
        // com o app de volta.
        let mut slot = lock(&self.slot);
        let volume = self.runner.ctx.sound_volume.load(Ordering::SeqCst);
        if volume != FULL_VOLUME {
            handle.set_sound_volume(volume);
        }
        if self.hidden.load(Ordering::SeqCst) {
            handle.set_visible(false);
        }
        *slot = Some(handle);
        Ok(())
    }

    async fn wait_for_manual_reconnect(&mut self) -> bool {
        loop {
            match self.commands.recv().await {
                // Insiste como a automática, porque na volta do app a rede do celular pode demorar a subir; cada
                // tentativa sem prazo próprio, para o caminho lento que passa dele.
                Some(Command::ReconnectNow) => match self.recover(None).await {
                    Recovery::Reconnected => return true,
                    Recovery::Stopped => return false,
                    Recovery::GaveUp => {}
                },
                // Sem sessão não há o que refazer; a reconexão manual já leva o pedido novo.
                Some(Command::ResizeReconnect | Command::Renegotiate) => {}
                Some(Command::Disconnect) | None => return false,
            }
        }
    }
}

/// Teto do texto enviado ao host, o mesmo que o motor aceita do host.
pub const MAX_CLIPBOARD_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClipboardRefused {
    #[error("a política não permite enviar texto ao computador remoto")]
    Blocked,
    #[error("texto acima de 4 MB")]
    TooLarge,
    #[error("canal de área de transferência indisponível nesta sessão")]
    Unavailable,
}

/// O que a sessão permite com área de transferência e arquivos, cruzado com a política e o motor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionFeatures {
    pub clipboard_to_host: bool,
    pub clipboard_from_host: bool,
    /// Onde chegam os arquivos do host; ausente com a transferência desligada.
    pub transfer_folder: Option<std::path::PathBuf>,
    pub send_files: bool,
    pub receive_files: bool,
}

/// Envio de arquivo pela pasta de troca de uma sessão (`Connection::file_sender`).
#[derive(Clone)]
pub struct FileSender(Arc<SessionContext>);

impl fmt::Debug for FileSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSender")
            .field("session_ref", &self.0.session_ref)
            .finish()
    }
}

impl FileSender {
    pub fn send(
        &self,
        source: &std::path::Path,
    ) -> std::io::Result<crate::transfer::TransferRecord> {
        let record = match lock(&self.0.transfer).as_mut() {
            Some(area) => area.send(source)?,
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "transferência de arquivos desligada pela política",
                ));
            }
        };
        self.0.audit_transfer(record.clone());
        Ok(record)
    }
}

/// Conexão ativa (ou se recuperando). Soltar o valor encerra a sessão.
pub struct Connection {
    ctx: Arc<SessionContext>,
    slot: Arc<Mutex<Option<Arc<dyn SessionHandle>>>>,
    commands: mpsc::UnboundedSender<Command>,
    mic_muted: Arc<AtomicBool>,
    hidden: Arc<AtomicBool>,
    gate: Arc<SessionGate>,
    layout: Arc<Mutex<Option<MonitorLayout>>>,
    task: JoinHandle<()>,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("session_ref", &self.ctx.session_ref)
            .field("profile_id", &self.ctx.profile_id)
            .field("active", &self.is_active())
            .finish_non_exhaustive()
    }
}

impl Connection {
    /// Pseudônimo da sessão usado em eventos e auditoria.
    pub fn session_ref(&self) -> &str {
        &self.ctx.session_ref
    }

    pub fn profile_id(&self) -> Uuid {
        self.ctx.profile_id
    }

    pub fn framebuffer(&self) -> Arc<SharedFramebuffer> {
        Arc::clone(&self.ctx.framebuffer)
    }

    /// Falso durante a reconexão: input enviado nesse intervalo é descartado de propósito,
    /// para não aplicar teclas atrasadas numa sessão que voltou.
    pub fn is_active(&self) -> bool {
        lock(&self.slot).is_some()
    }

    fn current(&self) -> Option<Arc<dyn SessionHandle>> {
        lock(&self.slot).clone()
    }

    /// Passa pelos controles da sessão: o bloqueio vale para qualquer chamador.
    pub fn send_input(&self, event: InputEvent) {
        match self.gate.admit(&event, Instant::now()) {
            Admission::Allow => {
                if let Some(handle) = self.current() {
                    handle.send_input(event);
                }
            }
            Admission::Block {
                category,
                first,
                view_only,
            } => {
                if first {
                    let code = if view_only {
                        ReasonCode::ViewOnly
                    } else {
                        ReasonCode::InputBlocked
                    };
                    self.ctx
                        .audit(AuditKind::InputBlocked, 0, |r| r.code = Some(code));
                    self.ctx.emit(ClientEvent::Warning {
                        code,
                        message: format!("{} ({})", code.message(), category.label()),
                    });
                }
            }
        }
    }

    /// Controles efetivos: política do cliente combinada com o acesso concedido.
    pub fn controls(&self) -> SessionControls {
        self.gate.controls()
    }

    pub fn view_only(&self) -> bool {
        self.gate.view_only()
    }

    /// Somente visualização por escolha da pessoa; o imposto pela política não pode ser desligado.
    pub fn set_view_only(&self, on: bool) -> Result<(), ReasonCode> {
        if !self.gate.set_user_view_only(on)? {
            return Ok(());
        }
        if on && let Some(handle) = self.current() {
            // Tecla segurada no momento da troca ficaria presa no host.
            handle.send_input(InputEvent::ReleaseAll);
        }
        let kind = if on {
            AuditKind::ViewOnlyEnabled
        } else {
            AuditKind::ViewOnlyDisabled
        };
        self.ctx.audit(kind, 0, |_| {});
        Ok(())
    }

    /// O tamanho fica guardado para as próximas tentativas; durante uma reconexão, só ele muda. Sem
    /// resolução dinâmica, o perfil fixa o tamanho, inclusive nas reconexões, e a tela só escala a imagem.
    pub fn resize(&self, layout: MonitorLayout) {
        if !lock(&self.ctx.profile).display.dynamic_resolution {
            return;
        }
        *lock(&self.layout) = Some(layout.clone());
        let Some(handle) = self.current() else {
            return;
        };
        if handle.resize_needs_reconnect() {
            let _ = self.commands.send(Command::ResizeReconnect);
        } else {
            handle.resize(layout);
        }
    }

    pub fn microphone_muted(&self) -> bool {
        self.mic_muted.load(Ordering::SeqCst)
    }

    /// Mudo libera o dispositivo e mantém o canal `audin` aberto; o estado vale
    /// também para as reconexões.
    pub fn set_mic_muted(&self, muted: bool) {
        if self.mic_muted.swap(muted, Ordering::SeqCst) == muted {
            return;
        }
        if self.ctx.audin.load(Ordering::SeqCst)
            && let Some(handle) = self.current()
        {
            handle.set_mic_enabled(!muted);
        }
        let kind = if muted {
            AuditKind::MicrophoneMuted
        } else {
            AuditKind::MicrophoneUnmuted
        };
        self.ctx.audit(kind, 0, |_| {});
        self.ctx.emit(ClientEvent::MicrophoneMuted { muted });
    }

    /// Liga o microfone, também numa sessão que não o pediu: ela é refeita com a credencial que já está na
    /// memória, e a escolha fica no perfil. Sem a permissão do sistema, ou com a política ou o motor impedindo,
    /// só o estado do canal muda. Grava o perfil em disco.
    pub fn enable_microphone(&self, permission: MicPermission) {
        let refusal = self.ctx.microphone_barrier.clone().or_else(|| {
            (permission != MicPermission::Granted).then_some(ChannelState::NoOsPermission)
        });
        if let Some(state) = refusal {
            self.ctx.channel_changed(0, ChannelId::Audin, state);
            return;
        }
        self.set_mic_muted(false);
        if self.ctx.audin.swap(true, Ordering::SeqCst) {
            return;
        }
        let saved = update_stored(&self.ctx.repo, self.ctx.profile_id, |stored| {
            stored.audio.microphone = true;
        });
        if let Err(e) = saved {
            self.ctx.emit(ClientEvent::Warning {
                code: ReasonCode::ProfileInvalid,
                message: format!("o microfone fica ligado só nesta sessão: {e}"),
            });
        }
        let _ = self.commands.send(Command::Renegotiate);
    }

    /// Volume do som do host neste aparelho, em porcentagem: numa ligação telefônica ele cala, e a sessão segue.
    pub fn set_sound_volume(&self, percent: u8) {
        let slot = lock(&self.slot);
        self.ctx.sound_volume.store(percent, Ordering::SeqCst);
        if let Some(handle) = &*slot {
            handle.set_sound_volume(percent);
        }
    }

    /// App fora da tela (minimizado no celular): o host para de mandar a imagem, sem derrubar a conexão. O
    /// estado vale também para as reconexões.
    pub fn set_visible(&self, visible: bool) {
        if self.hidden.swap(!visible, Ordering::SeqCst) != visible {
            return;
        }
        if let Some(handle) = &*lock(&self.slot) {
            handle.set_visible(visible);
        }
    }

    pub fn disconnect(&self) {
        let _ = self.commands.send(Command::Disconnect);
    }

    /// Reconexão manual depois que a automática desistiu; durante o backoff, antecipa a tentativa.
    pub fn reconnect_now(&self) {
        let _ = self.commands.send(Command::ReconnectNow);
    }

    pub fn is_closed(&self) -> bool {
        self.task.is_finished()
    }

    /// Encerra e espera o fim: canais fechados e dispositivos liberados.
    pub async fn close(self) {
        self.disconnect();
        self.wait_closed().await;
    }

    /// Envia um arquivo ao host pela pasta de troca (T-501), conferido pela política antes da cópia.
    pub fn send_file(
        &self,
        source: &std::path::Path,
    ) -> std::io::Result<crate::transfer::TransferRecord> {
        self.file_sender().send(source)
    }

    /// Enviador que não prende a conexão: quem guarda várias conexões atrás de uma trava solta a
    /// trava antes da cópia, que pode levar minutos.
    pub fn file_sender(&self) -> FileSender {
        FileSender(Arc::clone(&self.ctx))
    }

    pub fn features(&self) -> SessionFeatures {
        let transfer = lock(&self.ctx.transfer);
        let policy = transfer.as_ref().map(crate::transfer::TransferArea::policy);
        SessionFeatures {
            clipboard_to_host: self.ctx.clipboard.client_to_host,
            clipboard_from_host: self.ctx.clipboard.host_to_client,
            transfer_folder: transfer.as_ref().map(|a| a.path().to_path_buf()),
            send_files: policy.is_some_and(|p| p.client_to_host),
            receive_files: policy.is_some_and(|p| p.host_to_client),
        }
    }

    /// Texto local para o host, só na direção liberada. O conteúdo nunca vai para log.
    pub fn send_clipboard_text(&self, text: String) -> Result<(), ClipboardRefused> {
        if !self.ctx.clipboard.client_to_host {
            return Err(ClipboardRefused::Blocked);
        }
        if text.len() > MAX_CLIPBOARD_BYTES {
            return Err(ClipboardRefused::TooLarge);
        }
        let handle = self.current().ok_or(ClipboardRefused::Unavailable)?;
        handle
            .clipboard()
            .send_text(text)
            .map_err(|_| ClipboardRefused::Unavailable)
    }

    /// Onde chegam os arquivos do host; `None` com a transferência desligada.
    pub fn transfer_folder(&self) -> Option<std::path::PathBuf> {
        lock(&self.ctx.transfer)
            .as_ref()
            .map(|a| a.path().to_path_buf())
    }

    pub async fn wait_closed(self) {
        let Connection {
            task,
            commands,
            ctx,
            ..
        } = self;
        // Mantém o canal de comandos vivo até o fim: soltá-lo antes encerraria a sessão.
        let _ = task.await;
        drop(commands);
        // Última varredura: o host pode ter escrito até o último instante da sessão.
        let _ = tokio::task::spawn_blocking(move || ctx.reconcile_transfers()).await;
    }
}

#[cfg(test)]
mod tests {
    use everydesk_core::policy::PolicyProfile;
    use everydesk_core::profile::NetworkProfile;

    use super::*;

    #[test]
    fn data_saver_requests_smaller_even_desktop() {
        let mut profile = ConnectionProfile::new("x", "host.example");
        profile.display.width = Some(1921);
        profile.display.height = Some(1080);
        profile.network_profile = NetworkProfile::DataSaver;
        assert_eq!(
            desktop_size(
                &profile,
                profile.network_profile.knobs().max_resolution_scale_percent
            ),
            (1440, 810)
        );
        assert_eq!(desktop_size(&profile, 100), (1920, 1080));
    }

    #[test]
    fn channel_plan_follows_profile_policy_and_permission() {
        let mut profile = ConnectionProfile::new("x", "host.example");
        profile.audio.microphone = true;
        profile.audio.output = AudioOutput::Remote;
        let corporate = ClientSettings {
            policy: PolicyProfile::Corporate,
            ..ClientSettings::default()
        };
        let (channels, local) =
            plan_channels(&profile, &corporate, ConnectOptions::default(), true);
        assert!(channels.rdpgfx && channels.disp);
        assert!(!channels.rdpsnd && !channels.audin && !channels.cliprdr && !channels.camera);
        assert!(local.contains(&(ChannelId::Rdpsnd, ChannelState::NotRequested)));
        assert!(local.contains(&(ChannelId::Audin, ChannelState::NoOsPermission)));
        assert!(local.contains(&(ChannelId::Cliprdr, ChannelState::BlockedByPolicy)));
        assert!(local.contains(&(ChannelId::Camera, ChannelState::NotRequested)));

        let granted = ConnectOptions {
            mic_permission: MicPermission::Granted,
            ..ConnectOptions::default()
        };
        let (channels, _) = plan_channels(&profile, &ClientSettings::default(), granted, true);
        assert!(channels.audin && channels.cliprdr);
    }

    #[test]
    fn the_profile_mode_is_always_requested_and_auto_never_is() {
        let mut target = ConnectionProfile::new("x", "host.example").target;
        for mode in [SessionMode::PrivateExisting, SessionMode::SharedAssistance] {
            target.mode = mode;
            assert_eq!(requested_mode(&target, None), Ok(Some(mode)));
            assert_eq!(requested_mode(&target, Some(mode)), Ok(Some(mode)));
        }
        target.mode = SessionMode::PrivateExisting;
        target.extra_modes = vec![SessionMode::SharedAssistance];
        assert_eq!(
            requested_mode(&target, None),
            Ok(Some(SessionMode::PrivateExisting))
        );
        assert_eq!(
            requested_mode(&target, Some(SessionMode::SharedAssistance)),
            Ok(Some(SessionMode::SharedAssistance))
        );
        let refused = requested_mode(&target, Some(SessionMode::RemoteLogin)).unwrap_err();
        assert_eq!(refused.code, ReasonCode::BackendModeUnavailable);
        assert_eq!(refused.stage, Stage::Route);
        // Windows e outros servidores: o campo segue vazio.
        target.mode = SessionMode::Auto;
        target.extra_modes.clear();
        assert_eq!(requested_mode(&target, None), Ok(None));
        assert!(requested_mode(&target, Some(SessionMode::Auto)).is_err());
    }

    #[test]
    fn camera_needs_the_profile_and_the_engine_and_takes_the_choice_only_when_it_goes() {
        let resolution = || Resolution {
            host: everydesk_rdp::Credentials::new(
                everydesk_core::Identity::parse("ana").unwrap(),
                zeroize::Zeroizing::new(String::new()),
            ),
            gateway: None,
            notes: Vec::new(),
        };
        let settings = ClientSettings::default();
        let options = ConnectOptions::default();
        let mut profile = ConnectionProfile::new("x", "host.example");
        profile.camera.device = Some("/dev/v4l/by-id/usb-Webcam-video-index0".to_owned());

        let (channels, local) = plan_channels(&profile, &settings, options, true);
        assert!(!channels.camera);
        assert!(local.contains(&(ChannelId::Camera, ChannelState::NotRequested)));
        let request = build_request(&profile, &settings, resolution(), false, channels);
        assert_eq!(
            request.camera, None,
            "a escolha não sai quando a câmera não vai"
        );

        profile.camera.enabled = true;
        let (channels, local) = plan_channels(&profile, &settings, options, false);
        assert!(!channels.camera);
        assert!(local.contains(&(ChannelId::Camera, ChannelState::UnsupportedByEngine)));

        let (channels, _) = plan_channels(&profile, &settings, options, true);
        assert!(channels.camera);
        let request = build_request(&profile, &settings, resolution(), false, channels);
        assert_eq!(
            request.camera,
            profile.camera.device.clone().map(CameraChoice)
        );
    }
}
