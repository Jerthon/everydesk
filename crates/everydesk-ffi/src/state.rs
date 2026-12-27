use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use everydesk_client_core::cp::CpClient;
use everydesk_client_core::everydesk_rdp::{
    DesktopSpec, InputEvent, MonitorLayout, MouseButton, RdpEngine, Scancode,
};
use everydesk_client_core::{
    ClientEvent, ClientSettings, ClipboardRefused, ConnectOptions, Connection, ConnectionManager,
    CredentialVault, MicPermission, ProfileRepository, SessionControls, VaultKey,
};
use everydesk_core::cert::{CertPolicy, normalize_fingerprint};
use everydesk_core::profile::ConnectionProfile;
use everydesk_core::{Identity, SessionMode};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::api::{
    FfiError, FfiEvent, FfiFrame, FfiMouseButton, FfiRect, FrameInfo, IdentityInfo, ProfileSummary,
};
use crate::broker::{EventQueue, PromptBroker, lock};
use crate::convert::to_ffi;
use crate::history::HistoryStore;
use crate::texture::{Acquired, TextureBuffers};

const QUEUE_CAPACITY: usize = 10_000;
/// Preferências da UI são pequenas; o limite evita que um bug no Dart encha o disco.
const UI_PREFS_MAX_BYTES: usize = 64 * 1024;
/// Tempo para a pessoa responder a um pedido de credencial ou de fixação.
const PROMPT_TIMEOUT: Duration = Duration::from_secs(300);

enum Slot {
    Connecting(Option<AbortHandle>),
    Active(Connection),
}

/// Estado da FFI. Fica num `OnceLock` em `api`; os testes criam instâncias isoladas.
pub(crate) struct FfiCore {
    pub(crate) runtime: Runtime,
    pub(crate) repo: Arc<ProfileRepository>,
    pub(crate) vault: Arc<dyn CredentialVault>,
    engine: Arc<dyn RdpEngine>,
    /// Trocado inteiro ao salvar configurações; conexões em curso seguem com o anterior.
    manager: RwLock<Arc<ConnectionManager>>,
    pub(crate) queue: Arc<EventQueue>,
    broker: Arc<PromptBroker>,
    connections: Mutex<HashMap<u64, Slot>>,
    next_connection: AtomicU64,
    history: Arc<HistoryStore>,
    textures: Mutex<HashMap<u64, TextureBuffers>>,
    /// `None` enquanto o dispositivo não for registrado no Control Plane.
    pub(crate) cp: Mutex<Option<Arc<CpClient>>>,
    pub(crate) cp_login: Mutex<Option<AbortHandle>>,
    pub(crate) ssh: crate::ssh::SshState,
}

impl FfiCore {
    pub fn open(
        config_dir: Option<PathBuf>,
        engine: Arc<dyn RdpEngine>,
        vault: Arc<dyn CredentialVault>,
    ) -> Result<Arc<Self>, FfiError> {
        let repo = Arc::new(match config_dir {
            Some(dir) => ProfileRepository::open(dir),
            None => ProfileRepository::open_default(),
        }?);
        let settings = repo.load_settings()?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("everydesk-ffi")
            .enable_all()
            .build()
            .map_err(|e| FfiError::internal(e.to_string()))?;
        let queue = Arc::new(EventQueue::new(QUEUE_CAPACITY));
        let broker = Arc::new(PromptBroker::new(Arc::clone(&queue), PROMPT_TIMEOUT));
        let manager = Arc::new(ConnectionManager::new(
            Arc::clone(&engine),
            Arc::clone(&vault),
            Arc::clone(&repo),
            settings,
            broker.clone(),
        ));
        let history = Arc::new(HistoryStore::new(repo.root()));
        let cp = match CpClient::load(repo.root(), Arc::clone(&vault)) {
            Ok(client) => client.map(Arc::new),
            Err(e) => {
                // Registro quebrado (chave sumiu do cofre) não impede o uso sem Control Plane.
                tracing::warn!(erro = %e, "registro no Control Plane indisponível");
                None
            }
        };
        let ssh = crate::ssh::SshState::open(repo.root(), Arc::clone(&queue))?;
        Ok(Arc::new(Self {
            runtime,
            repo,
            vault,
            engine,
            manager: RwLock::new(manager),
            queue,
            broker,
            connections: Mutex::new(HashMap::new()),
            next_connection: AtomicU64::new(1),
            history,
            textures: Mutex::new(HashMap::new()),
            cp: Mutex::new(cp),
            cp_login: Mutex::new(None),
            ssh,
        }))
    }

    fn manager(&self) -> Arc<ConnectionManager> {
        Arc::clone(
            &self
                .manager
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    pub fn engine_name(&self) -> &'static str {
        self.engine.name()
    }

    pub fn supports_camera(&self) -> bool {
        self.engine.supports_camera()
    }

    pub fn import_profile_json(&self, json: &str) -> Result<String, FfiError> {
        let profile = ProfileRepository::parse_export(json)?;
        // Fixação que vem num arquivo é fixação manual: no corporativo, só a do Control Plane vale.
        if matches!(profile.cert_policy, CertPolicy::Pinned { .. })
            && !self.manager().settings().manual_pin_allowed()
        {
            return Err(FfiError::coded(everydesk_core::ReasonCode::PinForbidden));
        }
        self.repo.save(&profile)?;
        Ok(profile.id.to_string())
    }

    pub fn forget_credentials(&self, profile_id: &str, namespace: &str) -> Result<(), FfiError> {
        let id = parse_id(profile_id)?;
        let key = match namespace {
            "host" => VaultKey::host(id),
            "gateway" => VaultKey::gateway(id),
            "ssh" => VaultKey::ssh(id),
            other => {
                return Err(FfiError::invalid(format!(
                    "namespace desconhecido: {other}"
                )));
            }
        };
        self.vault
            .delete(key)
            .map_err(|_| FfiError::coded(everydesk_core::ReasonCode::VaultUnavailable))
    }

    pub fn get_settings_json(&self) -> Result<String, FfiError> {
        serde_json::to_string(self.manager().settings())
            .map_err(|e| FfiError::internal(e.to_string()))
    }

    pub fn save_settings_json(&self, json: &str) -> Result<(), FfiError> {
        let settings: ClientSettings =
            serde_json::from_str(json).map_err(|e| FfiError::invalid(e.to_string()))?;
        settings
            .validate()
            .map_err(|e| FfiError::invalid(e.to_string()))?;
        self.repo.save_settings(&settings)?;
        let manager = Arc::new(ConnectionManager::new(
            Arc::clone(&self.engine),
            Arc::clone(&self.vault),
            Arc::clone(&self.repo),
            settings,
            self.broker.clone(),
        ));
        *self
            .manager
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = manager;
        Ok(())
    }

    fn ui_prefs_path(&self) -> PathBuf {
        self.repo.root().join("ui-prefs.json")
    }

    pub fn get_ui_prefs(&self) -> Result<String, FfiError> {
        match std::fs::read_to_string(self.ui_prefs_path()) {
            Ok(text)
                if serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&text)
                    .is_ok() =>
            {
                Ok(text)
            }
            Ok(_) | Err(_) => Ok("{}".to_owned()),
        }
    }

    pub fn set_ui_prefs(&self, json: &str) -> Result<(), FfiError> {
        if json.len() > UI_PREFS_MAX_BYTES {
            return Err(FfiError::invalid("preferências grandes demais"));
        }
        serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(json)
            .map_err(|_| FfiError::invalid("preferências devem ser um objeto JSON"))?;
        let path = self.ui_prefs_path();
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json)
            .and_then(|()| std::fs::rename(&tmp, &path))
            .map_err(|e| FfiError::internal(e.to_string()))
    }

    pub fn history_json(&self, limit: u32) -> Result<String, FfiError> {
        let records = self
            .history
            .list(usize::try_from(limit).unwrap_or(usize::MAX));
        serde_json::to_string(&records).map_err(|e| FfiError::internal(e.to_string()))
    }

    pub fn clear_history(&self) -> Result<(), FfiError> {
        self.history
            .clear()
            .map_err(|e| FfiError::internal(e.to_string()))
    }

    /// Cria os buffers da textura; o runner chama ao registrar a textura no Flutter.
    pub fn texture_open(&self, connection_id: u64) {
        lock(&self.textures).entry(connection_id).or_default();
    }

    /// Chamado na thread de rasterização do Flutter; converte só o que mudou desde a última vez.
    pub fn texture_acquire(&self, connection_id: u64) -> Option<Acquired> {
        let framebuffer = self
            .with_connection(connection_id, Connection::framebuffer)
            .ok();
        let mut textures = lock(&self.textures);
        let buffers = textures.get_mut(&connection_id)?;
        match framebuffer {
            Some(fb) => fb
                .with_frame(|view| buffers.acquire(Some(view)))
                .unwrap_or_else(|| buffers.acquire(None)),
            None => buffers.acquire(None),
        }
    }

    pub fn texture_release(&self, connection_id: u64) {
        if let Some(buffers) = lock(&self.textures).get_mut(&connection_id) {
            buffers.release();
        }
    }

    /// Libera os buffers; o runner só chama depois de cancelar o registro da textura.
    pub fn texture_close(&self, connection_id: u64) {
        lock(&self.textures).remove(&connection_id);
    }

    pub fn list_profiles(&self) -> Result<Vec<ProfileSummary>, FfiError> {
        Ok(self.repo.list()?.into_iter().map(summary).collect())
    }

    pub fn get_profile_json(&self, profile_id: &str) -> Result<String, FfiError> {
        let profile = self.repo.get(parse_id(profile_id)?)?;
        serde_json::to_string(&profile).map_err(|e| FfiError::internal(e.to_string()))
    }

    pub fn save_profile_json(&self, json: &str) -> Result<String, FfiError> {
        let profile: ConnectionProfile =
            serde_json::from_str(json).map_err(|e| FfiError::invalid(e.to_string()))?;
        // O editor do app fixa pela gravação do perfil, não pelo pin_certificate: a política vale aqui
        // também. No corporativo só fica a fixação que o perfil já tinha (do CP ou de antes da troca).
        if let CertPolicy::Pinned { sha256 } = &profile.cert_policy
            && !self.manager().settings().manual_pin_allowed()
        {
            let kept = self.repo.get(profile.id).is_ok_and(|stored| {
                matches!(&stored.cert_policy, CertPolicy::Pinned { sha256: old } if old == sha256)
            });
            if !kept {
                return Err(FfiError::coded(everydesk_core::ReasonCode::PinForbidden));
            }
        }
        self.repo.save(&profile)?;
        Ok(profile.id.to_string())
    }

    pub fn create_profile(
        &self,
        name: &str,
        host: &str,
        port: u16,
        username: Option<&str>,
    ) -> Result<String, FfiError> {
        let mut profile = ConnectionProfile::new(name, host);
        profile.target.port = port;
        profile.host_account = username
            .map(Identity::parse)
            .transpose()
            .map_err(|e| FfiError::invalid(e.to_string()))?;
        self.repo.save(&profile)?;
        Ok(profile.id.to_string())
    }

    /// Apaga também as credenciais do perfil: segredo órfão no cofre é risco sem utilidade.
    pub fn delete_profile(&self, profile_id: &str) -> Result<(), FfiError> {
        let id = parse_id(profile_id)?;
        self.repo.remove(id)?;
        for key in [VaultKey::host(id), VaultKey::gateway(id)] {
            if let Err(e) = self.vault.delete(key) {
                tracing::warn!(chave = %key, erro = %e, "credencial não removida do cofre");
            }
        }
        Ok(())
    }

    pub fn export_profile(&self, profile_id: &str) -> Result<String, FfiError> {
        Ok(self.repo.export_json(parse_id(profile_id)?)?)
    }

    pub fn pin_certificate(
        &self,
        profile_id: &str,
        sha256: &str,
        gateway: bool,
    ) -> Result<(), FfiError> {
        if !self.manager().settings().manual_pin_allowed() {
            return Err(FfiError::coded(everydesk_core::ReasonCode::PinForbidden));
        }
        let fingerprint = normalize_fingerprint(sha256);
        if fingerprint.len() != 64 {
            return Err(FfiError::invalid(
                "impressão SHA-256 deve ter 64 dígitos hexadecimais",
            ));
        }
        let id = parse_id(profile_id)?;
        if gateway {
            self.repo.set_gateway_pin(id, &fingerprint)?;
        } else {
            let mut profile = self.repo.get(id)?;
            profile.cert_policy = CertPolicy::Pinned {
                sha256: fingerprint,
            };
            self.repo.save(&profile)?;
        }
        Ok(())
    }

    /// Não bloqueia: o progresso, os pedidos de credencial/fixação e o resultado chegam pela fila.
    pub fn connect(
        self: &Arc<Self>,
        profile_id: &str,
        mic_permission_granted: bool,
        controls: SessionControls,
        desktop: Option<DesktopSpec>,
        mode: Option<SessionMode>,
    ) -> Result<u64, FfiError> {
        controls
            .validate()
            .map_err(|e| FfiError::invalid(e.to_string()))?;
        let id = parse_id(profile_id)?;
        let connection_id = self.next_connection.fetch_add(1, Ordering::Relaxed);
        lock(&self.connections).insert(connection_id, Slot::Connecting(None));

        let (tx, rx) = mpsc::unbounded_channel();
        self.runtime
            .spawn(Arc::clone(self).forward(connection_id, rx));
        let options = ConnectOptions {
            mic_permission: mic_permission(mic_permission_granted),
            desktop,
            mode,
        };
        let this = Arc::clone(self);
        let manager = self.manager();
        let task = self.runtime.spawn(async move {
            match manager
                .connect_with_controls(id, options, controls, tx)
                .await
            {
                Ok(connection) => {
                    let mut connections = lock(&this.connections);
                    // Cancelada enquanto conectava: soltar a conexão a encerra.
                    if connections.contains_key(&connection_id) {
                        connections.insert(connection_id, Slot::Active(connection));
                    }
                }
                Err(failure) => {
                    lock(&this.connections).remove(&connection_id);
                    tracing::debug!(
                        conexao = connection_id,
                        codigo = failure.code.code(),
                        "conexão falhou"
                    );
                }
            }
        });
        if let Some(Slot::Connecting(abort)) = lock(&self.connections).get_mut(&connection_id) {
            *abort = Some(task.abort_handle());
        }
        Ok(connection_id)
    }

    async fn forward(
        self: Arc<Self>,
        connection_id: u64,
        mut rx: mpsc::UnboundedReceiver<ClientEvent>,
    ) {
        while let Some(event) = rx.recv().await {
            let closed = matches!(event, ClientEvent::Closed);
            if let ClientEvent::Audit(record) = &event {
                let history = Arc::clone(&self.history);
                let record = record.clone();
                // Escrita em disco fora das threads do runtime, que também servem a sessão.
                drop(tokio::task::spawn_blocking(move || history.append(&record)));
            }
            if closed {
                // Remove antes de avisar: quem recebe `closed` não pode mais achar a conexão viva.
                lock(&self.connections).remove(&connection_id);
            }
            if let Some(event) = to_ffi(connection_id, event) {
                self.queue.push(event);
            }
            if closed {
                return;
            }
        }
    }

    pub fn disconnect(&self, connection_id: u64) -> Result<(), FfiError> {
        let mut connections = lock(&self.connections);
        match connections.get(&connection_id) {
            Some(Slot::Active(connection)) => {
                connection.disconnect();
                Ok(())
            }
            Some(Slot::Connecting(abort)) => {
                if let Some(abort) = abort {
                    abort.abort();
                }
                connections.remove(&connection_id);
                self.queue.push(FfiEvent::Closed { connection_id });
                Ok(())
            }
            None => Err(unknown_connection()),
        }
    }

    /// Encerra as sessões que a instância anterior do app deixou: ninguém mais as mostra, e o host ficaria
    /// em uso.
    pub fn end_sessions(&self) {
        let ids: Vec<u64> = lock(&self.connections).keys().copied().collect();
        for id in ids {
            // Pode ter acabado sozinha no meio tempo.
            let _ = self.disconnect(id);
        }
        self.ssh.close_all();
    }

    fn with_connection<T>(
        &self,
        connection_id: u64,
        action: impl FnOnce(&Connection) -> T,
    ) -> Result<T, FfiError> {
        match lock(&self.connections).get(&connection_id) {
            Some(Slot::Active(connection)) => Ok(action(connection)),
            Some(Slot::Connecting(_)) => Err(FfiError::invalid("conexão ainda não estabelecida")),
            None => Err(unknown_connection()),
        }
    }

    pub fn reconnect(&self, connection_id: u64) -> Result<(), FfiError> {
        self.with_connection(connection_id, Connection::reconnect_now)
    }

    pub fn send_input(&self, connection_id: u64, event: InputEvent) -> Result<(), FfiError> {
        self.with_connection(connection_id, |c| c.send_input(event))
    }

    pub fn send_key(
        &self,
        connection_id: u64,
        scancode: u16,
        pressed: bool,
    ) -> Result<(), FfiError> {
        self.send_input(
            connection_id,
            InputEvent::Key {
                scancode: Scancode::from_u16(scancode),
                pressed,
            },
        )
    }

    pub fn send_unicode(
        &self,
        connection_id: u64,
        codepoint: u32,
        pressed: bool,
    ) -> Result<(), FfiError> {
        let ch = char::from_u32(codepoint)
            .ok_or_else(|| FfiError::invalid("código Unicode inválido"))?;
        self.send_input(connection_id, InputEvent::Unicode { ch, pressed })
    }

    pub fn send_mouse_button(
        &self,
        connection_id: u64,
        button: FfiMouseButton,
        pressed: bool,
    ) -> Result<(), FfiError> {
        let button = match button {
            FfiMouseButton::Left => MouseButton::Left,
            FfiMouseButton::Middle => MouseButton::Middle,
            FfiMouseButton::Right => MouseButton::Right,
            FfiMouseButton::X1 => MouseButton::X1,
            FfiMouseButton::X2 => MouseButton::X2,
        };
        self.send_input(connection_id, InputEvent::MouseButton { button, pressed })
    }

    pub fn send_ctrl_alt_del(&self, connection_id: u64) -> Result<(), FfiError> {
        self.with_connection(connection_id, |c| {
            for event in InputEvent::ctrl_alt_del() {
                c.send_input(event);
            }
        })
    }

    pub fn resize(
        &self,
        connection_id: u64,
        width: u32,
        height: u32,
        scale_percent: u16,
    ) -> Result<(), FfiError> {
        self.with_connection(connection_id, |c| {
            c.resize(MonitorLayout::single(width, height, scale_percent));
        })
    }

    pub fn set_view_only(&self, connection_id: u64, on: bool) -> Result<(), FfiError> {
        self.with_connection(connection_id, |c| c.set_view_only(on))?
            .map_err(FfiError::coded)
    }

    pub fn session_controls_json(&self, connection_id: u64) -> Result<String, FfiError> {
        let controls = self.with_connection(connection_id, Connection::controls)?;
        serde_json::to_string(&controls).map_err(|e| FfiError::internal(e.to_string()))
    }

    pub fn session_features_json(&self, connection_id: u64) -> Result<String, FfiError> {
        let features = self.with_connection(connection_id, Connection::features)?;
        serde_json::to_string(&features).map_err(|e| FfiError::internal(e.to_string()))
    }

    pub fn send_clipboard_text(&self, connection_id: u64, text: String) -> Result<(), FfiError> {
        self.with_connection(connection_id, |c| c.send_clipboard_text(text))?
            .map_err(|refused| {
                let kind = match refused {
                    ClipboardRefused::Blocked => "clipboard_blocked",
                    ClipboardRefused::TooLarge => "clipboard_too_large",
                    ClipboardRefused::Unavailable => "clipboard_unavailable",
                };
                FfiError::kind(kind, refused.to_string())
            })
    }

    pub fn send_file(&self, connection_id: u64, path: &str) -> Result<String, FfiError> {
        // A cópia roda fora da trava das conexões: input e quadros das outras não esperam por ela.
        let sender = self.with_connection(connection_id, Connection::file_sender)?;
        let record = sender
            .send(std::path::Path::new(path))
            .map_err(|e| FfiError::kind("file_io", e.to_string()))?;
        serde_json::to_string(&record).map_err(|e| FfiError::internal(e.to_string()))
    }

    pub fn set_mic_muted(&self, connection_id: u64, muted: bool) -> Result<(), FfiError> {
        self.with_connection(connection_id, |c| c.set_mic_muted(muted))
    }

    pub fn enable_microphone(
        &self,
        connection_id: u64,
        permission_granted: bool,
    ) -> Result<(), FfiError> {
        self.with_connection(connection_id, |c| {
            c.enable_microphone(mic_permission(permission_granted));
        })
    }

    pub fn set_sound_volume(&self, connection_id: u64, percent: u8) -> Result<(), FfiError> {
        self.with_connection(connection_id, |c| c.set_sound_volume(percent))
    }

    pub fn set_visible(&self, connection_id: u64, visible: bool) -> Result<(), FfiError> {
        self.with_connection(connection_id, |c| c.set_visible(visible))
    }

    pub fn frame_info(&self, connection_id: u64) -> Result<Option<FrameInfo>, FfiError> {
        let framebuffer = self.with_connection(connection_id, Connection::framebuffer)?;
        let (width, height) = framebuffer.dimensions();
        Ok((width > 0 && height > 0).then(|| FrameInfo {
            width: u32::from(width),
            height: u32::from(height),
            seq: framebuffer.seq(),
        }))
    }

    pub fn frame_snapshot(&self, connection_id: u64) -> Result<Option<FfiFrame>, FfiError> {
        let framebuffer = self.with_connection(connection_id, Connection::framebuffer)?;
        Ok(framebuffer.snapshot().map(|s| FfiFrame {
            width: u32::from(s.width),
            height: u32::from(s.height),
            stride: u32::from(s.width) * 4,
            seq: s.seq,
            dirty: s.dirty.map(|r| FfiRect {
                x: u32::from(r.x),
                y: u32::from(r.y),
                width: u32::from(r.width),
                height: u32::from(r.height),
            }),
            bgra: s.bgra,
        }))
    }

    pub fn poll_events(&self, max: u32, timeout_ms: u32) -> Vec<FfiEvent> {
        self.queue.poll(
            usize::try_from(max).unwrap_or(usize::MAX),
            Duration::from_millis(u64::from(timeout_ms)),
        )
    }

    pub fn answer_credential_prompt(
        &self,
        prompt_id: u64,
        username: &str,
        password: Zeroizing<String>,
        remember: bool,
    ) -> Result<(), FfiError> {
        self.broker
            .answer_credentials(prompt_id, username, password, remember)
    }

    pub fn cancel_credential_prompt(&self, prompt_id: u64) -> Result<(), FfiError> {
        self.broker.cancel_credentials(prompt_id)
    }

    pub fn answer_certificate_pin(&self, prompt_id: u64, pin: bool) -> Result<(), FfiError> {
        self.broker.answer_pin(prompt_id, pin)
    }
}

pub(crate) fn new_profile_json(name: &str, host: &str) -> Result<String, FfiError> {
    let profile = ConnectionProfile::new(name, host);
    serde_json::to_string(&profile).map_err(|e| FfiError::internal(e.to_string()))
}

pub(crate) fn validate_profile_json(json: &str) -> Result<(), FfiError> {
    let profile: ConnectionProfile =
        serde_json::from_str(json).map_err(|e| FfiError::invalid(e.to_string()))?;
    profile
        .validate()
        .map_err(|e| FfiError::invalid(e.to_string()))
}

pub(crate) fn parse_identity(text: &str) -> Result<IdentityInfo, FfiError> {
    let identity = Identity::parse(text).map_err(|e| FfiError::invalid(e.to_string()))?;
    let (domain, user) = identity.rdp_fields();
    let kind = serde_json::to_value(identity.kind())
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    Ok(IdentityInfo {
        entered: identity.as_entered().to_owned(),
        kind,
        rdp_username: user.to_owned(),
        rdp_domain: domain.map(str::to_owned),
    })
}

fn parse_id(value: &str) -> Result<Uuid, FfiError> {
    Uuid::parse_str(value.trim()).map_err(|_| FfiError::invalid("id de perfil inválido"))
}

fn mic_permission(granted: bool) -> MicPermission {
    if granted {
        MicPermission::Granted
    } else {
        MicPermission::Denied
    }
}

fn unknown_connection() -> FfiError {
    FfiError::invalid("conexão inexistente ou encerrada")
}

fn summary(profile: ConnectionProfile) -> ProfileSummary {
    let modes = profile
        .target
        .modes()
        .map(|m| m.as_str().to_owned())
        .collect();
    ProfileSummary {
        id: profile.id.to_string(),
        name: profile.name,
        host: profile.target.host,
        port: profile.target.port,
        mode: profile.target.mode.as_str().to_owned(),
        modes,
        username: profile.host_account.map(|i| i.as_entered().to_owned()),
        has_gateway: profile.gateway.is_some(),
        certificate_pinned: matches!(profile.cert_policy, CertPolicy::Pinned { .. }),
        system_login: profile.system_login,
        microphone: profile.audio.microphone,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use everydesk_client_core::MemoryVault;
    use everydesk_rdp::fake::{FakeEngine, FakeScript};

    use super::*;

    fn wait_for(core: &FfiCore, what: &str, matches: impl Fn(&FfiEvent) -> bool) -> FfiEvent {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            for event in core.poll_events(64, 50) {
                if matches(&event) {
                    return event;
                }
            }
        }
        panic!("evento não chegou: {what}");
    }

    fn core_with(
        script: FakeScript,
    ) -> (
        tempfile::TempDir,
        Arc<FfiCore>,
        FakeEngine,
        Arc<MemoryVault>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let engine = FakeEngine::new(script);
        let vault = Arc::new(MemoryVault::new());
        let core = FfiCore::open(
            Some(dir.path().to_owned()),
            Arc::new(engine.clone()),
            vault.clone(),
        )
        .unwrap();
        (dir, core, engine, vault)
    }

    #[test]
    fn full_flow_with_prompts_frames_input_and_disconnect() {
        let (_dir, core, engine, vault) = core_with(FakeScript {
            host_certificate: FakeScript::self_signed_certificate("ffi"),
            ..FakeScript::default()
        });
        let profile_id = core
            .create_profile("lab", "pc.empresa.example", 3389, Some("CORP\\maria"))
            .unwrap();
        let connection_id = core
            .connect(&profile_id, false, SessionControls::default(), None, None)
            .unwrap();

        let FfiEvent::CredentialRequested {
            prompt_id,
            namespace,
            suggested_username,
            ..
        } = wait_for(&core, "pedido de credencial", |e| {
            matches!(e, FfiEvent::CredentialRequested { .. })
        })
        else {
            unreachable!();
        };
        assert_eq!(namespace, "host");
        assert_eq!(suggested_username.as_deref(), Some("CORP\\maria"));
        core.answer_credential_prompt(
            prompt_id,
            "CORP\\maria",
            Zeroizing::new("senha-ffi".to_owned()),
            true,
        )
        .unwrap();

        let FfiEvent::CertificatePinRequested {
            prompt_id, sha256, ..
        } = wait_for(&core, "pedido de fixação", |e| {
            matches!(e, FfiEvent::CertificatePinRequested { .. })
        })
        else {
            unreachable!();
        };
        assert_eq!(sha256.len(), 95, "impressão formatada AA:BB:..");
        core.answer_certificate_pin(prompt_id, true).unwrap();

        wait_for(&core, "conectado", |e| {
            matches!(e, FfiEvent::Connected { .. })
        });
        wait_for(&core, "quadro", |e| {
            matches!(e, FfiEvent::FrameReady { .. })
        });
        let frame = core.frame_snapshot(connection_id).unwrap().unwrap();
        assert_eq!((frame.width, frame.height), (64, 48));
        assert_eq!(frame.bgra.len(), 64 * 48 * 4);

        core.send_key(connection_id, 0x1E, true).unwrap();
        core.send_unicode(connection_id, u32::from('é'), true)
            .unwrap();
        core.set_mic_muted(connection_id, true).unwrap();
        core.set_visible(connection_id, false).unwrap();
        assert_eq!(engine.log().inputs.len(), 2);
        assert_eq!(engine.log().visible, [false]);
        core.set_sound_volume(connection_id, 20).unwrap();
        assert_eq!(engine.log().volumes, [20]);
        assert!(!core.list_profiles().unwrap()[0].microphone);
        core.enable_microphone(connection_id, true).unwrap();
        wait_for(&core, "sessão refeita com o microfone", |e| {
            matches!(e, FfiEvent::Connected { attempt: 2, .. })
        });
        assert!(engine.log().connects[1].channels.audin);
        assert!(core.list_profiles().unwrap()[0].microphone);

        core.disconnect(connection_id).unwrap();
        wait_for(&core, "encerramento", |e| {
            matches!(e, FfiEvent::Closed { .. })
        });
        assert!(core.send_key(connection_id, 0x1E, false).is_err());

        let json = core.get_profile_json(&profile_id).unwrap();
        assert!(json.contains("\"pinned\""), "{json}");
        let summary = &core.list_profiles().unwrap()[0];
        assert!(summary.certificate_pinned);
        let id = parse_id(&profile_id).unwrap();
        assert!(vault.contains(VaultKey::host(id)));

        core.delete_profile(&profile_id).unwrap();
        assert!(!vault.contains(VaultKey::host(id)));
        assert!(core.list_profiles().unwrap().is_empty());
    }

    #[test]
    fn a_new_app_instance_ends_the_sessions_left_by_the_old_one() {
        let (_dir, core, engine, vault) = core_with(FakeScript::default());
        let profile_id = core
            .create_profile("lab", "host.example", 3389, Some("maria"))
            .unwrap();
        vault
            .store(VaultKey::host(parse_id(&profile_id).unwrap()), "senha-ffi")
            .unwrap();
        let connection_id = core
            .connect(&profile_id, false, SessionControls::default(), None, None)
            .unwrap();
        wait_for(&core, "conectado", |e| {
            matches!(e, FfiEvent::Connected { .. })
        });
        core.end_sessions();
        wait_for(&core, "encerramento", |e| {
            matches!(e, FfiEvent::Closed { .. })
        });
        assert_eq!(engine.log().disconnects, 1);
        assert!(core.reconnect(connection_id).is_err());
    }

    /// Repetições somem na conexão (teste no client-core) e, pendente, só o último cursor fica na
    /// fila: a UI recebe a forma atual já convertida.
    #[test]
    fn host_cursor_reaches_the_app_as_the_latest_shape() {
        use everydesk_rdp::{CursorImage, RemoteCursor};

        let arrow = RemoteCursor::Image(
            CursorImage::new(2, 1, (1, 0), vec![0, 0, 0, 255, 255, 255, 255, 128]).unwrap(),
        );
        // Como o `rdpd` esconde o cursor.
        let transparent = RemoteCursor::Image(CursorImage::new(2, 2, (0, 0), vec![0; 16]).unwrap());
        let (_dir, core, _engine, vault) = core_with(FakeScript {
            host_cursors: vec![transparent, RemoteCursor::Default, arrow.clone(), arrow],
            ..FakeScript::default()
        });
        let profile_id = core
            .create_profile("lab", "host.example", 3389, Some("maria"))
            .unwrap();
        vault
            .store(VaultKey::host(parse_id(&profile_id).unwrap()), "senha-ffi")
            .unwrap();
        core.connect(&profile_id, false, SessionControls::default(), None, None)
            .unwrap();

        // Os cursores saem antes do primeiro quadro, e a fila guarda a ordem.
        let mut cursors = Vec::new();
        let mut framed = false;
        let deadline = Instant::now() + Duration::from_secs(10);
        while !framed && Instant::now() < deadline {
            for event in core.poll_events(64, 50) {
                framed |= matches!(event, FfiEvent::FrameReady { .. });
                if let FfiEvent::Cursor { kind, image, .. } = event {
                    cursors.push((kind, image));
                }
            }
        }
        assert!(framed, "a sessão deveria mandar quadro");
        assert!(
            (1..=3).contains(&cursors.len()),
            "{} cursores",
            cursors.len()
        );
        let Some((kind, Some(image))) = cursors.last() else {
            panic!("o último cursor deveria ter imagem");
        };
        assert_eq!(kind, "image");
        assert_eq!((image.width, image.height, image.hotspot_x), (2, 1, 1));
    }

    #[test]
    fn clipboard_and_file_transfer_reach_the_app() {
        let (dir, core, engine, vault) = core_with(FakeScript {
            host_clipboard: Some("copiado no host".to_owned()),
            ..FakeScript::default()
        });
        let mut settings: serde_json::Value =
            serde_json::from_str(&core.get_settings_json().unwrap()).unwrap();
        let mut transfer: serde_json::Value =
            serde_json::from_str(&crate::api::file_transfer_defaults_json().unwrap()).unwrap();
        assert_eq!(transfer["client_to_host"], false, "desligada por padrão");
        transfer["client_to_host"] = true.into();
        transfer["host_to_client"] = true.into();
        settings["file_transfer"] = transfer;
        core.save_settings_json(&settings.to_string()).unwrap();

        let profile_id = core
            .create_profile("lab", "host.example", 3389, Some("maria"))
            .unwrap();
        vault
            .store(VaultKey::host(parse_id(&profile_id).unwrap()), "senha-ffi")
            .unwrap();
        let connection_id = core
            .connect(&profile_id, false, SessionControls::default(), None, None)
            .unwrap();
        let FfiEvent::ClipboardText { text, .. } = wait_for(&core, "texto do host", |e| {
            matches!(e, FfiEvent::ClipboardText { .. })
        }) else {
            unreachable!();
        };
        assert_eq!(text, "copiado no host");

        let features: serde_json::Value =
            serde_json::from_str(&core.session_features_json(connection_id).unwrap()).unwrap();
        assert_eq!(features["clipboard_to_host"], true);
        assert_eq!(features["send_files"], true);
        let folder = std::path::PathBuf::from(features["transfer_folder"].as_str().unwrap());

        core.send_clipboard_text(connection_id, "do app".to_owned())
            .unwrap();
        assert_eq!(engine.log().clipboard_sent, 1);
        let too_large = core
            .send_clipboard_text(
                connection_id,
                "a".repeat(everydesk_client_core::MAX_CLIPBOARD_BYTES + 1),
            )
            .unwrap_err();
        assert_eq!(too_large.kind.as_deref(), Some("clipboard_too_large"));

        let report = dir.path().join("relatorio.txt");
        std::fs::write(&report, b"ok").unwrap();
        let sent: serde_json::Value = serde_json::from_str(
            &core
                .send_file(connection_id, report.to_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert!(sent["violation"].is_null(), "{sent}");
        assert_eq!(sent["size"], 2);
        assert!(folder.join("relatorio.txt").exists());
        let program = dir.path().join("programa.exe");
        std::fs::write(&program, b"MZ").unwrap();
        let refused: serde_json::Value = serde_json::from_str(
            &core
                .send_file(connection_id, program.to_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(refused["violation"], "extension_blocked");
        assert!(!folder.join("programa.exe").exists());
        let missing = core
            .send_file(connection_id, dir.path().join("nada.txt").to_str().unwrap())
            .unwrap_err();
        assert_eq!(missing.kind.as_deref(), Some("file_io"));

        core.disconnect(connection_id).unwrap();
        wait_for(&core, "encerramento", |e| {
            matches!(e, FfiEvent::Closed { .. })
        });
    }

    #[test]
    fn cancelled_prompt_reports_connect_failure() {
        let (_dir, core, _engine, _vault) = core_with(FakeScript::default());
        let profile_id = core
            .create_profile("lab", "host.example", 3389, Some("maria"))
            .unwrap();
        let connection_id = core
            .connect(&profile_id, false, SessionControls::default(), None, None)
            .unwrap();
        let FfiEvent::CredentialRequested { prompt_id, .. } =
            wait_for(&core, "pedido de credencial", |e| {
                matches!(e, FfiEvent::CredentialRequested { .. })
            })
        else {
            unreachable!();
        };
        core.cancel_credential_prompt(prompt_id).unwrap();
        let failed = wait_for(&core, "falha", |e| {
            matches!(e, FfiEvent::ConnectFailed { .. })
        });
        assert!(matches!(
            failed,
            FfiEvent::ConnectFailed { connection_id: id, code, stage, .. }
                if id == connection_id && code == "ED-CLI-001" && stage == "nla"
        ));
        assert!(core.disconnect(connection_id).is_err());
    }

    fn connect_ready(core: &Arc<FfiCore>) -> (String, u64) {
        let profile_id = core
            .create_profile("lab", "pc.empresa.example", 3389, Some("maria"))
            .unwrap();
        let connection_id = core
            .connect(&profile_id, false, SessionControls::default(), None, None)
            .unwrap();
        let FfiEvent::CredentialRequested { prompt_id, .. } =
            wait_for(core, "pedido de credencial", |e| {
                matches!(e, FfiEvent::CredentialRequested { .. })
            })
        else {
            unreachable!();
        };
        core.answer_credential_prompt(prompt_id, "maria", Zeroizing::new("x".into()), false)
            .unwrap();
        if let FfiEvent::CertificatePinRequested { prompt_id, .. } =
            wait_for(core, "fixação ou conexão", |e| {
                matches!(
                    e,
                    FfiEvent::CertificatePinRequested { .. } | FfiEvent::Connected { .. }
                )
            })
        {
            core.answer_certificate_pin(prompt_id, true).unwrap();
            wait_for(core, "conectado", |e| {
                matches!(e, FfiEvent::Connected { .. })
            });
        }
        wait_for(core, "quadro", |e| matches!(e, FfiEvent::FrameReady { .. }));
        (profile_id, connection_id)
    }

    #[test]
    fn texture_delivers_rgba_and_history_records_the_session() {
        let (_dir, core, _engine, _vault) = core_with(FakeScript {
            host_certificate: FakeScript::self_signed_certificate("tex"),
            ..FakeScript::default()
        });
        let (_profile, connection_id) = connect_ready(&core);
        assert!(
            core.texture_acquire(connection_id).is_none(),
            "sem open não há buffers"
        );
        core.texture_open(connection_id);
        let frame = core.texture_acquire(connection_id).unwrap();
        assert_eq!((frame.width, frame.height), (64, 48));
        let reference = core.frame_snapshot(connection_id).unwrap().unwrap();
        // SAFETY: o buffer pertence à textura aberta e vale até a próxima aquisição.
        #[allow(unsafe_code)]
        let rgba = unsafe { std::slice::from_raw_parts(frame.data, 64 * 48 * 4) };
        assert_eq!(rgba[0], reference.bgra[2]);
        assert_eq!(rgba[2], reference.bgra[0]);
        core.texture_release(connection_id);
        core.texture_close(connection_id);
        assert!(core.texture_acquire(connection_id).is_none());

        core.disconnect(connection_id).unwrap();
        wait_for(&core, "encerramento", |e| {
            matches!(e, FfiEvent::Closed { .. })
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let history: Vec<serde_json::Value> =
                serde_json::from_str(&core.history_json(50).unwrap()).unwrap();
            if history.iter().any(|r| r["event"] == "session_ended") {
                assert!(history.iter().all(|r| r.get("password").is_none()));
                break;
            }
            assert!(
                Instant::now() < deadline,
                "histórico sem fim de sessão: {history:?}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        core.clear_history().unwrap();
        assert_eq!(core.history_json(50).unwrap(), "[]");
    }

    #[test]
    fn settings_and_ui_prefs_are_validated_and_applied() {
        let (_dir, core, _engine, _vault) = core_with(FakeScript::default());
        let mut settings: serde_json::Value =
            serde_json::from_str(&core.get_settings_json().unwrap()).unwrap();
        settings["auto_reconnect"] = serde_json::json!(false);
        core.save_settings_json(&settings.to_string()).unwrap();
        assert!(!core.manager().settings().auto_reconnect);
        settings["client_name"] = serde_json::json!("nome comprido demais aqui");
        assert!(core.save_settings_json(&settings.to_string()).is_err());

        assert_eq!(core.get_ui_prefs().unwrap(), "{}");
        core.set_ui_prefs(r#"{"theme":"high_contrast"}"#).unwrap();
        assert!(core.get_ui_prefs().unwrap().contains("high_contrast"));
        assert!(core.set_ui_prefs("[1,2]").is_err());
        assert!(
            core.set_ui_prefs(&"x".repeat(UI_PREFS_MAX_BYTES + 1))
                .is_err()
        );
    }

    #[test]
    fn forget_credentials_checks_namespace() {
        let (_dir, core, _engine, vault) = core_with(FakeScript::default());
        let profile_id = core
            .create_profile("x", "host.example", 3389, None)
            .unwrap();
        let id = parse_id(&profile_id).unwrap();
        vault.store(VaultKey::gateway(id), "s").unwrap();
        core.forget_credentials(&profile_id, "gateway").unwrap();
        assert!(!vault.contains(VaultKey::gateway(id)));
        assert!(core.forget_credentials(&profile_id, "outro").is_err());
    }

    #[test]
    fn control_plane_requires_enrollment_and_https() {
        let (_dir, core, _engine, _vault) = core_with(FakeScript::default());
        assert!(!core.cp_status().enrolled);
        assert_eq!(
            core.cp_hosts_json().unwrap_err().kind.as_deref(),
            Some("not_enrolled")
        );
        assert_eq!(
            core.cp_start_login().unwrap_err().kind.as_deref(),
            Some("not_enrolled")
        );
        let insecure = core
            .cp_enroll("http://cp.empresa.example", "edt_x", Some("notebook"))
            .unwrap_err();
        assert_eq!(insecure.kind.as_deref(), Some("insecure_url"));
        assert!(
            !insecure.message.contains("edt_x"),
            "token nunca aparece no erro"
        );
        assert!(core.cp_share("x", "control", 10).is_err());
        assert!(
            core.cp_share(&Uuid::new_v4().to_string(), "tudo", 10)
                .unwrap_err()
                .message
                .contains("escopo")
        );
    }

    #[test]
    fn corporate_policy_refuses_a_new_manual_pin_saved_by_the_editor() {
        let (_dir, core, _engine, _vault) = core_with(FakeScript::default());
        let id = core
            .create_profile("lab", "pc.empresa.example", 3389, None)
            .unwrap();
        let save_pinned = |profile_id: &str, sha256: &str| {
            let mut doc: serde_json::Value =
                serde_json::from_str(&core.get_profile_json(profile_id).unwrap()).unwrap();
            doc["cert_policy"] = serde_json::json!({"kind": "pinned", "sha256": sha256});
            core.save_profile_json(&doc.to_string())
        };
        let (old, new) = ("a".repeat(64), "b".repeat(64));
        save_pinned(&id, &old).unwrap();

        let mut settings: serde_json::Value =
            serde_json::from_str(&core.get_settings_json().unwrap()).unwrap();
        settings["policy"] = "corporate".into();
        core.save_settings_json(&settings.to_string()).unwrap();

        save_pinned(&id, &old).expect("a fixação que o perfil já tinha continua");
        let refused = save_pinned(&id, &new).unwrap_err();
        assert_eq!(refused.code.as_deref(), Some("ED-CLI-003"));
        let stored: serde_json::Value =
            serde_json::from_str(&core.get_profile_json(&id).unwrap()).unwrap();
        assert_eq!(stored["cert_policy"]["sha256"], old.as_str());

        let mut fresh: serde_json::Value =
            serde_json::from_str(&core.get_profile_json(&id).unwrap()).unwrap();
        fresh["id"] = Uuid::new_v4().to_string().into();
        let refused = core.save_profile_json(&fresh.to_string()).unwrap_err();
        assert_eq!(refused.code.as_deref(), Some("ED-CLI-003"));

        let exported = core.export_profile(&id).unwrap();
        let refused = core.import_profile_json(&exported).unwrap_err();
        assert_eq!(refused.code.as_deref(), Some("ED-CLI-003"));
        assert_eq!(
            core.repo.list().unwrap().len(),
            1,
            "a importação recusada não grava"
        );
    }

    #[test]
    fn invalid_input_is_rejected_at_the_border() {
        let (_dir, core, _engine, _vault) = core_with(FakeScript::default());
        assert!(core.get_profile_json("não-é-uuid").is_err());
        assert!(core.save_profile_json("{}").is_err());
        assert!(core.create_profile("x", "rdp://host", 3389, None).is_err());
        assert!(core.send_unicode(1, 0xD800, true).is_err());
        assert!(
            core.pin_certificate(&Uuid::new_v4().to_string(), "zz", false)
                .is_err()
        );
    }
}
