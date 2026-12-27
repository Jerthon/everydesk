//! Sessão do portal XDG: `RemoteDesktop` com `ScreenCast` na mesma sessão, os monitores pelo PipeWire e
//! entrada por códigos evdev. Começa depois da conferência pelo PAM e termina com a conexão, então o
//! indicador de compartilhamento do desktop só aparece com alguém conectado (SPEC §6.18). No modo
//! compartilhado a sessão mostra todos os monitores físicos; no privado, um monitor virtual, e cada
//! monitor a mais do cliente tem a sessão dele (T-190): o KWin segue desenhando neles com a sessão fora
//! da tela física, como no acesso remoto do KRdp. A área de transferência, quando a política a libera,
//! vem do portal de Clipboard na mesma sessão (T-189). Fora do KDE, a liberação dada uma vez na console
//! fica num token de restauração (T-192).

use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use ashpd::desktop::clipboard::{Clipboard, SelectionOwnerChanged, SetSelectionOptions};
use ashpd::desktop::remote_desktop::{
    Axis, DeviceType, KeyState, RemoteDesktop, SelectDevicesOptions,
};
use ashpd::desktop::screencast::{CursorMode, Screencast, SelectSourcesOptions, SourceType};
use ashpd::desktop::{PersistMode, ResponseError, Session};
use ashpd::wire::OwnedObjectPath;
use futures_util::{Stream, StreamExt as _};
use tokio::sync::watch;

use crate::config::Mode;
use everydesk_rdpd::input::Action;

/// App id com que o portal casa a pré-autorização (PermissionStore `kde-authorized`/`remote-desktop`).
/// O portal o tira do nome da unit, `app-org.everydesk.Rdpd.service`, e só o aceita com o
/// `org.everydesk.Rdpd.desktop` instalado.
pub const APP_ID: &str = "org.everydesk.Rdpd";

/// Com a pré-autorização (PermissionStore no KDE) o portal responde na hora. Sem ela abre um diálogo
/// que, no modo privado, ninguém vê atrás da tela de login: melhor recusar a conexão que pendurá-la. Vale
/// para o `start` inteiro: portal travado ou reiniciando também não pendura a conexão.
const START_TIMEOUT: Duration = Duration::from_secs(20);

/// Fechar a sessão é cortesia (sumir com o diálogo); com o portal travado, a conexão própria ao barramento
/// cai junto com o `Portal` e o portal fecha a sessão sozinho.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Quanto o pedido de liberação ao subir espera o titular responder na console.
const AUTHORIZE_TIMEOUT: Duration = Duration::from_secs(300);

/// Ao lado do certificado, na pasta que o agente de sessão apaga com o último endpoint.
pub const TOKEN_FILE: &str = "portal.token";

/// Tabela do xdg-desktop-portal com as liberações guardadas do RemoteDesktop, uma entrada por token.
const RESTORE_TABLE: &str = "remote-desktop";

/// Teto do MS-RDPEDISP e do ResetGraphics do canal gráfico.
pub const MAX_MONITORS: usize = 16;

/// Papel da sessão do portal na conexão.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Teclado e ponteiro, e a área de transferência quando a política a libera.
    Main { clipboard: bool },
    /// Monitor a mais do cliente no modo privado: só o ponteiro, no monitor dela.
    Extra,
}

impl Role {
    fn devices(self) -> DeviceType {
        match self {
            Self::Main { .. } => DeviceType::KEYBOARD | DeviceType::POINTER,
            Self::Extra => DeviceType::POINTER,
        }
    }
}

/// Token de restauração do portal (T-192). O KDE libera pela pré-autorização no PermissionStore, que o
/// agente de sessão grava; o GNOME não a tem e guarda a liberação dada na console num token de uso
/// único: cada `Start` com ele devolve o próximo.
pub struct Restore {
    path: PathBuf,
    /// Duas sessões com o mesmo token: a segunda abriria o diálogo.
    turn: tokio::sync::Mutex<()>,
    /// Conexões esperando a vez. O pedido feito ao subir cede a vez a elas em vez de segurá-la até o
    /// titular responder (até `AUTHORIZE_TIMEOUT`), o que estouraria o `START_TIMEOUT` de cada uma.
    waiting: watch::Sender<usize>,
}

/// Conta a conexão enquanto ela espera a vez, inclusive se o prazo dela estourar no meio.
struct Waiting<'a>(&'a watch::Sender<usize>);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|waiting| *waiting -= 1);
    }
}

impl Restore {
    /// Nenhum no KDE, que segue pela pré-autorização homologada.
    pub fn for_session(cert: &Path) -> Option<Arc<Self>> {
        let desktops = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
        Self::for_desktops(&desktops, cert).map(Arc::new)
    }

    fn for_desktops(desktops: &str, cert: &Path) -> Option<Self> {
        if crate::curtain::kde_session(desktops) {
            return None;
        }
        Some(Self {
            path: cert.with_file_name(TOKEN_FILE),
            turn: tokio::sync::Mutex::new(()),
            waiting: watch::Sender::new(0),
        })
    }

    /// A vez de uma conexão.
    async fn take_turn(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.waiting.send_modify(|waiting| *waiting += 1);
        let _waiting = Waiting(&self.waiting);
        self.turn.lock().await
    }

    /// Completa quando alguma conexão espera a vez.
    async fn claimed(&self) {
        let _ = self
            .waiting
            .subscribe()
            .wait_for(|&waiting| waiting > 0)
            .await;
    }

    fn load(&self) -> Option<String> {
        let token = std::fs::read_to_string(&self.path).ok()?;
        let token = token.trim();
        let valid =
            !token.is_empty() && token.len() <= 256 && token.bytes().all(|b| b.is_ascii_graphic());
        valid.then(|| token.to_owned())
    }

    fn store(&self, token: &str) {
        let tmp = self.path.with_extension("tmp");
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut file| file.write_all(token.as_bytes()))
            .and_then(|()| std::fs::rename(&tmp, &self.path));
        if let Err(e) = written {
            // O token usado já não vale: a próxima conexão abre o diálogo.
            tracing::warn!(error = %e, "token de restauração do portal não gravado");
        }
    }

    pub fn is_missing(&self) -> bool {
        self.load().is_none()
    }

    /// Liberação parcial (sem teclado e mouse), que o portal guarda mesmo assim: sai do PermissionStore
    /// e do disco, e a próxima subida pede de novo.
    async fn forget(&self, bus: &ashpd::zbus::Connection, token: &str) {
        let _ = std::fs::remove_file(&self.path);
        let deleted = bus
            .call_method(
                Some("org.freedesktop.impl.portal.PermissionStore"),
                "/org/freedesktop/impl/portal/PermissionStore",
                Some("org.freedesktop.impl.portal.PermissionStore"),
                "Delete",
                &(RESTORE_TABLE, token),
            )
            .await;
        if let Err(e) = deleted {
            tracing::debug!(error = %e, "liberação parcial do portal não apagada");
        }
    }
}

/// Pede a liberação na console ao subir, sem token: é quando o titular acabou de criar o endpoint ou de
/// entrar na sessão. Recusada ou sem resposta, a próxima subida pede de novo. A conexão que chegar com o
/// diálogo aberto fica com a vez: este pedido fecha o diálogo, e ela abre o dela, que guarda o token do
/// mesmo jeito.
pub async fn authorize(restore: Arc<Restore>) {
    let _turn = restore.turn.lock().await;
    if !restore.is_missing() {
        return;
    }
    tracing::info!("pedindo na console a liberação do acesso remoto pelo portal");
    let asked = async {
        let bus = ashpd::zbus::Connection::session().await?;
        let remote = RemoteDesktop::with_connection(bus.clone()).await?;
        let screencast = Screencast::with_connection(bus.clone()).await?;
        let session = remote.create_session(Default::default()).await?;
        // A liberação guardada vale para o que foi pedido nela: sem o Clipboard aqui, as conexões
        // restauradas ficariam sem área de transferência mesmo com a política liberando.
        let _clipboard = request_clipboard(bus.clone(), &session).await;
        // A resposta que chegar junto com a conexão ainda vale: o token guardado serve a ela.
        let role = Role::Main { clipboard: true };
        let negotiated = tokio::select! {
            biased;
            negotiated = tokio::time::timeout(
                AUTHORIZE_TIMEOUT,
                negotiate(&bus, &remote, &screencast, &session, Mode::Shared, role, Some(&restore)),
            ) => Some(negotiated),
            () = restore.claimed() => None,
        };
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, session.close()).await;
        anyhow::Ok(negotiated)
    };
    match asked.await {
        Ok(Some(Ok(Ok(_)))) if !restore.is_missing() => {
            tracing::info!("acesso remoto liberado na console; o portal não pergunta de novo");
        }
        Ok(Some(Ok(Ok(_)))) => tracing::warn!("o portal liberou sem token de restauração"),
        Ok(Some(Ok(Err(e)))) => tracing::warn!(error = %e, "liberação do portal recusada"),
        Ok(Some(Err(_))) => tracing::warn!("liberação do portal sem resposta na console"),
        Ok(None) => tracing::info!("liberação ao subir cedida à conexão que chegou"),
        Err(e) => tracing::warn!(error = %e, "portal indisponível para a liberação"),
    }
}

pub struct Portal {
    remote: RemoteDesktop,
    session: Session<RemoteDesktop>,
    /// Só com a área de transferência liberada no `Start`.
    clipboard: Option<Clipboard>,
    clipboard_signals: Mutex<Option<ClipboardSignals>>,
    /// Pelo menos um.
    monitors: Vec<Monitor>,
    cursor_metadata: bool,
}

/// Um monitor que a sessão mostra, com o stream dele no PipeWire.
pub struct Monitor {
    node_id: u32,
    /// Canto no espaço lógico do compositor; o portal só informa o do monitor físico.
    position: Option<(i32, i32)>,
    /// Tamanho lógico do monitor, o espaço das coordenadas absolutas do ponteiro. Difere dos pixels do
    /// quadro quando a sessão usa escala. Sem ele, o espaço é o dos pixels.
    logical_size: Option<(f64, f64)>,
    /// Tamanho do monitor no `Start`, o limite que o xdg-desktop-portal impõe à posição absoluta.
    start_size: Option<(f64, f64)>,
    /// Nome da saída no compositor (o `mapping_id` do stream), para posicionar o monitor virtual.
    output: Option<String>,
    pointer: Mutex<Option<Pointer>>,
}

impl Monitor {
    pub fn node_id(&self) -> u32 {
        self.node_id
    }

    pub fn position(&self) -> Option<(i32, i32)> {
        self.position
    }

    pub fn logical_size(&self) -> Option<(f64, f64)> {
        self.logical_size
    }

    pub fn output(&self) -> Option<&str> {
        self.output.as_deref()
    }

    fn to_logical(&self, x: f64, y: f64, frame_size: Option<(u16, u16)>) -> (f64, f64) {
        match (self.logical_size, frame_size) {
            (Some((lw, lh)), Some((fw, fh))) if fw > 0 && fh > 0 => {
                (x * lw / f64::from(fw), y * lh / f64::from(fh))
            }
            _ => (x, y),
        }
    }
}

/// Última posição do ponteiro, no espaço lógico, e o tamanho do quadro em que ela foi dada.
#[derive(Clone, Copy)]
struct Pointer {
    at: (f64, f64),
    frame_size: Option<(u16, u16)>,
}

/// O portal falhou sem dizer por quê, que é como o do KDE responde quando a sessão não tem monitor físico
/// ligado. Pedido negado por alguém é outra resposta (`Cancelled`).
pub fn without_monitors(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref(),
        Some(ashpd::Error::Response(ResponseError::Other))
    )
}

struct Negotiated {
    monitors: Vec<Monitor>,
    cursor_metadata: bool,
    clipboard_enabled: bool,
}

/// O que o portal relata da área de transferência da sessão.
pub enum ClipboardSignal {
    /// Cópia na sessão; `ours`: a oferta desta conexão.
    OwnerChanged { ours: bool, mime_types: Vec<String> },
    /// Um aplicativo da sessão cola o que esta conexão ofereceu.
    Transfer { serial: u32 },
}

/// Sinais do Clipboard, assinados antes do `Start` para nenhuma cópia se perder.
pub struct ClipboardSignals(Pin<Box<dyn Stream<Item = ClipboardSignal> + Send>>);

impl ClipboardSignals {
    pub async fn next(&mut self) -> Option<ClipboardSignal> {
        self.0.next().await
    }
}

impl Portal {
    /// Devolve uma conexão ao PipeWire por monitor, na ordem de `monitors()`.
    pub async fn start(
        mode: Mode,
        role: Role,
        restore: Option<&Restore>,
    ) -> anyhow::Result<(Self, Vec<OwnedFd>)> {
        let deadline = tokio::time::Instant::now() + START_TIMEOUT;
        let late = || {
            anyhow!(
                "o portal não liberou a tela em {}s: falta a pré-autorização do app {APP_ID}?",
                START_TIMEOUT.as_secs()
            )
        };
        let (bus, remote, screencast, session) = tokio::time::timeout_at(deadline, async {
            // Conexão própria, não a compartilhada do ashpd: os sinais do Clipboard que chegam a ela são
            // só da sessão desta conexão, mesmo com outra conexão no ar durante a troca.
            let bus = ashpd::zbus::Connection::session()
                .await
                .context("barramento de sessão")?;
            let remote = RemoteDesktop::with_connection(bus.clone())
                .await
                .context("portal RemoteDesktop")?;
            let screencast = Screencast::with_connection(bus.clone())
                .await
                .context("portal ScreenCast")?;
            let session = remote
                .create_session(Default::default())
                .await
                .context("sessão do portal")?;
            anyhow::Ok((bus, remote, screencast, session))
        })
        .await
        .map_err(|_| late())??;
        let started = tokio::time::timeout_at(deadline, async {
            let clipboard = match role {
                Role::Main { clipboard: true } => request_clipboard(bus.clone(), &session).await,
                _ => None,
            };
            let negotiated = {
                let _turn = match restore {
                    Some(restore) => Some(restore.take_turn().await),
                    None => None,
                };
                negotiate(&bus, &remote, &screencast, &session, mode, role, restore).await?
            };
            // Uma conexão por stream: cada captura tem o laço do PipeWire dela.
            let mut fds = Vec::with_capacity(negotiated.monitors.len());
            for _ in &negotiated.monitors {
                let fd = screencast
                    .open_pipe_wire_remote(&session, Default::default())
                    .await
                    .context("PipeWire do portal")?;
                fds.push(fd);
            }
            anyhow::Ok((clipboard, negotiated, fds))
        })
        .await
        .map_err(|_| late())
        .flatten();
        let (clipboard, negotiated, fds) = match started {
            Ok(started) => started,
            Err(e) => {
                // Fechar a sessão some com o diálogo que ninguém respondeu.
                let _ = tokio::time::timeout(CLOSE_TIMEOUT, session.close()).await;
                return Err(e);
            }
        };
        let (clipboard, signals) = match clipboard {
            Some((proxy, signals)) if negotiated.clipboard_enabled => (Some(proxy), Some(signals)),
            Some(_) => {
                tracing::info!(
                    "o portal não liberou a área de transferência; a conexão segue sem ela"
                );
                (None, None)
            }
            None => (None, None),
        };
        let portal = Self {
            remote,
            session,
            clipboard,
            clipboard_signals: Mutex::new(signals),
            monitors: negotiated.monitors,
            cursor_metadata: negotiated.cursor_metadata,
        };
        Ok((portal, fds))
    }

    pub fn monitors(&self) -> &[Monitor] {
        &self.monitors
    }

    /// Sem metadado, o cursor vem desenhado no quadro e o do cliente precisa sumir.
    pub fn cursor_metadata(&self) -> bool {
        self.cursor_metadata
    }

    pub fn has_clipboard(&self) -> bool {
        self.clipboard.is_some()
    }

    /// Só uma vez: quem pega os sinais é a tarefa da área de transferência da conexão.
    pub fn take_clipboard_signals(&self) -> Option<ClipboardSignals> {
        self.clipboard_signals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn clipboard(&self) -> anyhow::Result<&Clipboard> {
        self.clipboard
            .as_ref()
            .context("o portal não liberou a área de transferência")
    }

    pub async fn set_selection(&self, mime_types: &[&str]) -> anyhow::Result<()> {
        let options = SetSelectionOptions::default().set_mime_types(mime_types);
        self.clipboard()?
            .set_selection(&self.session, options)
            .await
            .context("oferta do texto do cliente à sessão")
    }

    pub async fn selection_read(&self, mime_type: &str) -> anyhow::Result<OwnedFd> {
        let fd = self
            .clipboard()?
            .selection_read(&self.session, mime_type)
            .await
            .context("leitura da área de transferência da sessão")?;
        Ok(fd.into())
    }

    pub async fn selection_write(&self, serial: u32) -> anyhow::Result<OwnedFd> {
        let fd = self
            .clipboard()?
            .selection_write(&self.session, serial)
            .await
            .context("escrita na área de transferência da sessão")?;
        Ok(fd.into())
    }

    pub async fn selection_write_done(&self, serial: u32, success: bool) -> anyhow::Result<()> {
        self.clipboard()?
            .selection_write_done(&self.session, serial, success)
            .await
            .context("fim da colagem na sessão")
    }

    /// `monitor` é onde o ponteiro anda, um índice de `monitors()`; `frame_size` é o tamanho do quadro
    /// dele em pixels, para levar o ponteiro ao espaço lógico.
    pub async fn apply(
        &self,
        monitor: usize,
        action: Action,
        frame_size: Option<(u16, u16)>,
    ) -> ashpd::Result<()> {
        let s = &self.session;
        let monitor = self.monitors.get(monitor).unwrap_or(&self.monitors[0]);
        let state = |pressed| {
            if pressed {
                KeyState::Pressed
            } else {
                KeyState::Released
            }
        };
        match action {
            Action::Key { code, pressed } => {
                self.remote
                    .notify_keyboard_keycode(s, code, state(pressed), Default::default())
                    .await
            }
            Action::Keysym { keysym, pressed } => {
                self.remote
                    .notify_keyboard_keysym(s, keysym, state(pressed), Default::default())
                    .await
            }
            Action::MoveTo { x, y } => {
                let to = monitor.to_logical(x, y, frame_size);
                let node = monitor.node_id;
                let last = *monitor
                    .pointer
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                // A posição de antes de um redimensionamento não vale: o KWin pode ter empurrado o
                // ponteiro para dentro do monitor menor.
                let last = last
                    .filter(|last| last.frame_size == frame_size)
                    .map(|last| last.at);
                let (jump, motion) = plan_motion(monitor.start_size, last, to);
                if let Some((x, y)) = jump {
                    self.remote
                        .notify_pointer_motion_absolute(s, node, x, y, Default::default())
                        .await?;
                }
                match motion {
                    Motion::Absolute(x, y) => {
                        self.remote
                            .notify_pointer_motion_absolute(s, node, x, y, Default::default())
                            .await?;
                    }
                    Motion::Relative(dx, dy) => {
                        self.remote
                            .notify_pointer_motion(s, dx, dy, Default::default())
                            .await?;
                    }
                }
                *monitor
                    .pointer
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(Pointer { at: to, frame_size });
                Ok(())
            }
            Action::MoveBy { dx, dy } => {
                // O KWin prende o ponteiro na tela: a última posição já não se deduz da diferença.
                for monitor in &self.monitors {
                    *monitor
                        .pointer
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = None;
                }
                self.remote
                    .notify_pointer_motion(s, dx, dy, Default::default())
                    .await
            }
            Action::Button { button, pressed } => {
                self.remote
                    .notify_pointer_button(s, button, state(pressed), Default::default())
                    .await
            }
            Action::Scroll { horizontal, steps } => {
                let axis = if horizontal {
                    Axis::Horizontal
                } else {
                    Axis::Vertical
                };
                self.remote
                    .notify_pointer_axis_discrete(s, axis, steps, Default::default())
                    .await
            }
        }
    }

    /// Com prazo, como no `start`: um portal que não responde ao `Close` prenderia o fim da conexão e os
    /// rearranjos dos monitores seguintes.
    pub async fn close(&self) {
        match tokio::time::timeout(CLOSE_TIMEOUT, self.session.close()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::debug!(error = %e, "sessão do portal já encerrada"),
            Err(_) => tracing::warn!("o portal não respondeu ao fechamento da sessão"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Motion {
    Absolute(f64, f64),
    Relative(f64, f64),
}

/// Movimento do ponteiro até `to`, no espaço lógico, e o salto absoluto que vem antes dele, se houver.
/// O xdg-desktop-portal recusa a posição absoluta fora do tamanho do monitor no `Start` ("Invalid
/// position"), e o monitor virtual do modo privado cresce depois dele com o cliente (T-227). Além dali,
/// o ponteiro anda pela diferença desde a última posição; sem ela, salta antes até a borda.
fn plan_motion(
    start_size: Option<(f64, f64)>,
    last: Option<(f64, f64)>,
    (x, y): (f64, f64),
) -> (Option<(f64, f64)>, Motion) {
    match start_size {
        Some((width, height)) if x >= width || y >= height => {
            let edge = (x.min(width - 1.0), y.min(height - 1.0));
            let (from, jump) = match last {
                Some(last) => (last, None),
                None => (edge, Some(edge)),
            };
            (jump, Motion::Relative(x - from.0, y - from.1))
        }
        _ => (None, Motion::Absolute(x, y)),
    }
}

/// Antes do `Start`, com os sinais já assinados. Portal sem a interface deixa a conexão sem área de
/// transferência.
async fn request_clipboard(
    bus: ashpd::zbus::Connection,
    session: &Session<RemoteDesktop>,
) -> Option<(Clipboard, ClipboardSignals)> {
    let requested = async {
        let clipboard = Clipboard::with_connection(bus).await?;
        let owner = clipboard
            .receive_signal("SelectionOwnerChanged")
            .await?
            .filter_map(|message| async move {
                let (_, changed): (OwnedObjectPath, SelectionOwnerChanged) =
                    message.body().deserialize().ok()?;
                Some(ClipboardSignal::OwnerChanged {
                    ours: changed.session_is_owner().unwrap_or(false),
                    mime_types: changed.mime_types().to_vec(),
                })
            });
        let transfer = clipboard
            .receive_signal("SelectionTransfer")
            .await?
            .filter_map(|message| async move {
                let (_, _, serial): (OwnedObjectPath, String, u32) =
                    message.body().deserialize().ok()?;
                Some(ClipboardSignal::Transfer { serial })
            });
        clipboard.request(session, Default::default()).await?;
        let signals = ClipboardSignals(Box::pin(futures_util::stream::select(owner, transfer)));
        Ok::<_, ashpd::Error>((clipboard, signals))
    };
    match requested.await {
        Ok(requested) => Some(requested),
        Err(e) => {
            tracing::info!(error = %e, "portal sem área de transferência; a conexão segue sem ela");
            None
        }
    }
}

async fn negotiate(
    bus: &ashpd::zbus::Connection,
    remote: &RemoteDesktop,
    screencast: &Screencast,
    session: &Session<RemoteDesktop>,
    mode: Mode,
    role: Role,
    restore: Option<&Restore>,
) -> anyhow::Result<Negotiated> {
    let mut devices = SelectDevicesOptions::default().set_devices(role.devices());
    // Numa sessão do RemoteDesktop, a persistência vai no `SelectDevices`, não no `SelectSources`.
    if let Some(restore) = restore {
        let token = restore.load();
        devices = devices
            .set_persist_mode(PersistMode::ExplicitlyRevoked)
            .set_restore_token(token.as_deref());
    }
    remote
        .select_devices(session, devices)
        .await?
        .response()
        .context("entrada pelo portal")?;
    // Cursor em metadado: o cliente desenha o ponteiro na hora, sem esperar o quadro.
    let cursor_metadata = screencast
        .available_cursor_modes()
        .await
        .is_ok_and(|modes| modes.contains(CursorMode::METADATA));
    let cursor_mode = if cursor_metadata {
        CursorMode::METADATA
    } else {
        CursorMode::EMBEDDED
    };
    // No compartilhado, todos os monitores físicos: o KDE pré-autorizado entrega todos, e o diálogo do
    // GNOME deixa escolher. O monitor virtual é um por sessão (cada monitor a mais do cliente abre outra).
    let (sources, multiple) = match mode {
        Mode::Shared => (SourceType::MONITOR, true),
        Mode::Private => (SourceType::VIRTUAL, false),
    };
    screencast
        .select_sources(
            session,
            SelectSourcesOptions::default()
                .set_cursor_mode(cursor_mode)
                .set_sources(sources)
                .set_multiple(multiple),
        )
        .await?
        .response()
        .context("monitor pelo portal")?;
    let started = remote
        .start(session, None, Default::default())
        .await?
        .response()
        .context("início da sessão do portal")?;
    if !started.devices().contains(role.devices()) {
        if let (Some(restore), Some(token)) = (restore, started.restore_token()) {
            restore.forget(bus, token).await;
        }
        // No GNOME, a chave "Permitir interação remota" do diálogo vem desligada.
        bail!("o portal não liberou teclado e mouse (sem a interação remota no diálogo?)");
    }
    let monitors: Vec<Monitor> = started
        .streams()
        .iter()
        .take(MAX_MONITORS)
        .map(|stream| {
            let start_size = stream
                .size()
                .filter(|&(w, h)| w > 0 && h > 0)
                .map(|(w, h)| (f64::from(w), f64::from(h)));
            Monitor {
                node_id: stream.pipe_wire_node_id(),
                position: stream.position(),
                // O monitor virtual tem escala 1 e muda de tamanho com o cliente (T-190): o tamanho do
                // `Start` logo deixa de valer.
                logical_size: match mode {
                    Mode::Shared => start_size,
                    Mode::Private => None,
                },
                start_size,
                output: stream.mapping_id().map(str::to_owned),
                pointer: Mutex::new(None),
            }
        })
        .collect();
    if monitors.is_empty() {
        bail!("o portal não entregou nenhum monitor");
    }
    // Só a liberação completa fica guardada: a que só mostra a tela restauraria, sem diálogo, conexões
    // que caem por falta de teclado e mouse.
    if let (Some(restore), Some(next)) = (restore, started.restore_token()) {
        restore.store(next);
    }
    Ok(Negotiated {
        monitors,
        cursor_metadata,
        clipboard_enabled: started.is_clipboard_enabled(),
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn pointer_beyond_the_start_size_moves_by_the_difference() {
        let start = Some((1388.0, 994.0));
        assert_eq!(
            plan_motion(start, None, (300.0, 200.0)),
            (None, Motion::Absolute(300.0, 200.0))
        );
        assert_eq!(
            plan_motion(None, Some((1.0, 1.0)), (1800.0, 1150.0)),
            (None, Motion::Absolute(1800.0, 1150.0))
        );
        assert_eq!(
            plan_motion(start, Some((1000.0, 600.0)), (1800.0, 1150.0)),
            (None, Motion::Relative(800.0, 550.0))
        );
        // Sem a última posição, o ponteiro salta antes até a borda do tamanho do `Start`.
        assert_eq!(
            plan_motion(start, None, (1800.0, 500.0)),
            (Some((1387.0, 500.0)), Motion::Relative(413.0, 0.0))
        );
        // A própria borda já fica fora.
        assert_eq!(
            plan_motion(start, Some((0.0, 0.0)), (1388.0, 0.0)),
            (None, Motion::Relative(1388.0, 0.0))
        );
    }

    #[test]
    fn only_kde_goes_without_a_token() {
        let cert = Path::new("/dados/everydesk/rdpd/rdpd.crt");
        assert!(Restore::for_desktops("KDE", cert).is_none());
        assert!(Restore::for_desktops("kde:plasma", cert).is_none());
        for desktops in ["GNOME", "ubuntu:GNOME", ""] {
            let restore = Restore::for_desktops(desktops, cert).unwrap();
            assert_eq!(
                restore.path,
                Path::new("/dados/everydesk/rdpd/portal.token")
            );
        }
    }

    #[test]
    fn token_stays_private_and_is_replaced_whole() {
        let dir = tempfile::tempdir().unwrap();
        let restore = Restore::for_desktops("GNOME", &dir.path().join("rdpd.crt")).unwrap();
        assert!(restore.is_missing());
        restore.store("primeiro");
        assert_eq!(restore.load().as_deref(), Some("primeiro"));
        let mode = std::fs::metadata(&restore.path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        restore.store("segundo");
        assert_eq!(restore.load().as_deref(), Some("segundo"));
        assert!(!dir.path().join("portal.tmp").exists());
    }

    /// O `authorize` segura a vez com o diálogo aberto e cede assim que uma conexão espera por ela, em vez
    /// de prendê-la até o titular responder.
    #[tokio::test]
    async fn connection_takes_the_turn_from_the_startup_request() {
        let dir = tempfile::tempdir().unwrap();
        let restore = Restore::for_desktops("GNOME", &dir.path().join("rdpd.crt")).unwrap();
        let short = Duration::from_millis(20);
        let asking = restore.turn.lock().await;
        let claimed = restore.claimed();
        tokio::pin!(claimed);
        assert!(tokio::time::timeout(short, &mut claimed).await.is_err());

        let connection = restore.take_turn();
        tokio::pin!(connection);
        assert!(tokio::time::timeout(short, &mut connection).await.is_err());
        tokio::time::timeout(Duration::from_secs(1), &mut claimed)
            .await
            .expect("o pedido ao subir percebe a conexão");
        drop(asking);
        let _turn = tokio::time::timeout(Duration::from_secs(1), connection)
            .await
            .expect("a conexão fica com a vez");
        assert_eq!(*restore.waiting.borrow(), 0);
    }

    /// Conexão cujo prazo estourou na espera deixa de contar: um pedido ao subir depois dela não cede a
    /// vez a ninguém.
    #[tokio::test]
    async fn connection_that_gives_up_stops_waiting_for_the_turn() {
        let dir = tempfile::tempdir().unwrap();
        let restore = Restore::for_desktops("GNOME", &dir.path().join("rdpd.crt")).unwrap();
        let held = restore.turn.lock().await;
        let short = Duration::from_millis(20);
        assert!(
            tokio::time::timeout(short, restore.take_turn())
                .await
                .is_err()
        );
        assert_eq!(*restore.waiting.borrow(), 0);
        assert!(
            tokio::time::timeout(short, restore.claimed())
                .await
                .is_err()
        );
        drop(held);
    }

    #[test]
    fn garbled_token_counts_as_missing() {
        let dir = tempfile::tempdir().unwrap();
        let restore = Restore::for_desktops("GNOME", &dir.path().join("rdpd.crt")).unwrap();
        for bad in [
            String::new(),
            " \n".into(),
            "com espaço".into(),
            "x".repeat(257),
        ] {
            std::fs::write(&restore.path, &bad).unwrap();
            assert!(restore.is_missing(), "{bad:?}");
        }
        std::fs::write(&restore.path, "4c2e-9f1a\n").unwrap();
        assert_eq!(restore.load().as_deref(), Some("4c2e-9f1a"));
    }
}
