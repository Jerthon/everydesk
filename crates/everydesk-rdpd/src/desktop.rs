//! Tela e entrada da sessão do titular pelo portal. O portal e a captura começam no primeiro pedido de
//! quadros, que o IronRDP só faz depois da conferência pelo PAM, e terminam com a conexão. O desktop junta
//! os monitores, cada um na posição dele (T-190): no modo compartilhado, os monitores físicos da sessão do
//! portal; no privado, um monitor virtual por monitor do cliente, cada um com a sessão do portal dele, que
//! segue o tamanho e a posição do layout do `disp`. Cada monitor sai como bitmap no lugar dele e o canal
//! gráfico (gfx.rs) compõe a tela inteira; a entrada vai ao monitor sob o ponteiro.

use std::collections::VecDeque;
use std::num::{NonZeroU16, NonZeroUsize};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, bail};
use async_trait::async_trait;
use ironrdp_displaycontrol::pdu::{DisplayControlMonitorLayout, MonitorLayoutEntry};
use ironrdp_pdu::gcc;
use ironrdp_server::{
    BitmapUpdate, DesktopSize, DisplayUpdate, KeyboardEvent, MouseEvent, RGBAPointer,
    RdpServerDisplay, RdpServerDisplayUpdates, RdpServerInputHandler,
};
use tokio::sync::{Notify, oneshot, watch};
use tokio::time::Instant;

use crate::capture::{Capture, Cursor, Frame, Frames};
use crate::config::Mode;
use crate::keymap::Typist;
use crate::kscreen;
use crate::portal::{self, MAX_MONITORS, Portal, Restore, Role};
use everydesk_rdpd::input::{Action, Held, Translator};

/// Rajada maior que isto com o portal travado descarta eventos em vez de crescer sem limite.
const INPUT_QUEUE: usize = 512;
/// Soltura passa do teto comum: perdida, a tecla ou o botão ficariam presos na sessão até o fim da
/// conexão. Este teto só pega cliente que manda soltura sem parar com o portal travado.
const RELEASE_QUEUE: usize = 2 * INPUT_QUEUE;
/// Cada quadro é comparado inteiro com o anterior e as diferenças vão em RemoteFX, tudo na CPU: uns
/// 30 por segundo de cada monitor bastam para trabalho de escritório.
const FRAME_INTERVAL: Duration = Duration::from_millis(33);
/// Teto da área do desktop: o maior quadro do H.264 (nível 6.2, 139.264 macroblocos de 16×16), uns
/// 35 Mpx. Monitor do layout que passaria dele fica de fora, menos o primeiro.
const MAX_AREA: i64 = 139_264 * 256;
/// Fechar as sessões do portal é cortesia (cada uma fecha sozinha quando a conexão dela ao barramento
/// cai); a conexão não espera mais que isso por elas.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// A saída de uma sessão do portal que acabou de começar pode demorar um instante a aparecer no KWin.
const ARRANGE_ATTEMPTS: u32 = 3;
const ARRANGE_RETRY: Duration = Duration::from_millis(300);
/// A sessão que acabou de voltar da tela de login leva um instante para religar os monitores físicos, e até
/// lá o portal do KDE recusa na hora (T-267). Placa que demora a trocar de modo leva mais.
const PHYSICAL_WAIT: Duration = Duration::from_secs(5);
const PHYSICAL_RETRY: Duration = Duration::from_millis(200);

/// Tamanho anunciado antes da primeira captura do processo no modo compartilhado; o real chega como
/// redimensionamento, e as conexões seguintes já começam nele. No modo privado vale o do cliente.
pub const INITIAL_SIZE: DesktopSize = DesktopSize {
    width: 1024,
    height: 768,
};

/// O que o cliente soube na última ativação: o tamanho do desktop e, no modo compartilhado com mais de um
/// monitor físico, onde cada um fica nele, para o Monitor Layout PDU (T-246).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Activation {
    pub size: DesktopSize,
    pub monitors: Vec<gcc::Monitor>,
}

impl Activation {
    pub const INITIAL: Self = Self {
        size: INITIAL_SIZE,
        monitors: Vec::new(),
    };
}

pub type LastSize = Arc<Mutex<Activation>>;

/// Onde um monitor fica: no modo privado, o monitor do cliente, em pixels, com o primário em 0,0; no
/// compartilhado, o monitor físico no espaço lógico do compositor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Slot {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

impl Slot {
    fn sized(size: DesktopSize) -> Self {
        Self {
            x: 0,
            y: 0,
            width: size.width.into(),
            height: size.height.into(),
        }
    }

    fn size(self) -> DesktopSize {
        DesktopSize {
            width: u16::try_from(self.width).unwrap_or(u16::MAX),
            height: u16::try_from(self.height).unwrap_or(u16::MAX),
        }
    }

    fn overlaps(&self, other: &Self) -> bool {
        let span = |at: i32, size: u32| (i64::from(at), i64::from(at) + i64::from(size));
        let ((left, right), (top, bottom)) = (span(self.x, self.width), span(self.y, self.height));
        let ((o_left, o_right), (o_top, o_bottom)) =
            (span(other.x, other.width), span(other.y, other.height));
        left < o_right && o_left < right && top < o_bottom && o_top < bottom
    }
}

/// Retângulo de um monitor no desktop, em pixels, com o conjunto começando em 0,0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Placed {
    x: u16,
    y: u16,
    width: u16,
    height: u16,
}

/// Cada monitor no desktop, no tamanho do quadro dele (sem quadro ainda, no do lugar) e com o canto do
/// conjunto em 0,0, e o tamanho do desktop. `scaled`: lugares no espaço lógico do compositor, levados a
/// pixels pela maior escala entre os monitores; com escalas diferentes sobra espaço entre eles, mas
/// nenhum cobre outro. `None` quando o desktop não cabe no protocolo.
fn place(
    slots: &[Slot],
    frames: &[Option<(u16, u16)>],
    scaled: bool,
) -> Option<(Vec<Placed>, DesktopSize)> {
    let scale = match scaled {
        true => slots
            .iter()
            .zip(frames)
            .filter_map(|(slot, frame)| {
                let (width, _) = (*frame)?;
                (slot.width > 0).then(|| f64::from(width) / f64::from(slot.width))
            })
            .reduce(f64::max)
            .unwrap_or(1.0),
        false => 1.0,
    };
    let pixels = |value: i64| u16::try_from((value as f64 * scale).round() as i64).ok();
    let left = slots.iter().map(|slot| i64::from(slot.x)).min()?;
    let top = slots.iter().map(|slot| i64::from(slot.y)).min()?;
    let mut placed = Vec::with_capacity(slots.len());
    let (mut right, mut bottom) = (0_u32, 0_u32);
    for (slot, frame) in slots.iter().zip(frames) {
        let x = pixels(i64::from(slot.x) - left)?;
        let y = pixels(i64::from(slot.y) - top)?;
        let (width, height) = match *frame {
            Some(size) => size,
            None => (
                pixels(i64::from(slot.width))?,
                pixels(i64::from(slot.height))?,
            ),
        };
        right = right.max(u32::from(x) + u32::from(width));
        bottom = bottom.max(u32::from(y) + u32::from(height));
        placed.push(Placed {
            x,
            y,
            width,
            height,
        });
    }
    let size = DesktopSize {
        width: u16::try_from(right).ok()?,
        height: u16::try_from(bottom).ok()?,
    };
    Some((placed, size))
}

/// Os monitores no Monitor Layout PDU: bordas inclusivas e o primeiro (o do portal) em 0,0, onde o
/// protocolo põe o primário.
fn layout_monitors(placed: &[Placed]) -> Vec<gcc::Monitor> {
    let Some(first) = placed.first() else {
        return Vec::new();
    };
    placed
        .iter()
        .enumerate()
        .map(|(index, monitor)| {
            let left = i32::from(monitor.x) - i32::from(first.x);
            let top = i32::from(monitor.y) - i32::from(first.y);
            gcc::Monitor {
                left,
                top,
                right: left + i32::from(monitor.width) - 1,
                bottom: top + i32::from(monitor.height) - 1,
                flags: match index {
                    0 => gcc::MonitorFlags::PRIMARY,
                    _ => gcc::MonitorFlags::empty(),
                },
            }
        })
        .collect()
}

/// O monitor sob o ponto e a posição nele. Na sobra do retângulo de todos (monitores de tamanhos
/// diferentes), o monitor mais perto, com o ponto trazido para dentro dele.
fn locate(placed: &[Placed], x: f64, y: f64) -> Option<(usize, f64, f64)> {
    let mut nearest: Option<(f64, usize, f64, f64)> = None;
    for (index, monitor) in placed.iter().enumerate() {
        let (left, top) = (f64::from(monitor.x), f64::from(monitor.y));
        let right = (left + f64::from(monitor.width) - 1.0).max(left);
        let bottom = (top + f64::from(monitor.height) - 1.0).max(top);
        let (inside_x, inside_y) = (x.clamp(left, right), y.clamp(top, bottom));
        let distance = (x - inside_x).powi(2) + (y - inside_y).powi(2);
        if nearest.is_none_or(|(closest, ..)| distance < closest) {
            nearest = Some((distance, index, inside_x - left, inside_y - top));
        }
    }
    nearest.map(|(_, index, x, y)| (index, x, y))
}

/// Índices dos lugares que ficam, na ordem: o retângulo de todos cabe no protocolo e no teto de área, e
/// nenhum cobre outro (monitores espelhados no cliente). O primeiro sempre fica.
fn within_limits(slots: &[Slot]) -> Vec<usize> {
    let mut kept: Vec<usize> = Vec::new();
    let mut bounds: Option<(i64, i64, i64, i64)> = None;
    for (index, slot) in slots.iter().enumerate().take(MAX_MONITORS) {
        let (x, y) = (i64::from(slot.x), i64::from(slot.y));
        let (right, bottom) = (x + i64::from(slot.width), y + i64::from(slot.height));
        let next = match bounds {
            Some((l, t, r, b)) => (l.min(x), t.min(y), r.max(right), b.max(bottom)),
            None => (x, y, right, bottom),
        };
        let (width, height) = (next.2 - next.0, next.3 - next.1);
        let fits = width <= i64::from(u16::MAX)
            && height <= i64::from(u16::MAX)
            && width * height <= MAX_AREA;
        let covers = kept.iter().any(|&other| slots[other].overlaps(slot));
        if kept.is_empty() || (fits && !covers) {
            bounds = Some(next);
            kept.push(index);
        }
    }
    kept
}

/// Os monitores do layout do cliente, o primário primeiro, no tamanho que o MS-RDPEDISP aceita.
fn client_slots(layout: &DisplayControlMonitorLayout) -> Vec<Slot> {
    let mut monitors: Vec<&MonitorLayoutEntry> = layout.monitors().iter().collect();
    monitors.sort_by_key(|monitor| !monitor.is_primary());
    let slots: Vec<Slot> = monitors
        .into_iter()
        .map(|monitor| {
            let (x, y) = monitor.position().unwrap_or((0, 0));
            let (width, height) = monitor.dimensions();
            let (width, height) = MonitorLayoutEntry::adjust_display_size(width, height);
            Slot {
                x,
                y,
                width,
                height,
            }
        })
        .collect();
    within_limits(&slots)
        .into_iter()
        .map(|index| slots[index])
        .collect()
}

/// Os monitores do Client Monitor Data, o principal primeiro e as posições relativas a ele, como no
/// `disp`. As bordas direita e de baixo são inclusivas (MS-RDPBCGR 2.2.1.3.6.1); um monitor sem área
/// descarta a lista, e a conexão fica no tamanho do Client Core Data.
fn connection_slots(monitors: &[gcc::Monitor]) -> Vec<Slot> {
    let primary = monitors
        .iter()
        .find(|monitor| monitor.flags.contains(gcc::MonitorFlags::PRIMARY))
        .or(monitors.first());
    let Some(primary) = primary else {
        return Vec::new();
    };
    let mut ordered: Vec<&gcc::Monitor> = monitors.iter().collect();
    ordered.sort_by_key(|monitor| !std::ptr::eq(*monitor, primary));
    let side = |from: i32, to: i32| {
        u32::try_from(i64::from(to) - i64::from(from) + 1)
            .ok()
            .filter(|side| *side > 0)
    };
    let offset = |value: i32, origin: i32| i32::try_from(i64::from(value) - i64::from(origin)).ok();
    let slots: Option<Vec<Slot>> = ordered
        .into_iter()
        .map(|monitor| {
            let width = side(monitor.left, monitor.right)?;
            let height = side(monitor.top, monitor.bottom)?;
            let (width, height) = MonitorLayoutEntry::adjust_display_size(width, height);
            Some(Slot {
                x: offset(monitor.left, primary.left)?,
                y: offset(monitor.top, primary.top)?,
                width,
                height,
            })
        })
        .collect();
    let slots = slots.unwrap_or_default();
    within_limits(&slots)
        .into_iter()
        .map(|index| slots[index])
        .collect()
}

/// Os monitores físicos (índice no portal e lugar) na posição do compositor. Se faltar a posição ou o
/// tamanho de algum, só o primeiro: não há como pô-los lado a lado sem sobrepor.
fn physical_slots(monitors: &[portal::Monitor]) -> Vec<(usize, Slot)> {
    let slot = |monitor: &portal::Monitor| {
        let (x, y) = monitor.position()?;
        let (width, height) = monitor.logical_size()?;
        Some(Slot {
            x,
            y,
            width: width.round() as u32,
            height: height.round() as u32,
        })
    };
    match monitors.iter().map(slot).collect::<Option<Vec<Slot>>>() {
        Some(slots) => within_limits(&slots)
            .into_iter()
            .map(|index| (index, slots[index]))
            .collect(),
        None => {
            let size = monitors.first().and_then(portal::Monitor::logical_size);
            let (width, height) =
                size.map_or((0, 0), |(w, h)| (w.round() as u32, h.round() as u32));
            vec![(
                0,
                Slot {
                    x: 0,
                    y: 0,
                    width,
                    height,
                },
            )]
        }
    }
}

/// O que a tela vê de um monitor.
#[derive(Clone)]
struct View {
    slot: Slot,
    frames: Frames,
    cursor: watch::Receiver<Option<Cursor>>,
}

impl View {
    fn frame_size(&self) -> Option<(u16, u16)> {
        self.frames
            .borrow()
            .as_ref()
            .map(|frame| (frame.width, frame.height))
    }
}

/// Os monitores no ar, o principal (teclado e área de transferência) primeiro.
#[derive(Clone)]
struct Views {
    list: Arc<[View]>,
    /// Lugares no espaço lógico do compositor (modo compartilhado).
    scaled: bool,
}

impl Views {
    fn frame_sizes(&self) -> Vec<Option<(u16, u16)>> {
        self.list.iter().map(View::frame_size).collect()
    }

    fn place(&self, frames: &[Option<(u16, u16)>]) -> Option<(Vec<Placed>, DesktopSize)> {
        let slots: Vec<Slot> = self.list.iter().map(|view| view.slot).collect();
        place(&slots, frames, self.scaled)
    }
}

/// O que a entrada vê de um monitor: a sessão do portal que o mostra.
#[derive(Clone)]
struct Screen {
    /// Único no processo: o botão solto vai a quem o apertou, mesmo com a lista mudada no meio.
    id: u64,
    portal: Arc<Portal>,
    /// O monitor na sessão do portal.
    monitor: usize,
}

/// Um monitor no ar: a captura dele e o que a tela e a entrada veem.
struct Shown {
    screen: Screen,
    view: View,
    capture: Capture,
}

impl Shown {
    fn new(portal: Arc<Portal>, monitor: usize, slot: Slot, capture: Capture) -> Self {
        static IDS: AtomicU64 = AtomicU64::new(0);
        Self {
            screen: Screen {
                id: IDS.fetch_add(1, Ordering::Relaxed),
                portal,
                monitor,
            },
            view: View {
                slot,
                frames: capture.frames.clone(),
                cursor: capture.cursor.clone(),
            },
            capture,
        }
    }
}

/// Para as capturas e fecha as sessões do portal: uma por monitor no modo privado, uma para todos no
/// compartilhado.
async fn shutdown(shown: Vec<Shown>) {
    let mut portals: Vec<Arc<Portal>> = Vec::new();
    for Shown {
        screen, capture, ..
    } in shown
    {
        capture.stop();
        if !portals
            .iter()
            .any(|portal| Arc::ptr_eq(portal, &screen.portal))
        {
            portals.push(screen.portal);
        }
    }
    for portal in portals {
        portal.close().await;
    }
}

/// Um monitor virtual do modo privado, com a sessão do portal dele.
async fn start_virtual(
    role: Role,
    slot: Slot,
    restore: Option<&Restore>,
    wake: &Arc<Notify>,
) -> anyhow::Result<Shown> {
    let (portal, fds) = Portal::start(Mode::Private, role, restore).await?;
    let started = fds
        .into_iter()
        .next()
        .context("o portal não entregou o PipeWire do monitor")
        .and_then(|fd| {
            let monitor = &portal.monitors()[0];
            Capture::start(
                fd,
                monitor.node_id(),
                portal.cursor_metadata(),
                Some(slot.size()),
                Arc::clone(wake),
            )
        });
    match started {
        Ok(capture) => Ok(Shown::new(Arc::new(portal), 0, slot, capture)),
        Err(e) => {
            portal.close().await;
            Err(e)
        }
    }
}

struct Connection {
    mode: Mode,
    /// A política libera a área de transferência em alguma direção: só então o portal a recebe.
    clipboard: bool,
    last_size: LastSize,
    /// Modo privado: o último layout do cliente, inclusive o que chega antes de a captura começar.
    layout: watch::Sender<Option<Vec<Slot>>>,
    input: Mutex<Option<Arc<InputQueue>>>,
    live: tokio::sync::Mutex<Option<Live>>,
    /// O primeiro fluxo de quadros já foi pedido: as ativações seguintes são reativações do próprio servidor.
    activated: AtomicBool,
    /// A sessão principal do portal, para a área de transferência, quando a primeira tela a abrir.
    portal: watch::Sender<Option<Arc<Portal>>>,
    restore: Option<Arc<Restore>>,
    /// Quadro, cursor, monitor sob o ponteiro ou lista de monitores mudou: a tela confere tudo.
    wake: Arc<Notify>,
    /// Índice do monitor sob o ponteiro, que o encaminhador da entrada marca e de onde vem o cursor.
    pointer: Arc<AtomicUsize>,
}

struct Live {
    views: watch::Receiver<Views>,
    forwarder: tokio::task::JoinHandle<()>,
    arranger: tokio::task::JoinHandle<()>,
    stop: oneshot::Sender<()>,
}

pub struct Desktop(Arc<Connection>);

pub struct Input {
    queue: Arc<InputQueue>,
    translator: Translator,
    dropped: u64,
}

/// Entre o IronRDP, que entrega a entrada sem esperar, e o portal, que leva uma chamada D-Bus por ação.
#[derive(Default)]
struct InputQueue {
    pending: Mutex<Pending>,
    ready: Notify,
}

#[derive(Default)]
struct Pending {
    actions: VecDeque<Action>,
    /// O servidor foi descartado: depois do que falta, o encaminhador solta as teclas presas e sai.
    closed: bool,
}

impl InputQueue {
    fn push(&self, action: Action) -> bool {
        let queued = enqueue(&mut lock(&self.pending).actions, action);
        self.ready.notify_one();
        queued
    }

    fn close(&self) {
        lock(&self.pending).closed = true;
        self.ready.notify_one();
    }

    /// Tudo o que chegou desde a última vez, ou `None` com a fila fechada e vazia.
    async fn take(&self) -> Option<VecDeque<Action>> {
        loop {
            {
                let mut pending = lock(&self.pending);
                if !pending.actions.is_empty() {
                    return Some(std::mem::take(&mut pending.actions));
                }
                if pending.closed {
                    return None;
                }
            }
            self.ready.notified().await;
        }
    }
}

/// Movimento e rolagem seguidos se juntam no último ainda na fila: com o portal lento, o ponteiro vai
/// direto à posição nova em vez de repetir cada posição antiga com atraso. Cheia, a fila descarta
/// movimento, rolagem e pressionamento, nunca soltura (`RELEASE_QUEUE`). Devolve se a ação entrou.
fn enqueue(actions: &mut VecDeque<Action>, action: Action) -> bool {
    match (actions.back_mut(), action) {
        (Some(Action::MoveTo { x, y }), Action::MoveTo { x: to_x, y: to_y }) => {
            (*x, *y) = (to_x, to_y);
            return true;
        }
        (Some(Action::MoveBy { dx, dy }), Action::MoveBy { dx: by_x, dy: by_y }) => {
            *dx += by_x;
            *dy += by_y;
            return true;
        }
        (
            Some(Action::Scroll { horizontal, steps }),
            Action::Scroll {
                horizontal: axis,
                steps: more,
            },
        ) if *horizontal == axis => {
            *steps = steps.saturating_add(more);
            return true;
        }
        _ => {}
    }
    let released = matches!(
        action,
        Action::Key { pressed: false, .. }
            | Action::Keysym { pressed: false, .. }
            | Action::Button { pressed: false, .. }
    );
    if actions.len() >= if released { RELEASE_QUEUE } else { INPUT_QUEUE } {
        return false;
    }
    actions.push_back(action);
    true
}

/// Fica com quem atende a conexão, para encerrar portal e captura quando ela termina.
pub struct Handle(Arc<Connection>);

pub fn for_connection(
    last_size: LastSize,
    mode: Mode,
    clipboard: bool,
    restore: Option<Arc<Restore>>,
) -> (Desktop, Input, Handle) {
    let queue = Arc::new(InputQueue::default());
    let connection = Arc::new(Connection {
        mode,
        clipboard,
        last_size,
        layout: watch::Sender::new(None),
        input: Mutex::new(Some(Arc::clone(&queue))),
        live: tokio::sync::Mutex::new(None),
        activated: AtomicBool::new(false),
        portal: watch::Sender::new(None),
        restore,
        wake: Arc::new(Notify::new()),
        pointer: Arc::new(AtomicUsize::new(0)),
    });
    let input = Input {
        queue,
        translator: Translator::default(),
        dropped: 0,
    };
    (Desktop(Arc::clone(&connection)), input, Handle(connection))
}

impl Connection {
    fn size(&self) -> DesktopSize {
        lock(&self.last_size).size
    }

    async fn start(&self) -> anyhow::Result<Live> {
        // Assinado antes de ler: layout que chegar enquanto as sessões começam vai para o arranjo.
        let mut layouts = self.layout.subscribe();
        let (shown, scaled) = match self.mode {
            Mode::Shared => (self.show_physical().await?, true),
            Mode::Private => {
                let slots = layouts
                    .borrow_and_update()
                    .clone()
                    .unwrap_or_else(|| vec![Slot::sized(self.size())]);
                (self.show_virtual(&slots).await?, false)
            }
        };
        let Some(queue) = lock(&self.input).take() else {
            shutdown(shown).await;
            bail!("entrada da conexão já em uso");
        };
        let main = Arc::clone(&shown[0].screen.portal);
        tracing::info!(
            monitors = shown.len(),
            slots = ?shown.iter().map(|shown| shown.view.slot).collect::<Vec<_>>(),
            cursor_metadata = main.cursor_metadata(),
            clipboard = main.has_clipboard(),
            "sessão do portal iniciada"
        );
        let (screens, screens_rx) = watch::channel(Arc::from(Vec::new()));
        let (views, views_rx) = watch::channel(Views {
            list: Arc::from(Vec::new()),
            scaled,
        });
        let arranger = Arranger {
            shown,
            scaled,
            screens,
            views,
            wake: Arc::clone(&self.wake),
        };
        arranger.publish();
        let forwarder = tokio::spawn(forward(
            queue,
            screens_rx,
            views_rx.clone(),
            Arc::clone(&self.pointer),
            Arc::clone(&self.wake),
        ));
        let (stop, stopped) = oneshot::channel();
        let arranger = tokio::spawn(arranger.run(layouts, stopped));
        self.portal.send_replace(Some(main));
        Ok(Live {
            views: views_rx,
            forwarder,
            arranger,
            stop,
        })
    }

    async fn show_physical(&self) -> anyhow::Result<Vec<Shown>> {
        let role = Role::Main {
            clipboard: self.clipboard,
        };
        let deadline = Instant::now() + PHYSICAL_WAIT;
        let (portal, fds) = loop {
            match Portal::start(Mode::Shared, role, self.restore.as_deref()).await {
                Err(e) if portal::without_monitors(&e) && Instant::now() < deadline => {
                    tracing::debug!(error = format!("{e:#}"), "portal ainda sem os monitores");
                    tokio::time::sleep(PHYSICAL_RETRY).await;
                }
                started => break started?,
            }
        };
        let portal = Arc::new(portal);
        let mut fds: Vec<Option<OwnedFd>> = fds.into_iter().map(Some).collect();
        let mut shown = Vec::new();
        for (monitor, slot) in physical_slots(portal.monitors()) {
            let Some(fd) = fds.get_mut(monitor).and_then(Option::take) else {
                continue;
            };
            let node = portal.monitors()[monitor].node_id();
            match Capture::start(
                fd,
                node,
                portal.cursor_metadata(),
                None,
                Arc::clone(&self.wake),
            ) {
                Ok(capture) => shown.push(Shown::new(Arc::clone(&portal), monitor, slot, capture)),
                Err(e) => {
                    shutdown(shown).await;
                    portal.close().await;
                    return Err(e);
                }
            }
        }
        if shown.is_empty() {
            portal.close().await;
            bail!("nenhum monitor para capturar");
        }
        Ok(shown)
    }

    /// Só o primeiro monitor é obrigatório: monitor a mais que não abre fica de fora.
    async fn show_virtual(&self, slots: &[Slot]) -> anyhow::Result<Vec<Shown>> {
        let role = Role::Main {
            clipboard: self.clipboard,
        };
        let first = slots.first().copied().unwrap_or(Slot::sized(self.size()));
        let main = start_virtual(role, first, self.restore.as_deref(), &self.wake).await?;
        let mut shown = vec![main];
        for slot in slots.iter().skip(1) {
            match start_virtual(Role::Extra, *slot, None, &self.wake).await {
                Ok(extra) => shown.push(extra),
                Err(e) => {
                    tracing::warn!(
                        error = format!("{e:#}"),
                        "monitor a mais do cliente sem sessão do portal"
                    );
                    break;
                }
            }
        }
        Ok(shown)
    }
}

/// Dono dos monitores da conexão: aplica os layouts do cliente no modo privado e fecha tudo no fim.
struct Arranger {
    shown: Vec<Shown>,
    scaled: bool,
    screens: watch::Sender<Arc<[Screen]>>,
    views: watch::Sender<Views>,
    wake: Arc<Notify>,
}

impl Arranger {
    async fn run(
        mut self,
        mut layouts: watch::Receiver<Option<Vec<Slot>>>,
        mut stop: oneshot::Receiver<()>,
    ) {
        tokio::select! {
            _ = &mut stop => return shutdown(self.shown).await,
            () = self.arrange_outputs() => {}
        }
        loop {
            tokio::select! {
                _ = &mut stop => break,
                changed = layouts.changed() => {
                    // Sem quem mande layout, a conexão acabou sem passar pelo `Handle::stop`.
                    if changed.is_err() {
                        break;
                    }
                    let Some(slots) = layouts.borrow_and_update().clone() else {
                        continue;
                    };
                    tokio::select! {
                        _ = &mut stop => break,
                        () = self.apply(&slots) => {}
                    }
                }
            }
        }
        shutdown(self.shown).await;
    }

    /// Layout novo do cliente: os monitores mudam de tamanho e de lugar, os que sobram saem e os que
    /// faltam ganham a sessão do portal deles.
    async fn apply(&mut self, slots: &[Slot]) {
        if slots.is_empty() {
            return;
        }
        if self.shown.len() > slots.len() {
            let gone = self.shown.split_off(slots.len());
            // A tela deixa os monitores tirados antes de a captura deles parar: o fim do fluxo de
            // quadros seria o fim da conexão.
            self.publish();
            shutdown(gone).await;
        }
        for (shown, slot) in self.shown.iter_mut().zip(slots) {
            if (shown.view.slot.width, shown.view.slot.height) != (slot.width, slot.height) {
                shown.capture.resize(slot.size());
            }
            shown.view.slot = *slot;
        }
        while let Some(slot) = slots.get(self.shown.len()) {
            match start_virtual(Role::Extra, *slot, None, &self.wake).await {
                Ok(extra) => self.shown.push(extra),
                Err(e) => {
                    tracing::warn!(
                        error = format!("{e:#}"),
                        "monitor a mais do cliente sem sessão do portal"
                    );
                    break;
                }
            }
        }
        self.publish();
        tracing::info!(
            monitors = self.shown.len(),
            slots = ?self.shown.iter().map(|shown| shown.view.slot).collect::<Vec<_>>(),
            "monitores do cliente no desktop"
        );
        self.arrange_outputs().await;
    }

    fn publish(&self) {
        self.screens.send_replace(
            self.shown
                .iter()
                .map(|shown| shown.screen.clone())
                .collect(),
        );
        self.views.send_replace(Views {
            list: self.shown.iter().map(|shown| shown.view.clone()).collect(),
            scaled: self.scaled,
        });
        self.wake.notify_one();
    }

    /// Com mais de um monitor virtual, a posição relativa do layout no KWin (`kscreen.rs`).
    async fn arrange_outputs(&self) {
        if self.scaled || self.shown.len() < 2 {
            return;
        }
        let left = self.shown.iter().map(|shown| shown.view.slot.x).min();
        let top = self.shown.iter().map(|shown| shown.view.slot.y).min();
        let (Some(left), Some(top)) = (left, top) else {
            return;
        };
        let wanted: Option<Vec<(String, (i32, i32))>> = self
            .shown
            .iter()
            .map(|shown| {
                let screen = &shown.screen;
                let output = screen.portal.monitors().get(screen.monitor)?.output()?;
                let slot = shown.view.slot;
                Some((output.to_owned(), (slot.x - left, slot.y - top)))
            })
            .collect();
        let Some(wanted) = wanted else {
            tracing::info!("o portal não deu o nome das saídas; monitores na posição do KWin");
            return;
        };
        for attempt in 1..=ARRANGE_ATTEMPTS {
            match kscreen::arrange(&wanted).await {
                Ok(0) => return,
                Ok(moved) => {
                    tracing::info!(moved, "monitores virtuais na posição do layout do cliente");
                    return;
                }
                Err(e) if attempt == ARRANGE_ATTEMPTS => {
                    tracing::info!(
                        error = format!("{e:#}"),
                        "monitores virtuais na posição que o KWin deu"
                    );
                }
                Err(_) => tokio::time::sleep(ARRANGE_RETRY).await,
            }
        }
    }
}

impl Handle {
    pub fn portal(&self) -> watch::Receiver<Option<Arc<Portal>>> {
        self.0.portal.subscribe()
    }

    /// Chamar depois de descartar o servidor: a fila de entrada fecha, o encaminhador solta as teclas
    /// presas e termina, e só então as capturas e as sessões do portal fecham.
    pub async fn stop(self) {
        let Some(live) = self.0.live.lock().await.take() else {
            return;
        };
        if tokio::time::timeout(Duration::from_secs(2), live.forwarder)
            .await
            .is_err()
        {
            tracing::warn!("entrada pendente no portal ao encerrar");
        }
        let _ = live.stop.send(());
        if tokio::time::timeout(STOP_TIMEOUT, live.arranger)
            .await
            .is_err()
        {
            tracing::warn!("sessão do portal ainda fechando depois da conexão");
        }
        tracing::info!("sessão do portal encerrada");
    }
}

/// Para onde vai cada ação: o teclado à sessão principal; o ponteiro, ao monitor sob ele.
#[derive(Default)]
struct Router {
    /// Monitor sob o ponteiro, pelo índice na lista.
    current: usize,
    /// Botões apertados e o monitor (`Screen::id`) de cada um: a soltura vai à mesma sessão do portal,
    /// ou o botão ficaria preso nela.
    pressed: Vec<(i32, u64)>,
}

impl Router {
    /// O monitor (índice na lista) que recebe a ação, com a posição já no espaço dele.
    fn route(&mut self, placed: &[Placed], ids: &[u64], action: Action) -> Option<(usize, Action)> {
        if ids.is_empty() {
            return None;
        }
        if self.current >= ids.len() {
            self.current = 0;
        }
        Some(match action {
            Action::Key { .. } | Action::Keysym { .. } => (0, action),
            Action::MoveTo { x, y } => match locate(placed, x, y) {
                Some((index, x, y)) if index < ids.len() => {
                    self.current = index;
                    (index, Action::MoveTo { x, y })
                }
                _ => (self.current, action),
            },
            Action::Button {
                button,
                pressed: true,
            } => {
                self.pressed.retain(|(held, _)| *held != button);
                self.pressed.push((button, ids[self.current]));
                (self.current, action)
            }
            Action::Button {
                button,
                pressed: false,
            } => {
                let pressed_on = self
                    .pressed
                    .iter()
                    .position(|(held, _)| *held == button)
                    .map(|at| self.pressed.swap_remove(at).1);
                let index = pressed_on
                    .and_then(|id| ids.iter().position(|&other| other == id))
                    .unwrap_or(self.current);
                (index, action)
            }
            Action::MoveBy { .. } | Action::Scroll { .. } => (self.current, action),
        })
    }
}

async fn forward(
    queue: Arc<InputQueue>,
    screens: watch::Receiver<Arc<[Screen]>>,
    views: watch::Receiver<Views>,
    pointer: Arc<AtomicUsize>,
    wake: Arc<Notify>,
) {
    let mut router = Router::default();
    let mut held = Held::default();
    let mut typist = Typist::for_session().await;
    let mut typed = Vec::new();
    let mut refused = 0_u32;
    // A lista dos dois lados sai junta (`Arranger::publish`); a da entrada é lida por último.
    let target = |router: &mut Router, action: Action| {
        let views = views.borrow().clone();
        let screens = screens.borrow().clone();
        let sizes = views.frame_sizes();
        let placed = views.place(&sizes).map(|(placed, _)| placed);
        let ids: Vec<u64> = screens.iter().map(|screen| screen.id).collect();
        let (index, action) = router.route(placed.as_deref().unwrap_or(&[]), &ids, action)?;
        let frame_size = sizes.get(index).copied().flatten();
        Some((screens[index].clone(), action, frame_size))
    };
    while let Some(actions) = queue.take().await {
        typist.refresh_layout(&actions).await;
        for action in actions {
            typed.clear();
            typist.expand(action, &held, &mut typed);
            for &action in &typed {
                held.track(action);
                let Some((screen, action, frame_size)) = target(&mut router, action) else {
                    continue;
                };
                if pointer.swap(router.current, Ordering::Relaxed) != router.current {
                    wake.notify_one();
                }
                // O evento recusado fica só nele: a recusa de uma posição do mouse não pode levar o
                // teclado junto.
                if let Err(e) = screen
                    .portal
                    .apply(screen.monitor, action, frame_size)
                    .await
                {
                    refused = refused.saturating_add(1);
                    if refused.is_power_of_two() {
                        tracing::warn!(error = %e, refused, "o portal recusou a entrada");
                    }
                }
            }
        }
    }
    for release in held.releases() {
        if let Some((screen, action, _)) = target(&mut router, release) {
            let _ = screen.portal.apply(screen.monitor, action, None).await;
        }
    }
}

impl Input {
    fn push(&mut self, action: Action) {
        if !self.queue.push(action) {
            self.dropped += 1;
            if self.dropped.is_power_of_two() {
                tracing::warn!(
                    dropped = self.dropped,
                    "fila de entrada cheia; eventos descartados"
                );
            }
        }
    }
}

impl Drop for Input {
    /// O IronRDP descarta o tratador com o servidor: é o fim da entrada desta conexão.
    fn drop(&mut self) {
        self.queue.close();
    }
}

impl RdpServerInputHandler for Input {
    fn keyboard(&mut self, event: KeyboardEvent) {
        if let Some(action) = self.translator.keyboard(event) {
            self.push(action);
        }
    }

    fn mouse(&mut self, event: MouseEvent) {
        if let Some(action) = self.translator.mouse(event) {
            self.push(action);
        }
    }
}

#[async_trait]
impl RdpServerDisplay for Desktop {
    async fn size(&mut self) -> DesktopSize {
        self.0.size()
    }

    /// No modo privado o acceptor já adotou o tamanho do cliente (`with_honor_client_desktop_size`), e o
    /// monitor virtual nasce nele. Depois, cada reativação vem de um redimensionamento do próprio servidor e
    /// vale o tamanho do monitor: o mstsc confirma nela outro tamanho, e adotá-lo pedia outra reativação, sem
    /// fim, com a tela preta (T-232). Com o H.264, o tamanho muda sem reativação.
    async fn request_initial_size(&mut self, client_size: DesktopSize) -> DesktopSize {
        if self.0.mode == Mode::Private && !self.0.activated.load(Ordering::Relaxed) {
            lock(&self.0.last_size).size = client_size;
        }
        self.0.size()
    }

    async fn updates(&mut self) -> anyhow::Result<Box<dyn RdpServerDisplayUpdates>> {
        self.0.activated.store(true, Ordering::Relaxed);
        let mut live = self.0.live.lock().await;
        if live.is_none() {
            *live = Some(self.0.start().await?);
        }
        let views = live.as_ref().context("sessão do portal")?.views.clone();
        // Depois de um redimensionamento o IronRDP pede um fluxo novo: ele recomeça pelos quadros e pelo
        // cursor atuais.
        Ok(Box::new(Updates::new(
            self.0.size(),
            Arc::clone(&self.0.last_size),
            views,
            Arc::clone(&self.0.pointer),
            Arc::clone(&self.0.wake),
        )))
    }

    /// Cada monitor do cliente vira um monitor virtual no tamanho e na posição dele (`Arranger::apply`); o
    /// quadro no tamanho novo leva ao redimensionamento do lado do cliente, como na primeira captura.
    fn request_layout(&mut self, layout: DisplayControlMonitorLayout) {
        if self.0.mode != Mode::Private {
            tracing::debug!("layout do cliente ignorado: o monitor físico não muda de tamanho");
            return;
        }
        let slots = client_slots(&layout);
        let Some(first) = slots.first() else {
            return;
        };
        tracing::info!(
            monitors = layout.monitors().len(),
            shown = slots.len(),
            width = first.width,
            height = first.height,
            "layout do cliente"
        );
        self.0.layout.send_replace(Some(slots));
    }

    /// O mstsc com "Usar todos os monitores" e o FreeRDP com `/multimon` mandam os monitores na conexão,
    /// e não pelo `disp`: no modo privado, eles são o primeiro layout.
    fn request_client_monitors(&mut self, monitors: &[gcc::Monitor]) {
        if self.0.mode != Mode::Private || monitors.len() < 2 {
            return;
        }
        let slots = connection_slots(monitors);
        if slots.is_empty() {
            tracing::info!(
                monitors = monitors.len(),
                "monitores da conexão inválidos; vale o tamanho pedido"
            );
            return;
        }
        tracing::info!(
            monitors = monitors.len(),
            shown = slots.len(),
            "monitores do cliente na conexão"
        );
        self.0.layout.send_replace(Some(slots));
    }

    fn monitor_layout(&self) -> Vec<gcc::Monitor> {
        lock(&self.0.last_size).monitors.clone()
    }
}

/// Uma volta da conferência dos quadros.
enum Step {
    Update(DisplayUpdate),
    /// Nada a enviar agora; o quadro que espera a vez sai no instante dado.
    Wait(Option<Instant>),
    /// Monitor tirado pelo layout: a lista nova já saiu.
    Rebuild,
    /// Captura encerrada: a conexão termina junto.
    Ended,
}

struct Updates {
    /// Tamanho que o cliente conhece nesta ativação.
    activation: DesktopSize,
    last_size: LastSize,
    published: watch::Receiver<Views>,
    views: Views,
    frames: Vec<Frames>,
    cursors: Vec<watch::Receiver<Option<Cursor>>>,
    /// O último cursor de cada monitor: o do monitor sob o ponteiro é o que vai ao cliente.
    latest: Vec<Option<Cursor>>,
    /// Vez de cada monitor, no ritmo de `FRAME_INTERVAL`.
    next_frame: Vec<Instant>,
    /// Monitor que a conferência olha primeiro, para um monitor que muda sem parar não segurar os outros.
    turn: usize,
    pointer: Arc<AtomicUsize>,
    /// Monitor sob o ponteiro quando o cursor foi conferido.
    pointed: Option<usize>,
    wake: Arc<Notify>,
}

impl Updates {
    fn new(
        activation: DesktopSize,
        last_size: LastSize,
        mut published: watch::Receiver<Views>,
        pointer: Arc<AtomicUsize>,
        wake: Arc<Notify>,
    ) -> Self {
        let views = published.borrow_and_update().clone();
        let mut updates = Self {
            activation,
            last_size,
            published,
            views: views.clone(),
            frames: Vec::new(),
            cursors: Vec::new(),
            latest: Vec::new(),
            next_frame: Vec::new(),
            turn: 0,
            pointer,
            pointed: None,
            wake,
        };
        updates.follow(views);
        updates
    }

    /// Passa a seguir a lista nova: todos os quadros e o cursor do monitor sob o ponteiro saem de novo.
    fn follow(&mut self, views: Views) {
        self.frames = views
            .list
            .iter()
            .map(|view| {
                let mut frames = view.frames.clone();
                frames.mark_changed();
                frames
            })
            .collect();
        self.cursors = views.list.iter().map(|view| view.cursor.clone()).collect();
        self.latest = views
            .list
            .iter()
            .map(|view| view.cursor.borrow().clone())
            .collect();
        self.next_frame = vec![Instant::now(); views.list.len()];
        self.turn = 0;
        self.pointed = None;
        self.views = views;
    }

    /// O cursor do monitor sob o ponteiro, quando ele muda ou quando o ponteiro troca de monitor. O
    /// KWin só manda a imagem a cada stream quando ela muda para aquele stream: a de outro monitor pode
    /// ser antiga.
    fn cursor(&mut self) -> Option<Cursor> {
        let last = self.cursors.len().checked_sub(1)?;
        let pointer = self.pointer.load(Ordering::Relaxed).min(last);
        let mut send = self.pointed != Some(pointer);
        self.pointed = Some(pointer);
        for (index, cursor) in self.cursors.iter_mut().enumerate() {
            if cursor.has_changed().unwrap_or(false) {
                self.latest[index] = cursor.borrow_and_update().clone();
                send |= index == pointer;
            }
        }
        if send {
            self.latest[pointer].clone()
        } else {
            None
        }
    }

    fn frame(&mut self) -> anyhow::Result<Step> {
        let count = self.frames.len();
        let now = Instant::now();
        let mut due: Option<Instant> = None;
        for offset in 0..count {
            let index = (self.turn + offset) % count;
            match self.frames[index].has_changed() {
                Ok(false) => {}
                Ok(true) if now < self.next_frame[index] => {
                    let next = self.next_frame[index];
                    due = Some(due.map_or(next, |due| due.min(next)));
                }
                Ok(true) => {
                    let Some(frame) = self.frames[index].borrow_and_update().clone() else {
                        continue;
                    };
                    self.turn = (index + 1) % count;
                    self.next_frame[index] = now + FRAME_INTERVAL;
                    let mut sizes = self.views.frame_sizes();
                    sizes[index] = Some((frame.width, frame.height));
                    let Some((placed, size)) = self.views.place(&sizes) else {
                        tracing::warn!("desktop maior que o protocolo; quadro descartado");
                        continue;
                    };
                    if size != self.activation {
                        // Os monitores físicos vão ao cliente, que mostra um de cada vez (celular); no
                        // privado eles são os do próprio cliente.
                        let monitors = match self.views.scaled && placed.len() > 1 {
                            true => layout_monitors(&placed),
                            false => Vec::new(),
                        };
                        *lock(&self.last_size) = Activation { size, monitors };
                        tracing::info!(
                            width = size.width,
                            height = size.height,
                            "tela redimensionada"
                        );
                        // No canal gráfico (gfx.rs) o IronRDP não reativa nem pede fluxo novo: este segue
                        // no tamanho novo, e a tela recomeça vazia, com todos os monitores de novo.
                        self.activation = size;
                        for frames in &mut self.frames {
                            frames.mark_changed();
                        }
                        self.next_frame.fill(now);
                        return Ok(Step::Update(DisplayUpdate::Resize(size)));
                    }
                    return Ok(Step::Update(DisplayUpdate::Bitmap(bitmap(
                        &frame,
                        placed[index],
                    )?)));
                }
                Err(_) => {
                    // A lista sem o monitor tirado sai antes de a captura dele parar
                    // (`Arranger::apply`).
                    return Ok(match self.published.has_changed() {
                        Ok(true) => Step::Rebuild,
                        _ => Step::Ended,
                    });
                }
            }
        }
        Ok(Step::Wait(due))
    }
}

#[async_trait]
impl RdpServerDisplayUpdates for Updates {
    async fn next_update(&mut self) -> anyhow::Result<Option<DisplayUpdate>> {
        loop {
            // O aviso que chegar depois desta conferência não se perde: o `notify_one` sem ninguém
            // esperando fica guardado para a próxima espera.
            if self.published.has_changed().unwrap_or(false) {
                let views = self.published.borrow_and_update().clone();
                self.follow(views);
            }
            if let Some(cursor) = self.cursor() {
                return Ok(Some(pointer_update(cursor)));
            }
            let due = match self.frame()? {
                Step::Update(update) => return Ok(Some(update)),
                Step::Ended => return Ok(None),
                Step::Rebuild => continue,
                Step::Wait(due) => due,
            };
            let woken = self.wake.notified();
            match due {
                Some(due) => {
                    tokio::select! {
                        () = woken => {}
                        () = tokio::time::sleep_until(due) => {}
                    }
                }
                None => woken.await,
            }
        }
    }
}

fn bitmap(frame: &Frame, at: Placed) -> anyhow::Result<BitmapUpdate> {
    Ok(BitmapUpdate {
        x: at.x,
        y: at.y,
        width: NonZeroU16::new(frame.width).context("quadro sem largura")?,
        height: NonZeroU16::new(frame.height).context("quadro sem altura")?,
        format: frame.format,
        data: frame.data.clone(),
        stride: NonZeroUsize::new(frame.stride).context("quadro sem stride")?,
    })
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Lado do ponteiro transparente que esconde o cursor: o tamanho comum de cursor.
const HIDDEN_POINTER_SIDE: u16 = 32;

fn pointer_update(cursor: Cursor) -> DisplayUpdate {
    match cursor {
        // O `ironrdp-server` 0.13 descarta a atualização sem corpo, e o `HidePointer` nunca chegava
        // ao cliente. Um ponteiro todo transparente esconde o cursor em qualquer cliente.
        Cursor::Hidden => DisplayUpdate::RGBAPointer(RGBAPointer {
            cache_index: 0,
            width: HIDDEN_POINTER_SIDE,
            height: HIDDEN_POINTER_SIDE,
            hot_x: 0,
            hot_y: 0,
            data: vec![0; usize::from(HIDDEN_POINTER_SIDE).pow(2) * 4],
        }),
        Cursor::Image {
            width,
            height,
            hot_x,
            hot_y,
            data,
        } => DisplayUpdate::RGBAPointer(RGBAPointer {
            cache_index: 0,
            width,
            height,
            hot_x,
            hot_y,
            data,
        }),
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use ironrdp_server::PixelFormat;

    use super::*;

    fn entry(primary: bool, left: i32, top: i32, width: u32, height: u32) -> MonitorLayoutEntry {
        let entry = if primary {
            MonitorLayoutEntry::new_primary(width, height)
        } else {
            MonitorLayoutEntry::new_secondary(width, height)
        };
        entry.unwrap().with_position(left, top).unwrap()
    }

    fn slots(monitors: &[MonitorLayoutEntry]) -> Vec<Slot> {
        client_slots(&DisplayControlMonitorLayout::new(monitors).unwrap())
    }

    fn slot(x: i32, y: i32, width: u32, height: u32) -> Slot {
        Slot {
            x,
            y,
            width,
            height,
        }
    }

    fn at(x: u16, y: u16, width: u16, height: u16) -> Placed {
        Placed {
            x,
            y,
            width,
            height,
        }
    }

    fn size(width: u16, height: u16) -> DesktopSize {
        DesktopSize { width, height }
    }

    #[test]
    fn client_monitors_keep_their_layout_positions() {
        // Secundário à esquerda e mais alto, de -200 a 824 na vertical; o primário vai até 1080.
        let layout = slots(&[
            entry(false, -1280, -200, 1280, 1024),
            entry(true, 0, 0, 1920, 1080),
        ]);
        assert_eq!(
            layout,
            [slot(0, 0, 1920, 1080), slot(-1280, -200, 1280, 1024)]
        );
        let (placed, desktop) = place(&layout, &[None, None], false).unwrap();
        assert_eq!(placed, [at(1280, 200, 1920, 1080), at(0, 0, 1280, 1024)]);
        assert_eq!(desktop, size(3200, 1280));
        // O quadro manda no tamanho: o monitor virtual que o KWin ainda não redimensionou ocupa o dele.
        let (placed, desktop) = place(&layout, &[Some((1600, 900)), None], false).unwrap();
        assert_eq!(placed[0], at(1280, 200, 1600, 900));
        assert_eq!(desktop, size(2880, 1100));
    }

    #[test]
    fn monitors_sent_at_connection_keep_their_place_around_the_primary() {
        let monitor = |left, top, right, bottom, primary: bool| gcc::Monitor {
            left,
            top,
            right,
            bottom,
            flags: if primary {
                gcc::MonitorFlags::PRIMARY
            } else {
                gcc::MonitorFlags::empty()
            },
        };
        // Bordas inclusivas: o secundário à esquerda vai de -1920 a -1.
        assert_eq!(
            connection_slots(&[
                monitor(-1920, 0, -1, 1079, false),
                monitor(0, 0, 2559, 1439, true),
            ]),
            [slot(0, 0, 2560, 1440), slot(-1920, 0, 1920, 1080)]
        );
        // Fora da origem, as posições ficam relativas ao principal.
        assert_eq!(
            connection_slots(&[
                monitor(100, 50, 1379, 769, true),
                monitor(1380, 50, 2403, 817, false),
            ]),
            [slot(0, 0, 1280, 720), slot(1280, 0, 1024, 768)]
        );
        // Monitor sem área descarta a lista.
        assert!(
            connection_slots(&[
                monitor(0, 0, 1279, 719, true),
                monitor(1280, 0, 1279, 719, false),
            ])
            .is_empty()
        );
    }

    #[test]
    fn layout_keeps_only_what_fits_the_limits() {
        // O primeiro fica mesmo além do teto de área.
        assert_eq!(
            slots(&[entry(true, 0, 0, 8192, 8192)]),
            [slot(0, 0, 8192, 8192)]
        );
        // O `disp` aceita até 1024 monitores.
        let many: Vec<MonitorLayoutEntry> = (0..20)
            .map(|i| entry(i == 0, i * 640, 0, 640, 480))
            .collect();
        assert_eq!(slots(&many).len(), MAX_MONITORS);
        // Monitor espelhado no cliente (mesmo lugar) e monitor que passaria do teto de área ficam de fora.
        assert_eq!(
            slots(&[
                entry(true, 0, 0, 3840, 2160),
                entry(false, 0, 0, 3840, 2160),
                entry(false, 3840, 0, 3840, 2160),
                entry(false, 0, 2160, 3840, 2160),
                entry(false, 7680, 0, 3840, 2160),
            ]),
            [
                slot(0, 0, 3840, 2160),
                slot(3840, 0, 3840, 2160),
                slot(0, 2160, 3840, 2160),
            ]
        );
    }

    #[test]
    fn physical_monitors_go_to_pixels_by_the_largest_scale() {
        // 125% nos dois: 1536 lógicos são 1920 pixels.
        let both = [slot(0, 0, 1536, 864), slot(1536, 0, 1536, 864)];
        let frames = [Some((1920, 1080)), Some((1920, 1080))];
        let (placed, desktop) = place(&both, &frames, true).unwrap();
        assert_eq!(placed, [at(0, 0, 1920, 1080), at(1920, 0, 1920, 1080)]);
        assert_eq!(desktop, size(3840, 1080));
        // 100% à esquerda e 200% à direita: sobra espaço entre eles, mas nenhum cobre o outro.
        let mixed = [slot(0, 0, 1920, 1080), slot(1920, 0, 960, 540)];
        let (placed, desktop) = place(&mixed, &frames, true).unwrap();
        assert_eq!(placed, [at(0, 0, 1920, 1080), at(3840, 0, 1920, 1080)]);
        assert_eq!(desktop, size(5760, 1080));
        // Antes do primeiro quadro, o tamanho lógico.
        let (_, desktop) = place(&both, &[None, None], true).unwrap();
        assert_eq!(desktop, size(3072, 864));
        // Desktop maior que o protocolo.
        assert!(place(&[slot(0, 0, 70_000, 10)], &[None], false).is_none());
    }

    #[test]
    fn pointer_goes_to_the_monitor_under_it() {
        // Primário de 1920×1080 à direita de um de 1280×1024 que desce 200 pixels a mais.
        let placed = [at(1280, 200, 1920, 1080), at(0, 0, 1280, 1024)];
        assert_eq!(locate(&placed, 1500.0, 300.0), Some((0, 220.0, 100.0)));
        assert_eq!(locate(&placed, 100.0, 50.0), Some((1, 100.0, 50.0)));
        // Na sobra acima do primário: o monitor mais perto, com o ponto dentro dele.
        assert_eq!(locate(&placed, 1300.0, 10.0), Some((1, 1279.0, 10.0)));
        assert_eq!(locate(&placed, 2000.0, 100.0), Some((0, 720.0, 0.0)));
        assert_eq!(locate(&[], 1.0, 1.0), None);
    }

    #[test]
    fn keys_go_to_the_main_session_and_a_button_is_released_where_it_was_pressed() {
        let placed = [at(0, 0, 1280, 720), at(1280, 0, 1024, 768)];
        let ids = [7, 9];
        let mut router = Router::default();
        let move_to = |x, y| Action::MoveTo { x, y };
        let button = |pressed| Action::Button {
            button: 0x110,
            pressed,
        };
        assert_eq!(
            router.route(&placed, &ids, move_to(1400.0, 100.0)),
            Some((1, move_to(120.0, 100.0)))
        );
        assert_eq!(
            router.route(&placed, &ids, button(true)),
            Some((1, button(true)))
        );
        // Arrastando de volta ao primeiro monitor: a soltura vai a quem apertou.
        assert_eq!(
            router.route(&placed, &ids, move_to(300.0, 200.0)),
            Some((0, move_to(300.0, 200.0)))
        );
        assert_eq!(
            router.route(&placed, &ids, button(false)),
            Some((1, button(false)))
        );
        let key = Action::Key {
            code: 30,
            pressed: true,
        };
        router.route(&placed, &ids, move_to(1400.0, 100.0));
        assert_eq!(router.route(&placed, &ids, key), Some((0, key)));
        let scroll = Action::Scroll {
            horizontal: false,
            steps: 1,
        };
        assert_eq!(router.route(&placed, &ids, scroll), Some((1, scroll)));
        // O monitor que apertou saiu do layout: a soltura vai ao monitor sob o ponteiro.
        router.route(&placed, &ids, button(true));
        assert_eq!(
            router.route(&placed[..1], &ids[..1], button(false)),
            Some((0, button(false)))
        );
        assert_eq!(router.route(&[], &[], key), None);
    }

    struct Fake {
        frames: watch::Sender<Option<Arc<Frame>>>,
        cursor: watch::Sender<Option<Cursor>>,
    }

    impl Fake {
        fn new(slot: Slot) -> (Self, View) {
            let (frames, frames_rx) = watch::channel(None);
            let (cursor, cursor_rx) = watch::channel(None);
            let view = View {
                slot,
                frames: frames_rx,
                cursor: cursor_rx,
            };
            (Self { frames, cursor }, view)
        }

        fn frame(&self, width: u16, height: u16) {
            let stride = usize::from(width) * 4;
            self.frames.send_replace(Some(Arc::new(Frame {
                width,
                height,
                stride,
                format: PixelFormat::BgrX32,
                data: Bytes::from(vec![0; stride * usize::from(height)]),
            })));
        }

        fn cursor(&self, side: u16) {
            self.cursor.send_replace(Some(Cursor::Image {
                width: side,
                height: side,
                hot_x: 0,
                hot_y: 0,
                data: vec![0; usize::from(side).pow(2) * 4],
            }));
        }
    }

    fn views(list: Vec<View>) -> Views {
        Views {
            list: Arc::from(list),
            scaled: false,
        }
    }

    fn updates(published: watch::Receiver<Views>, activation: DesktopSize) -> Updates {
        Updates::new(
            activation,
            Arc::new(Mutex::new(Activation {
                size: activation,
                monitors: Vec::new(),
            })),
            published,
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Notify::new()),
        )
    }

    async fn next(updates: &mut Updates) -> Option<DisplayUpdate> {
        tokio::time::timeout(Duration::from_secs(5), updates.next_update())
            .await
            .expect("atualização da tela")
            .unwrap()
    }

    fn bitmap_at(update: Option<DisplayUpdate>) -> (u16, u16, u16, u16) {
        match update {
            Some(DisplayUpdate::Bitmap(bitmap)) => {
                (bitmap.x, bitmap.y, bitmap.width.get(), bitmap.height.get())
            }
            _ => panic!("esperava um bitmap"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn each_monitor_goes_as_a_bitmap_in_its_place_at_its_own_pace() {
        let (left, left_view) = Fake::new(slot(0, 0, 1280, 720));
        let (right, right_view) = Fake::new(slot(1280, 0, 1024, 768));
        left.frame(1280, 720);
        right.frame(1024, 768);
        let (_published, rx) = watch::channel(views(vec![left_view, right_view]));
        let mut updates = updates(rx, size(2304, 768));
        let mut first = [
            bitmap_at(next(&mut updates).await),
            bitmap_at(next(&mut updates).await),
        ];
        first.sort_unstable();
        assert_eq!(first, [(0, 0, 1280, 720), (1280, 0, 1024, 768)]);
        // Um monitor que muda sem parar não segura o outro, que sai na vez dele.
        left.frame(1280, 720);
        right.frame(1024, 768);
        let mut second = [
            bitmap_at(next(&mut updates).await),
            bitmap_at(next(&mut updates).await),
        ];
        second.sort_unstable();
        assert_eq!(second, first);
    }

    #[tokio::test(start_paused = true)]
    async fn monitor_of_another_size_resizes_the_desktop_and_sends_everything_again() {
        let (left, left_view) = Fake::new(slot(0, 0, 1280, 720));
        let (right, right_view) = Fake::new(slot(1280, 0, 1024, 768));
        left.frame(1280, 720);
        right.frame(1024, 768);
        let (_published, rx) = watch::channel(views(vec![left_view, right_view]));
        let mut updates = updates(rx, size(2304, 768));
        next(&mut updates).await;
        next(&mut updates).await;
        // O KWin aplicou o tamanho novo do segundo monitor.
        right.frame(1280, 1024);
        match next(&mut updates).await {
            Some(DisplayUpdate::Resize(resized)) => assert_eq!(resized, size(2560, 1024)),
            _ => panic!("esperava o redimensionamento"),
        }
        let mut again = [
            bitmap_at(next(&mut updates).await),
            bitmap_at(next(&mut updates).await),
        ];
        again.sort_unstable();
        assert_eq!(again, [(0, 0, 1280, 720), (1280, 0, 1280, 1024)]);
    }

    #[tokio::test(start_paused = true)]
    async fn physical_monitors_go_with_the_resize() {
        let (left, left_view) = Fake::new(slot(0, 0, 1280, 720));
        let (right, right_view) = Fake::new(slot(1280, 0, 1024, 768));
        left.frame(1280, 720);
        right.frame(1024, 768);
        let (_published, rx) = watch::channel(Views {
            list: Arc::from(vec![left_view, right_view]),
            scaled: true,
        });
        let last_size = Arc::new(Mutex::new(Activation::INITIAL));
        let mut updates = Updates::new(
            INITIAL_SIZE,
            Arc::clone(&last_size),
            rx,
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Notify::new()),
        );
        match next(&mut updates).await {
            Some(DisplayUpdate::Resize(resized)) => assert_eq!(resized, size(2304, 768)),
            _ => panic!("esperava o redimensionamento"),
        }
        let activation = lock(&last_size).clone();
        assert_eq!(activation.size, size(2304, 768));
        assert_eq!(
            activation
                .monitors
                .iter()
                .map(|m| (m.left, m.top, m.right, m.bottom))
                .collect::<Vec<_>>(),
            vec![(0, 0, 1279, 719), (1280, 0, 2303, 767)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cursor_comes_from_the_monitor_under_the_pointer() {
        let (left, left_view) = Fake::new(slot(0, 0, 1280, 720));
        let (right, right_view) = Fake::new(slot(1280, 0, 1024, 768));
        left.cursor(24);
        let (_published, rx) = watch::channel(views(vec![left_view, right_view]));
        let pointer = Arc::new(AtomicUsize::new(0));
        let wake = Arc::new(Notify::new());
        let mut updates = Updates::new(
            size(2304, 768),
            Arc::new(Mutex::new(Activation {
                size: size(2304, 768),
                monitors: Vec::new(),
            })),
            rx,
            Arc::clone(&pointer),
            Arc::clone(&wake),
        );
        let side = |update: Option<DisplayUpdate>| match update {
            Some(DisplayUpdate::RGBAPointer(pointer)) => pointer.width,
            _ => panic!("esperava o cursor"),
        };
        assert_eq!(side(next(&mut updates).await), 24);
        // A imagem do outro monitor fica guardada até o ponteiro chegar lá.
        right.cursor(32);
        wake.notify_one();
        let pending = tokio::time::timeout(Duration::from_millis(100), updates.next_update()).await;
        assert!(pending.is_err(), "cursor de outro monitor foi ao cliente");
        pointer.store(1, Ordering::Relaxed);
        wake.notify_one();
        assert_eq!(side(next(&mut updates).await), 32);
        pointer.store(0, Ordering::Relaxed);
        wake.notify_one();
        assert_eq!(side(next(&mut updates).await), 24);
    }

    #[tokio::test(start_paused = true)]
    async fn removed_monitor_leaves_the_desktop_and_a_closed_capture_ends_it() {
        let (left, left_view) = Fake::new(slot(0, 0, 1280, 720));
        let (right, right_view) = Fake::new(slot(1280, 0, 1024, 768));
        left.frame(1280, 720);
        right.frame(1024, 768);
        let (published, rx) = watch::channel(views(vec![left_view.clone(), right_view]));
        let mut updates = updates(rx, size(2304, 768));
        next(&mut updates).await;
        next(&mut updates).await;
        // O arranjo publica a lista sem o monitor e só então para a captura dele.
        published.send_replace(views(vec![left_view]));
        drop(right);
        match next(&mut updates).await {
            Some(DisplayUpdate::Resize(resized)) => assert_eq!(resized, size(1280, 720)),
            _ => panic!("esperava o redimensionamento"),
        }
        assert_eq!(bitmap_at(next(&mut updates).await), (0, 0, 1280, 720));
        drop(left);
        assert!(next(&mut updates).await.is_none());
    }

    fn key(code: usize, pressed: bool) -> Action {
        Action::Key {
            code: i32::try_from(code).unwrap(),
            pressed,
        }
    }

    #[test]
    fn moves_merge_but_never_across_a_key_or_button() {
        let mut queue = VecDeque::new();
        for (x, y) in [(1.0, 1.0), (2.0, 2.0), (3.0, 3.0)] {
            assert!(enqueue(&mut queue, Action::MoveTo { x, y }));
        }
        let press = Action::Button {
            button: 0x110,
            pressed: true,
        };
        assert!(enqueue(&mut queue, press));
        for (dx, dy) in [(1.0, -1.0), (2.0, -2.0)] {
            assert!(enqueue(&mut queue, Action::MoveBy { dx, dy }));
        }
        let scroll = |horizontal, steps| Action::Scroll { horizontal, steps };
        for action in [scroll(false, 1), scroll(false, 2), scroll(true, 1)] {
            assert!(enqueue(&mut queue, action));
        }
        assert!(enqueue(&mut queue, Action::MoveTo { x: 4.0, y: 4.0 }));
        assert_eq!(
            Vec::from(queue),
            [
                Action::MoveTo { x: 3.0, y: 3.0 },
                press,
                Action::MoveBy { dx: 3.0, dy: -3.0 },
                scroll(false, 3),
                scroll(true, 1),
                Action::MoveTo { x: 4.0, y: 4.0 },
            ]
        );
    }

    #[test]
    fn full_queue_drops_presses_and_moves_but_keeps_releases() {
        let mut queue: VecDeque<_> = (0..INPUT_QUEUE).map(|code| key(code, true)).collect();
        assert!(!enqueue(&mut queue, key(1, true)));
        assert!(!enqueue(&mut queue, Action::MoveTo { x: 1.0, y: 1.0 }));
        assert!(!enqueue(
            &mut queue,
            Action::Scroll {
                horizontal: false,
                steps: 1
            }
        ));
        for release in [
            key(30, false),
            Action::Keysym {
                keysym: 0x61,
                pressed: false,
            },
            Action::Button {
                button: 0x110,
                pressed: false,
            },
        ] {
            assert!(enqueue(&mut queue, release));
        }
        // Só soltura sem parar com o portal travado chega ao teto dela.
        queue.resize(RELEASE_QUEUE, key(30, false));
        assert!(!enqueue(&mut queue, key(31, false)));
    }

    #[test]
    fn latest_position_survives_a_full_queue() {
        let mut queue: VecDeque<_> = (1..INPUT_QUEUE).map(|code| key(code, true)).collect();
        assert!(enqueue(&mut queue, Action::MoveTo { x: 1.0, y: 1.0 }));
        assert_eq!(queue.len(), INPUT_QUEUE);
        assert!(enqueue(&mut queue, Action::MoveTo { x: 9.0, y: 9.0 }));
        assert_eq!(queue.back(), Some(&Action::MoveTo { x: 9.0, y: 9.0 }));
    }

    #[tokio::test]
    async fn closed_queue_hands_over_what_is_left_then_ends() {
        let queue = InputQueue::default();
        assert!(queue.push(key(30, true)));
        assert!(queue.push(key(30, false)));
        queue.close();
        assert_eq!(
            queue.take().await.map(Vec::from),
            Some(vec![key(30, true), key(30, false)])
        );
        assert_eq!(queue.take().await, None);
    }

    #[test]
    fn layout_monitors_put_the_first_at_the_origin() {
        let placed = [
            Placed {
                x: 1280,
                y: 0,
                width: 1920,
                height: 1080,
            },
            Placed {
                x: 0,
                y: 56,
                width: 1280,
                height: 1024,
            },
        ];
        let monitors = layout_monitors(&placed);
        assert_eq!(
            monitors
                .iter()
                .map(|m| (m.left, m.top, m.right, m.bottom, m.flags))
                .collect::<Vec<_>>(),
            vec![
                (0, 0, 1919, 1079, gcc::MonitorFlags::PRIMARY),
                (-1280, 56, -1, 1079, gcc::MonitorFlags::empty()),
            ]
        );
    }

    #[tokio::test]
    async fn reactivation_keeps_the_virtual_monitor_size() {
        let last_size = Arc::new(Mutex::new(Activation::INITIAL));
        let (mut desktop, _input, _handle) =
            for_connection(Arc::clone(&last_size), Mode::Private, false, None);
        assert_eq!(
            desktop.request_initial_size(size(1586, 952)).await,
            size(1586, 952)
        );
        desktop.0.activated.store(true, Ordering::Relaxed);
        // O monitor cresceu pelo layout do cliente, e o servidor reativou a conexão no tamanho novo.
        lock(&last_size).size = size(1624, 1051);
        assert_eq!(
            desktop.request_initial_size(size(1586, 952)).await,
            size(1624, 1051)
        );
    }

    #[test]
    fn hidden_cursor_goes_as_a_transparent_pointer() {
        let DisplayUpdate::RGBAPointer(pointer) = pointer_update(Cursor::Hidden) else {
            panic!("o cursor escondido precisa ir como ponteiro com corpo");
        };
        assert_eq!((pointer.width, pointer.height), (32, 32));
        assert_eq!(pointer.data.len(), 32 * 32 * 4);
        assert!(pointer.data.iter().all(|&byte| byte == 0));
    }
}
