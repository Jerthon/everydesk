//! Cortina do modo privado (SPEC §6.18). Com a autorização do agente, o seat0 vai para a tela de login
//! pelo display manager, e só depois sai o primeiro quadro, do monitor virtual. Antes dela nada muda na
//! tela física: uma tentativa negada não tira a sessão de quem está no computador. No modo compartilhado
//! o portão espera a admissão (a conexão recusada por haver outra, do outro modo, no ar não chega a abrir
//! a captura nem a entrada da sessão) e a sessão na tela física: depois de um acesso privado é o agente
//! que a traz da tela de login (T-267). Plasma Login e SDDM trocam pelo `SwitchToGreeter`; o GDM, como no
//! "Trocar usuário" (libgdm), pela tela de login que já está no seat0 ou por uma nova.

use std::time::Duration;

use anyhow::{Context as _, bail};
use async_trait::async_trait;
use ironrdp_displaycontrol::pdu::DisplayControlMonitorLayout;
use ironrdp_pdu::gcc;
use ironrdp_server::{DesktopSize, DisplayUpdate, RdpServerDisplay, RdpServerDisplayUpdates};
use tokio::sync::{mpsc, watch};
use zbus::OwnedObjectPath;
use zbus::proxy::CacheProperties;

use crate::config::Mode;
use crate::connections::Stage;

/// O agente decide na hora, e a admissão sai junto com o PAM; o prazo só cobre agente travado, para a
/// conexão não ficar presa.
const HANDOFF_WAIT: Duration = Duration::from_secs(20);
/// O display manager abre a tela de login num VT novo, o que leva alguns segundos em máquina lenta. É
/// também o prazo do agente para trazer a sessão de volta.
const SWITCH_WAIT: Duration = Duration::from_secs(10);
const SWITCH_POLL: Duration = Duration::from_millis(100);

#[zbus::proxy(
    interface = "org.freedesktop.login1.Seat",
    default_service = "org.freedesktop.login1",
    default_path = "/org/freedesktop/login1/seat/seat0"
)]
trait LoginSeat {
    #[zbus(property)]
    fn active_session(&self) -> zbus::Result<(String, OwnedObjectPath)>;
    #[zbus(property)]
    fn sessions(&self) -> zbus::Result<Vec<(String, OwnedObjectPath)>>;
}

#[zbus::proxy(
    interface = "org.freedesktop.login1.Session",
    default_service = "org.freedesktop.login1"
)]
trait LoginSession {
    #[zbus(property)]
    fn user(&self) -> zbus::Result<(u32, OwnedObjectPath)>;
    #[zbus(property)]
    fn class(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn state(&self) -> zbus::Result<String>;
    /// O polkit libera (`org.freedesktop.login1.chvt`) porque a sessão gráfica da conta está ativa.
    fn activate(&self) -> zbus::Result<()>;
}

/// SDDM e Plasma Login.
const FREEDESKTOP_DM: &str = "org.freedesktop.DisplayManager";
/// O GDM não implementa `org.freedesktop.DisplayManager`.
const GDM: &str = "org.gnome.DisplayManager";

#[zbus::proxy(
    interface = "org.freedesktop.DisplayManager.Seat",
    default_service = "org.freedesktop.DisplayManager",
    default_path = "/org/freedesktop/DisplayManager/Seat0"
)]
trait DisplayManagerSeat {
    fn switch_to_greeter(&self) -> zbus::Result<()>;
}

/// A política D-Bus do GDM libera o `CreateTransientDisplay` a qualquer conta.
#[zbus::proxy(
    interface = "org.gnome.DisplayManager.LocalDisplayFactory",
    default_service = "org.gnome.DisplayManager",
    default_path = "/org/gnome/DisplayManager/LocalDisplayFactory"
)]
trait GdmDisplayFactory {
    fn create_transient_display(&self) -> zbus::Result<OwnedObjectPath>;
}

/// Espera da conexão antes do primeiro quadro.
pub struct Gate {
    stage: watch::Receiver<Stage>,
    /// Daqui não há como mandar o aviso ao cliente: quem atende a conexão a derruba.
    failures: mpsc::UnboundedSender<()>,
    screen: Screen,
}

/// O que a tela física mostra antes do primeiro quadro.
#[derive(Clone, Copy)]
enum Screen {
    /// Modo privado: a sessão deste titular sai dela.
    Without(u32),
    /// Compartilhado: a sessão deste titular está nela. Fora dela o KWin não tem monitor para o portal, e o
    /// Mutter não desenha.
    With(u32),
    Any,
}

#[derive(Debug, PartialEq, Eq)]
enum Authorization {
    Cleared,
    Ending,
    Expired,
}

impl Gate {
    /// `agent`: há um agente para trazer a sessão de volta à tela física; sem ele (só em teste), o
    /// compartilhado não espera por isso.
    pub fn new(
        mode: Mode,
        stage: watch::Receiver<Stage>,
        failures: mpsc::UnboundedSender<()>,
        agent: bool,
    ) -> Self {
        // O servidor roda na unit de usuário do titular.
        let owner = rustix::process::getuid().as_raw();
        Self {
            stage,
            failures,
            screen: match mode {
                Mode::Private => Screen::Without(owner),
                Mode::Shared if agent => Screen::With(owner),
                Mode::Shared => Screen::Any,
            },
        }
    }

    async fn open(&mut self) -> bool {
        match authorization(&mut self.stage, HANDOFF_WAIT).await {
            Authorization::Cleared => {}
            Authorization::Ending => return false,
            Authorization::Expired => {
                tracing::warn!(
                    wait_s = HANDOFF_WAIT.as_secs(),
                    "conexão sem liberação no prazo; recusada"
                );
                let _ = self.failures.send(());
                return false;
            }
        }
        let failure = match self.screen {
            Screen::Any => return true,
            Screen::Without(owner) => match engage(owner).await {
                Ok(()) => {
                    tracing::info!("sessão fora da tela física; quadros liberados");
                    return true;
                }
                Err(e) => e,
            },
            Screen::With(owner) => tokio::select! {
                shown = shown(owner) => match shown {
                    Ok(()) => return true,
                    Err(e) => e,
                },
                // Conexão caindo, ou já fora da lista.
                _ = self.stage.wait_for(|s| *s == Stage::Ending) => return false,
            },
        };
        tracing::warn!(
            error = format!("{failure:#}"),
            "a tela física não está como o modo pede; conexão recusada"
        );
        let _ = self.failures.send(());
        false
    }
}

async fn authorization(stage: &mut watch::Receiver<Stage>, wait: Duration) -> Authorization {
    match tokio::time::timeout(wait, stage.wait_for(|s| *s != Stage::Waiting)).await {
        Ok(Ok(stage)) if *stage == Stage::Cleared => Authorization::Cleared,
        // Conexão caindo, ou já fora da lista.
        Ok(_) => Authorization::Ending,
        Err(_) => Authorization::Expired,
    }
}

/// O KWin segue desenhando o monitor virtual com a sessão fora da tela física. O Mutter para de
/// desenhar, e o portal do GNOME abriria um diálogo que ninguém vê atrás da tela de login.
pub fn kde_session(desktops: &str) -> bool {
    desktops.split(':').any(|d| d.eq_ignore_ascii_case("KDE"))
}

/// Leva o seat0 para a tela de login se ele mostra a sessão do titular, e espera a troca. Com outra
/// sessão na tela (a de login ou a de outra pessoa) não há o que esconder, e trocar abriria mais uma tela
/// de login na frente de quem está lá.
async fn engage(owner: u32) -> anyhow::Result<()> {
    let desktops = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    if !kde_session(&desktops) {
        bail!(
            "o modo privado só funciona na sessão do KDE Plasma (XDG_CURRENT_DESKTOP={desktops:?}): \
             fora do KWin, a sessão para de ser desenhada quando sai da tela física"
        );
    }
    let (bus, seat) = seat0().await?;
    if !shows_owner(&bus, &seat, owner).await? {
        return Ok(());
    }
    switch_to_greeter(&bus, &seat)
        .await
        .context("troca do seat0 para a tela de login")?;
    let deadline = tokio::time::Instant::now() + SWITCH_WAIT;
    while shows_owner(&bus, &seat, owner).await? {
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "o seat0 seguia na sessão do titular {}s depois do pedido de troca",
                SWITCH_WAIT.as_secs()
            );
        }
        tokio::time::sleep(SWITCH_POLL).await;
    }
    tracing::info!("seat0 na tela de login");
    Ok(())
}

/// Espera a sessão do titular na tela física. Quem a traz da tela de login é o agente, que não tira de lá
/// a sessão de outra pessoa: nesse caso a conexão é recusada, em vez de cair e voltar sem parar.
async fn shown(owner: u32) -> anyhow::Result<()> {
    let (bus, seat) = seat0().await?;
    let deadline = tokio::time::Instant::now() + SWITCH_WAIT;
    while !shows_owner(&bus, &seat, owner).await? {
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "a sessão do titular não apareceu no seat0 em {}s",
                SWITCH_WAIT.as_secs()
            );
        }
        tokio::time::sleep(SWITCH_POLL).await;
    }
    Ok(())
}

async fn seat0() -> anyhow::Result<(zbus::Connection, LoginSeatProxy<'static>)> {
    // Sem o barramento do teste, um teste de unidade trocaria o seat da máquina de verdade.
    #[cfg(test)]
    assert!(
        std::env::var_os("DBUS_SYSTEM_BUS_ADDRESS").is_some(),
        "teste chegou à troca de seat com o barramento de sistema da máquina"
    );
    let bus = zbus::Connection::system()
        .await
        .context("barramento de sistema")?;
    let seat = LoginSeatProxy::builder(&bus)
        .cache_properties(CacheProperties::No)
        .build()
        .await?;
    Ok((bus, seat))
}

async fn switch_to_greeter(
    bus: &zbus::Connection,
    seat: &LoginSeatProxy<'_>,
) -> anyhow::Result<()> {
    let names = zbus::fdo::DBusProxy::new(bus).await?;
    if names.name_has_owner(FREEDESKTOP_DM.try_into()?).await? {
        DisplayManagerSeatProxy::builder(bus)
            .cache_properties(CacheProperties::No)
            .build()
            .await?
            .switch_to_greeter()
            .await?;
        return Ok(());
    }
    if !names.name_has_owner(GDM.try_into()?).await? {
        bail!("nenhum display manager com troca para a tela de login no barramento");
    }
    // Uma tela de login nova a cada conexão empilharia telas de login em VTs.
    if let Some(greeter) = greeter_session(bus, seat).await? {
        match greeter.activate().await {
            Ok(()) => {
                tracing::info!("tela de login do GDM já aberta; ativada no seat0");
                return Ok(());
            }
            // Como no libgdm: sem ativar a que existe, abre outra.
            Err(e) => tracing::warn!(error = %e, "tela de login do GDM não ativada"),
        }
    }
    let transient = GdmDisplayFactoryProxy::builder(bus)
        .cache_properties(CacheProperties::No)
        .build()
        .await?
        .create_transient_display()
        .await?;
    tracing::info!(
        display = transient.as_str(),
        "tela de login nova pedida ao GDM"
    );
    Ok(())
}

async fn greeter_session(
    bus: &zbus::Connection,
    seat: &LoginSeatProxy<'_>,
) -> anyhow::Result<Option<LoginSessionProxy<'static>>> {
    for (_, path) in seat.sessions().await.context("sessões do seat0")? {
        let session = LoginSessionProxy::builder(bus)
            .path(path)
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        // Sessão que some no meio da leitura fica de fora, como a que está fechando.
        if session.class().await.is_ok_and(|class| class == "greeter")
            && session.state().await.is_ok_and(|state| state != "closing")
        {
            return Ok(Some(session));
        }
    }
    Ok(None)
}

async fn shows_owner(
    bus: &zbus::Connection,
    seat: &LoginSeatProxy<'_>,
    owner: u32,
) -> anyhow::Result<bool> {
    let (_, path) = seat
        .active_session()
        .await
        .context("sessão ativa do seat0")?;
    // Seat sem sessão ativa.
    if path.as_str() == "/" {
        return Ok(false);
    }
    let (uid, _) = LoginSessionProxy::builder(bus)
        .path(path)
        .cache_properties(CacheProperties::No)
        .build()
        .await?
        .user()
        .await
        .context("dono da sessão ativa do seat0")?;
    Ok(uid == owner)
}

/// Tela da conexão atrás do portão.
pub struct Gated<D> {
    inner: D,
    /// Sai depois de aberto: o IronRDP pede o fluxo de novo a cada reativação.
    gate: Option<Gate>,
    /// Vira `true` quando a tela sai do portão; o som da sessão espera o mesmo ponto (sound.rs).
    released: watch::Sender<bool>,
}

impl<D> Gated<D> {
    pub fn new(inner: D, gate: Gate, released: watch::Sender<bool>) -> Self {
        Self {
            inner,
            gate: Some(gate),
            released,
        }
    }
}

#[async_trait]
impl<D: RdpServerDisplay> RdpServerDisplay for Gated<D> {
    async fn size(&mut self) -> DesktopSize {
        self.inner.size().await
    }

    async fn request_initial_size(&mut self, client_size: DesktopSize) -> DesktopSize {
        self.inner.request_initial_size(client_size).await
    }

    /// O IronRDP não processa eventos enquanto espera aqui. Por isso a espera termina também com a
    /// conexão caindo, e o fluxo parado deixa o aviso de queda chegar ao cliente.
    async fn updates(&mut self) -> anyhow::Result<Box<dyn RdpServerDisplayUpdates>> {
        if let Some(gate) = &mut self.gate {
            if !gate.open().await {
                return Ok(Box::new(Held));
            }
            self.gate = None;
        }
        self.released.send_replace(true);
        self.inner.updates().await
    }

    fn request_layout(&mut self, layout: DisplayControlMonitorLayout) {
        self.inner.request_layout(layout);
    }

    fn request_client_monitors(&mut self, monitors: &[gcc::Monitor]) {
        self.inner.request_client_monitors(monitors);
    }

    fn monitor_layout(&self) -> Vec<gcc::Monitor> {
        self.inner.monitor_layout()
    }
}

/// Fluxo que nunca entrega quadro.
struct Held;

#[async_trait]
impl RdpServerDisplayUpdates for Held {
    async fn next_update(&mut self) -> anyhow::Result<Option<DisplayUpdate>> {
        std::future::pending().await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// Tela que só conta os pedidos de fluxo.
    #[derive(Clone, Default)]
    struct Counting(Arc<AtomicUsize>);

    #[async_trait]
    impl RdpServerDisplay for Counting {
        async fn size(&mut self) -> DesktopSize {
            DesktopSize {
                width: 64,
                height: 64,
            }
        }

        async fn updates(&mut self) -> anyhow::Result<Box<dyn RdpServerDisplayUpdates>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(Held))
        }
    }

    async fn held(updates: &mut Box<dyn RdpServerDisplayUpdates>) -> bool {
        tokio::time::timeout(Duration::from_secs(60), updates.next_update())
            .await
            .is_err()
    }

    #[test]
    fn only_the_kde_session_keeps_being_drawn_off_the_physical_screen() {
        assert!(kde_session("KDE"));
        assert!(kde_session("kde"));
        assert!(kde_session("ubuntu:KDE"));
        assert!(!kde_session("GNOME"));
        assert!(!kde_session("ubuntu:GNOME"));
        assert!(!kde_session(""));
    }

    #[tokio::test(start_paused = true)]
    async fn authorization_follows_the_stage_and_has_a_deadline() {
        let (stage, mut rx) = watch::channel(Stage::Waiting);
        assert_eq!(
            authorization(&mut rx, HANDOFF_WAIT).await,
            Authorization::Expired
        );
        stage.send_replace(Stage::Cleared);
        assert_eq!(
            authorization(&mut rx, HANDOFF_WAIT).await,
            Authorization::Cleared
        );
        stage.send_replace(Stage::Ending);
        assert_eq!(
            authorization(&mut rx, HANDOFF_WAIT).await,
            Authorization::Ending
        );
        let (stage, mut rx) = watch::channel(Stage::Waiting);
        drop(stage);
        assert_eq!(
            authorization(&mut rx, HANDOFF_WAIT).await,
            Authorization::Ending
        );
    }

    // Nenhum teste daqui libera o portão: depois da autorização vem a troca de seat, que só roda no
    // teste de ponta a ponta, com logind e display manager falsos.
    #[tokio::test(start_paused = true)]
    async fn connection_dropped_while_waiting_never_reaches_the_screen() {
        let screen = Counting::default();
        let (stage, rx) = watch::channel(Stage::Waiting);
        let (failures_tx, mut failures) = mpsc::unbounded_channel();
        let (released_tx, released) = watch::channel(false);
        let mut display = Gated::new(
            screen.clone(),
            Gate::new(Mode::Private, rx, failures_tx, true),
            released_tx,
        );
        let ending = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            stage.send_replace(Stage::Ending);
            stage
        });
        let mut updates = display.updates().await.unwrap();
        assert!(held(&mut updates).await);
        assert_eq!(screen.0.load(Ordering::SeqCst), 0);
        assert!(!*released.borrow());
        // A queda já estava em curso: ninguém precisa derrubar de novo.
        assert!(failures.try_recv().is_err());
        drop(ending.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn agent_silence_refuses_the_connection() {
        let screen = Counting::default();
        let (_stage, rx) = watch::channel(Stage::Waiting);
        let (failures_tx, mut failures) = mpsc::unbounded_channel();
        let (released_tx, released) = watch::channel(false);
        let mut display = Gated::new(
            screen.clone(),
            Gate::new(Mode::Private, rx, failures_tx, true),
            released_tx,
        );
        let started = tokio::time::Instant::now();
        let mut updates = display.updates().await.unwrap();
        assert!(started.elapsed() >= HANDOFF_WAIT);
        assert!(held(&mut updates).await);
        assert_eq!(screen.0.load(Ordering::SeqCst), 0);
        assert!(!*released.borrow());
        assert_eq!(failures.try_recv(), Ok(()));
    }

    /// O compartilhado espera a admissão, sem trocar o seat; a recusada não abre a tela nem olha o seat0.
    #[tokio::test(start_paused = true)]
    async fn shared_mode_waits_for_the_admission() {
        let screen = Counting::default();
        let (stage, rx) = watch::channel(Stage::Waiting);
        let (failures_tx, mut failures) = mpsc::unbounded_channel();
        let (released_tx, released) = watch::channel(false);
        let mut display = Gated::new(
            screen.clone(),
            Gate::new(Mode::Shared, rx, failures_tx.clone(), false),
            released_tx,
        );
        let admission = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            stage.send_replace(Stage::Cleared);
            stage
        });
        display.updates().await.unwrap();
        assert!(*released.borrow());
        // Reativação: o portão já foi.
        display.updates().await.unwrap();
        assert_eq!(screen.0.load(Ordering::SeqCst), 2);
        assert!(failures.try_recv().is_err());
        drop(admission.await.unwrap());

        let refused = Counting::default();
        let (_stage, rx) = watch::channel(Stage::Ending);
        let (released_tx, released) = watch::channel(false);
        let mut display = Gated::new(
            refused.clone(),
            Gate::new(Mode::Shared, rx, failures_tx, true),
            released_tx,
        );
        let mut updates = display.updates().await.unwrap();
        assert!(held(&mut updates).await);
        assert_eq!(refused.0.load(Ordering::SeqCst), 0);
        assert!(!*released.borrow());
    }
}
