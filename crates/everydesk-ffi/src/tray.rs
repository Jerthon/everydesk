//! Ícone do app na bandeja (StatusNotifierItem, T-236), no lugar do antigo `everydesk-panel`. O Dart
//! monta o menu e os textos no idioma da interface; aqui só se publica o modelo e se devolve, como
//! evento, o clique no ícone ou num item.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use serde::Deserialize;

use crate::api::{FfiError, FfiEvent};
use crate::broker::{EventQueue, lock};
use crate::state::FfiCore;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TrayModel {
    pub title: String,
    #[serde(default)]
    pub tooltip: String,
    pub icon: String,
    /// Ícone do estado sobreposto ao do app (`security-high`, `dialog-warning`...).
    #[serde(default)]
    pub overlay: String,
    #[serde(default)]
    pub attention: bool,
    #[serde(default)]
    pub menu: Vec<TrayItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrayItem {
    Item {
        id: String,
        label: String,
        #[serde(default = "enabled")]
        enabled: bool,
    },
    Separator,
    Submenu {
        label: String,
        #[serde(default = "enabled")]
        enabled: bool,
        items: Vec<TrayItem>,
    },
}

fn enabled() -> bool {
    true
}

#[derive(Debug)]
struct AppTray {
    model: TrayModel,
    queue: Arc<EventQueue>,
}

fn menu_items(items: &[TrayItem]) -> Vec<ksni::MenuItem<AppTray>> {
    use ksni::menu::{StandardItem, Submenu};
    items
        .iter()
        .map(|item| match item {
            TrayItem::Item { id, label, enabled } => {
                let id = id.clone();
                StandardItem {
                    label: label.clone(),
                    enabled: *enabled,
                    activate: Box::new(move |tray: &mut AppTray, _token| {
                        tray.queue.push(FfiEvent::TrayMenu { id: id.clone() });
                    }),
                    ..Default::default()
                }
                .into()
            }
            TrayItem::Separator => ksni::MenuItem::Separator,
            TrayItem::Submenu {
                label,
                enabled,
                items,
            } => Submenu {
                label: label.clone(),
                enabled: *enabled,
                submenu: menu_items(items),
                ..Default::default()
            }
            .into(),
        })
        .collect()
}

impl ksni::Tray for AppTray {
    fn id(&self) -> String {
        "org.everydesk.EveryDesk".into()
    }

    fn title(&self) -> String {
        self.model.title.clone()
    }

    fn icon_name(&self) -> String {
        self.model.icon.clone()
    }

    fn overlay_icon_name(&self) -> String {
        self.model.overlay.clone()
    }

    fn status(&self) -> ksni::Status {
        if self.model.attention {
            ksni::Status::NeedsAttention
        } else {
            ksni::Status::Active
        }
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            icon_name: self.model.icon.clone(),
            title: self.model.title.clone(),
            description: self.model.tooltip.clone(),
            ..Default::default()
        }
    }

    /// Clique no ícone abre a janela; o menu fica no botão direito.
    fn activate(&mut self, _x: i32, _y: i32, _xdg_token: Option<String>) {
        self.queue.push(FfiEvent::TrayActivated);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        menu_items(&self.model.menu)
    }

    fn tray_available(&self) {
        ONLINE.store(true, Ordering::Relaxed);
        self.queue
            .push(FfiEvent::TrayAvailability { available: true });
    }

    /// Continua no barramento: o ícone volta sozinho quando a bandeja (o plasmashell) voltar.
    fn tray_unavailable(&self, _reason: ksni::Error) -> bool {
        ONLINE.store(false, Ordering::Relaxed);
        self.queue
            .push(FfiEvent::TrayAvailability { available: false });
        true
    }
}

/// Ícone visível numa bandeja agora: com ela fora do ar, fechar a janela não pode só escondê-la.
static ONLINE: AtomicBool = AtomicBool::new(false);

fn slot() -> &'static Mutex<Option<ksni::Handle<AppTray>>> {
    static TRAY: OnceLock<Mutex<Option<ksni::Handle<AppTray>>>> = OnceLock::new();
    TRAY.get_or_init(|| Mutex::new(None))
}

/// Publica o ícone ou troca o modelo do que já está na bandeja. `false` quando a sessão não tem
/// bandeja (GNOME sem a extensão de AppIndicator, ou ela caiu): o app então não se esconde ao fechar.
pub(crate) fn set(core: &FfiCore, json: &str) -> Result<bool, FfiError> {
    use ksni::TrayMethods as _;
    let model: TrayModel =
        serde_json::from_str(json).map_err(|e| FfiError::invalid(e.to_string()))?;
    let current = lock(slot()).as_ref().filter(|h| !h.is_stopped()).cloned();
    core.runtime.block_on(async {
        if let Some(handle) = current {
            let replaced = model.clone();
            if handle
                .update(move |tray| tray.model = replaced)
                .await
                .is_some()
            {
                return Ok(ONLINE.load(Ordering::Relaxed));
            }
        }
        let tray = AppTray {
            model,
            queue: Arc::clone(&core.queue),
        };
        match tray.spawn().await {
            Ok(handle) => {
                ONLINE.store(true, Ordering::Relaxed);
                *lock(slot()) = Some(handle);
                Ok(true)
            }
            Err(e) => {
                tracing::info!(erro = %e, "sem bandeja na sessão");
                Ok(false)
            }
        }
    })
}

pub(crate) fn remove(core: &FfiCore) {
    let handle = lock(slot()).take();
    ONLINE.store(false, Ordering::Relaxed);
    if let Some(handle) = handle {
        core.runtime.block_on(handle.shutdown());
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn tray(menu: &str) -> (AppTray, Arc<EventQueue>) {
        let queue = Arc::new(EventQueue::new(16));
        let model: TrayModel = serde_json::from_str(&format!(
            r#"{{"title":"EveryDesk","icon":"org.everydesk.EveryDesk","menu":{menu}}}"#
        ))
        .unwrap();
        (
            AppTray {
                model,
                queue: Arc::clone(&queue),
            },
            queue,
        )
    }

    #[test]
    fn menu_items_come_from_the_model_and_report_the_chosen_id() {
        let (mut tray, queue) = tray(
            r#"[{"kind":"item","id":"open","label":"Abrir"},{"kind":"separator"},
               {"kind":"submenu","label":"Compartilhar","enabled":false,
                "items":[{"kind":"item","id":"share:view:15","label":"Ver — 15 min"}]},
               {"kind":"item","id":"quit","label":"Encerrar","enabled":false}]"#,
        );
        let menu = ksni::Tray::menu(&tray);
        assert_eq!(menu.len(), 4);
        let ksni::MenuItem::Submenu(share) = &menu[2] else {
            panic!("o terceiro item deveria ser o submenu");
        };
        assert!(!share.enabled);
        assert_eq!(share.submenu.len(), 1);
        let ksni::MenuItem::Standard(quit) = &menu[3] else {
            panic!("o último item deveria ser o Encerrar");
        };
        assert!(!quit.enabled);
        let ksni::MenuItem::Standard(open) = &menu[0] else {
            panic!("o primeiro item deveria ser o Abrir");
        };
        assert_eq!(open.label, "Abrir");
        (open.activate)(&mut tray, None);
        assert_eq!(
            queue.poll(4, Duration::ZERO),
            [FfiEvent::TrayMenu { id: "open".into() }]
        );
    }

    #[test]
    fn clicking_the_icon_asks_for_the_window_and_attention_raises_the_status() {
        let (mut tray, queue) = tray("[]");
        assert_eq!(ksni::Tray::status(&tray), ksni::Status::Active);
        ksni::Tray::activate(&mut tray, 0, 0, None);
        assert_eq!(queue.poll(4, Duration::ZERO), [FfiEvent::TrayActivated]);
        tray.model.attention = true;
        tray.model.overlay = "dialog-warning".into();
        assert_eq!(ksni::Tray::status(&tray), ksni::Status::NeedsAttention);
        assert_eq!(ksni::Tray::overlay_icon_name(&tray), "dialog-warning");
        assert_eq!(ksni::Tray::icon_name(&tray), "org.everydesk.EveryDesk");
    }

    #[test]
    fn a_model_without_a_title_is_refused() {
        assert!(serde_json::from_str::<TrayModel>(r#"{"icon":"x"}"#).is_err());
    }
}
