#![no_main]
//! Entrada do cliente autenticado traduzida para o portal: qualquer sequência de teclas, Unicode,
//! botões e roda. As teclas caem no espaço do evdev, e o que fica pressionado no fim da conexão é solto
//! uma vez só.

use arbitrary::Arbitrary;
use everydesk_rdpd::input::{Action, Held, Translator, evdev_from_scancode, keysym_from_unicode};
use ironrdp_pdu::input::fast_path::SynchronizeFlags;
use ironrdp_server::{KeyboardEvent, MouseEvent};
use libfuzzer_sys::fuzz_target;

/// `KEY_MAX` do evdev.
const KEY_MAX: i32 = 0x2ff;

#[derive(Debug, Arbitrary)]
enum Event {
    Pressed { code: u8, extended: bool },
    Released { code: u8, extended: bool },
    UnicodePressed(u16),
    UnicodeReleased(u16),
    Synchronize(u8),
    Move { x: u16, y: u16 },
    RelMove { x: i32, y: i32 },
    Button { which: u8, pressed: bool },
    VerticalScroll(i16),
    Scroll { x: i32, y: i32 },
}

fn mouse_button(which: u8, pressed: bool) -> MouseEvent {
    match (which % 5, pressed) {
        (0, true) => MouseEvent::LeftPressed,
        (0, false) => MouseEvent::LeftReleased,
        (1, true) => MouseEvent::RightPressed,
        (1, false) => MouseEvent::RightReleased,
        (2, true) => MouseEvent::MiddlePressed,
        (2, false) => MouseEvent::MiddleReleased,
        (3, true) => MouseEvent::Button4Pressed,
        (3, false) => MouseEvent::Button4Released,
        (_, true) => MouseEvent::Button5Pressed,
        (_, false) => MouseEvent::Button5Released,
    }
}

fuzz_target!(|events: Vec<Event>| {
    let mut translator = Translator::default();
    let mut held = Held::default();
    for event in events {
        let action = match event {
            Event::Pressed { code, extended } => {
                if let Some(evdev) = evdev_from_scancode(code, extended) {
                    assert!(
                        (1..=KEY_MAX).contains(&evdev),
                        "{code:#x} {extended} → {evdev}"
                    );
                }
                translator.keyboard(KeyboardEvent::Pressed { code, extended })
            }
            Event::Released { code, extended } => {
                translator.keyboard(KeyboardEvent::Released { code, extended })
            }
            Event::UnicodePressed(unit) => {
                if let Some(keysym) = keysym_from_unicode(unit) {
                    assert!(keysym > 0, "{unit:#x} → {keysym}");
                }
                translator.keyboard(KeyboardEvent::UnicodePressed(unit))
            }
            Event::UnicodeReleased(unit) => {
                translator.keyboard(KeyboardEvent::UnicodeReleased(unit))
            }
            Event::Synchronize(bits) => translator.keyboard(KeyboardEvent::Synchronize(
                SynchronizeFlags::from_bits_truncate(bits),
            )),
            Event::Move { x, y } => translator.mouse(MouseEvent::Move { x, y }),
            Event::RelMove { x, y } => translator.mouse(MouseEvent::RelMove { x, y }),
            Event::Button { which, pressed } => translator.mouse(mouse_button(which, pressed)),
            Event::VerticalScroll(value) => translator.mouse(MouseEvent::VerticalScroll { value }),
            Event::Scroll { x, y } => translator.mouse(MouseEvent::Scroll { x, y }),
        };
        if let Some(action) = action {
            held.track(action);
        }
    }
    let releases = held.releases();
    for (i, release) in releases.iter().enumerate() {
        assert!(
            matches!(
                release,
                Action::Key { pressed: false, .. }
                    | Action::Keysym { pressed: false, .. }
                    | Action::Button { pressed: false, .. }
            ),
            "{release:?}"
        );
        assert!(
            !releases[i + 1..].contains(release),
            "{release:?} solto duas vezes"
        );
    }
});
