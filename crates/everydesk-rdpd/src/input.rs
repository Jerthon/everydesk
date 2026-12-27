//! Entrada do RDP traduzida para o portal: scancode PS/2 set 1 vira código evdev, que o compositor
//! interpreta com o layout da sessão (ABNT2 inclusive); Unicode vira keysym; o mouse vira eventos do
//! ponteiro. A tabela de teclas é a do cliente no sentido inverso (`everydesk-ffi`, especificação de
//! scancodes da Microsoft) cruzada com a do kernel (`hid-input.c`).
// Sem a feature `capture` só os testes usam a tradução.
#![cfg_attr(not(feature = "capture"), allow(dead_code))]

use ironrdp_server::{KeyboardEvent, MouseEvent};

const BTN_LEFT: i32 = 0x110;
const BTN_RIGHT: i32 = 0x111;
const BTN_MIDDLE: i32 = 0x112;
const BTN_SIDE: i32 = 0x113;
const BTN_EXTRA: i32 = 0x114;
/// Unidades de rotação por degrau da roda (`WHEEL_DELTA` do Windows).
const WHEEL_DELTA: i32 = 120;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Action {
    Key {
        code: i32,
        pressed: bool,
    },
    Keysym {
        keysym: i32,
        pressed: bool,
    },
    /// Posição em pixels do desktop; a tela a leva ao monitor sob ela, e o portal ao espaço lógico dele.
    MoveTo {
        x: f64,
        y: f64,
    },
    MoveBy {
        dx: f64,
        dy: f64,
    },
    Button {
        button: i32,
        pressed: bool,
    },
    /// Degraus no sentido do Wayland: positivo desce ou vai para a direita.
    Scroll {
        horizontal: bool,
        steps: i32,
    },
}

/// `None` para tecla sem equivalente: o servidor descarta em vez de chutar. Power, Sleep e Wake ficam
/// de fora de propósito, como no mstsc: são do computador de quem acessa.
pub fn evdev_from_scancode(code: u8, extended: bool) -> Option<i32> {
    let key = if extended {
        match code {
            0x10 => 165, // faixa anterior
            0x19 => 163, // próxima faixa
            0x1C => 96,  // Enter do teclado numérico
            0x1D => 97,  // Ctrl direito
            0x20 => 113, // mudo
            0x22 => 164, // tocar/pausar
            0x24 => 166, // parar
            0x2E => 114, // volume -
            0x30 => 115, // volume +
            0x35 => 98,  // KP /
            0x37 => 99,  // Print Screen (KEY_SYSRQ, como o teclado PS/2 no Linux)
            0x38 => 100, // AltGr
            // O mstsc manda o Num Lock como estendido. O Pause chega como Ctrl (prefixo E1) seguido de
            // 0x45, e o IronRDP descarta o E1: Pause vira Ctrl+Num Lock.
            0x45 => 69,
            0x46 => 119, // Break (Ctrl+Pause)
            0x47 => 102, // Home
            0x48 => 103, // ↑
            0x49 => 104, // Page Up
            0x4B => 105, // ←
            0x4D => 106, // →
            0x4F => 107, // End
            0x50 => 108, // ↓
            0x51 => 109, // Page Down
            0x52 => 110, // Insert
            0x53 => 111, // Delete
            0x5B => 125, // Super esquerdo
            0x5C => 126, // Super direito
            0x5D => 127, // Menu
            _ => return None,
        }
    } else {
        match code {
            // Do Esc (1) ao ponto do teclado numérico (83), o set 1 coincide com o evdev.
            0x01..=0x53 => i32::from(code),
            0x54 => 99,                                  // Alt+Print Screen
            0x56 => 86,                                  // tecla 102: "\|" do ISO e do ABNT2
            0x57 => 87,                                  // F11
            0x58 => 88,                                  // F12
            0x59 => 117,                                 // KP =
            0x64..=0x6E => 183 + i32::from(code - 0x64), // F13 a F23
            0x70 => 93,                                  // Katakana/Hiragana
            0x73 => 89,  // ABNT2: "/?" ao lado do Shift direito (KEY_RO)
            0x76 => 194, // F24
            0x79 => 92,  // Henkan
            0x7B => 94,  // Muhenkan
            0x7D => 124, // Yen
            0x7E => 121, // ABNT2: ponto do teclado numérico (KEY_KPCOMMA)
            _ => return None,
        }
    };
    Some(key)
}

/// Caractere enviado como Unicode (teclado virtual, IME) para keysym do X11: no Latin-1 o keysym é o
/// próprio código; no resto do plano básico, `0x0100_0000` mais o código. Metade de par substituto
/// (fora do plano básico) e caracteres de controle ficam de fora.
pub fn keysym_from_unicode(unit: u16) -> Option<i32> {
    match unit {
        0x20..=0x7E | 0xA0..=0xFF => Some(i32::from(unit)),
        0xD800..=0xDFFF => None,
        0x100.. => Some(0x0100_0000 | i32::from(unit)),
        _ => None,
    }
}

#[derive(Debug, Default)]
pub struct Translator {
    /// Resto da roda (vertical, horizontal): mouse de alta resolução manda frações de degrau.
    wheel: [i32; 2],
}

impl Translator {
    pub fn keyboard(&mut self, event: KeyboardEvent) -> Option<Action> {
        match event {
            KeyboardEvent::Pressed { code, extended } => {
                evdev_from_scancode(code, extended).map(|code| Action::Key {
                    code,
                    pressed: true,
                })
            }
            KeyboardEvent::Released { code, extended } => {
                evdev_from_scancode(code, extended).map(|code| Action::Key {
                    code,
                    pressed: false,
                })
            }
            KeyboardEvent::UnicodePressed(unit) => {
                keysym_from_unicode(unit).map(|keysym| Action::Keysym {
                    keysym,
                    pressed: true,
                })
            }
            KeyboardEvent::UnicodeReleased(unit) => {
                keysym_from_unicode(unit).map(|keysym| Action::Keysym {
                    keysym,
                    pressed: false,
                })
            }
            // O portal não informa nem muda o estado das travas (Caps, Num, Scroll) da sessão.
            KeyboardEvent::Synchronize(_) => None,
        }
    }

    pub fn mouse(&mut self, event: MouseEvent) -> Option<Action> {
        let button = |button, pressed| Some(Action::Button { button, pressed });
        match event {
            MouseEvent::Move { x, y } => Some(Action::MoveTo {
                x: f64::from(x),
                y: f64::from(y),
            }),
            MouseEvent::RelMove { x, y } => Some(Action::MoveBy {
                dx: f64::from(x),
                dy: f64::from(y),
            }),
            MouseEvent::LeftPressed => button(BTN_LEFT, true),
            MouseEvent::LeftReleased => button(BTN_LEFT, false),
            MouseEvent::RightPressed => button(BTN_RIGHT, true),
            MouseEvent::RightReleased => button(BTN_RIGHT, false),
            MouseEvent::MiddlePressed => button(BTN_MIDDLE, true),
            MouseEvent::MiddleReleased => button(BTN_MIDDLE, false),
            // XBUTTON1 e XBUTTON2 do Windows: voltar e avançar.
            MouseEvent::Button4Pressed => button(BTN_SIDE, true),
            MouseEvent::Button4Released => button(BTN_SIDE, false),
            MouseEvent::Button5Pressed => button(BTN_EXTRA, true),
            MouseEvent::Button5Released => button(BTN_EXTRA, false),
            MouseEvent::VerticalScroll { value } => self.wheel(false, i32::from(value)),
            // Canal de entrada avançada: um eixo por evento na prática; o vertical tem preferência.
            MouseEvent::Scroll { y, .. } if y != 0 => self.wheel(false, y),
            MouseEvent::Scroll { x, .. } => self.wheel(true, x),
        }
    }

    fn wheel(&mut self, horizontal: bool, units: i32) -> Option<Action> {
        let rest = &mut self.wheel[usize::from(horizontal)];
        *rest = rest.saturating_add(units);
        let steps = *rest / WHEEL_DELTA;
        *rest -= steps * WHEEL_DELTA;
        // No RDP, girar a roda para a frente (rolar para cima) é positivo; no Wayland, é negativo.
        let steps = if horizontal { steps } else { -steps };
        (steps != 0).then_some(Action::Scroll { horizontal, steps })
    }
}

/// Teclas e botões ainda pressionados. Conexão que cai com o Ctrl apertado deixaria o Ctrl preso na
/// sessão: ao fim, o servidor solta o que ficou.
#[derive(Debug, Default)]
pub struct Held(Vec<Action>);

impl Held {
    pub fn track(&mut self, action: Action) {
        let (pressed, release) = match action {
            Action::Key { code, pressed } => (
                pressed,
                Action::Key {
                    code,
                    pressed: false,
                },
            ),
            Action::Keysym { keysym, pressed } => (
                pressed,
                Action::Keysym {
                    keysym,
                    pressed: false,
                },
            ),
            Action::Button { button, pressed } => (
                pressed,
                Action::Button {
                    button,
                    pressed: false,
                },
            ),
            Action::MoveTo { .. } | Action::MoveBy { .. } | Action::Scroll { .. } => return,
        };
        self.0.retain(|held| *held != release);
        if pressed {
            self.0.push(release);
        }
    }

    pub fn holds_key(&self, code: i32) -> bool {
        self.0.contains(&Action::Key {
            code,
            pressed: false,
        })
    }

    pub fn releases(self) -> Vec<Action> {
        self.0
    }
}

#[cfg(test)]
#[path = "../../everydesk-ffi/src/keymap.rs"]
mod client_keymap;

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: u8, extended: bool) -> Option<i32> {
        evdev_from_scancode(code, extended)
    }

    #[test]
    fn main_block_matches_evdev() {
        assert_eq!(key(0x01, false), Some(1), "Esc");
        assert_eq!(key(0x1E, false), Some(30), "A");
        assert_eq!(key(0x1C, false), Some(28), "Enter");
        assert_eq!(key(0x1D, false), Some(29), "Ctrl esquerdo");
        assert_eq!(key(0x38, false), Some(56), "Alt esquerdo");
        assert_eq!(key(0x53, false), Some(83), "KP .");
        assert_eq!(key(0x57, false), Some(87), "F11");
        assert_eq!(key(0x5B, true), Some(125), "Super");
        assert_eq!(key(0x48, true), Some(103), "seta para cima");
        assert_eq!(key(0x48, false), Some(72), "KP 8 não é a seta");
        assert_eq!(key(0x1C, true), Some(96), "Enter do teclado numérico");
        assert_eq!(key(0x37, true), Some(99), "Print Screen");
    }

    #[test]
    fn abnt2_keys_reach_their_evdev_codes() {
        assert_eq!(key(0x73, false), Some(89), "/? (KEY_RO)");
        assert_eq!(
            key(0x7E, false),
            Some(121),
            "ponto do teclado numérico (KEY_KPCOMMA)"
        );
        assert_eq!(key(0x56, false), Some(86), "\\| (KEY_102ND)");
        assert_eq!(key(0x38, true), Some(100), "AltGr");
        assert_eq!(key(0x27, false), Some(39), "Ç");
        assert_eq!(key(0x1A, false), Some(26), "´");
    }

    #[test]
    fn num_lock_in_both_forms_and_no_power_keys() {
        assert_eq!(key(0x45, false), Some(69));
        assert_eq!(key(0x45, true), Some(69));
        assert_eq!(key(0x5E, true), None, "Power");
        assert_eq!(key(0x5F, true), None, "Sleep");
        assert_eq!(key(0x63, true), None, "Wake");
        assert_eq!(key(0x00, false), None);
        assert_eq!(key(0x7F, false), None);
    }

    /// Toda tecla que o cliente EveryDesk envia chega ao compositor, e duas teclas diferentes nunca
    /// viram o mesmo código evdev.
    #[test]
    fn every_key_the_client_sends_arrives() {
        let mut seen = std::collections::HashMap::new();
        for usage in 0..=0xFFu32 {
            let Some(scancode) = client_keymap::scancode_from_usb_hid((0x07 << 16) | usage) else {
                continue;
            };
            let (code, extended) = ((scancode & 0xFF) as u8, scancode & 0xE000 == 0xE000);
            if (code, extended) == (0x5E, true) {
                continue; // Power: fica no computador de quem acessa
            }
            let evdev = key(code, extended)
                .unwrap_or_else(|| panic!("scancode {scancode:#06x} (HID {usage:#04x}) sem evdev"));
            if let Some(previous) = seen.insert(evdev, scancode) {
                assert_eq!(
                    previous, scancode,
                    "evdev {evdev} para {previous:#06x} e {scancode:#06x}"
                );
            }
        }
        assert!(
            seen.len() > 100,
            "tabela do cliente encolheu: {}",
            seen.len()
        );
    }

    #[test]
    fn unicode_becomes_keysym() {
        assert_eq!(keysym_from_unicode(u16::from(b'a')), Some(0x61));
        assert_eq!(keysym_from_unicode(0x00E7), Some(0xE7), "ç no Latin-1");
        assert_eq!(keysym_from_unicode(0x20AC), Some(0x0100_20AC), "€");
        assert_eq!(keysym_from_unicode(0x0D), None, "controle");
        assert_eq!(
            keysym_from_unicode(0xD83D),
            None,
            "metade de par substituto"
        );
    }

    #[test]
    fn keyboard_events_keep_press_and_release() {
        let mut t = Translator::default();
        assert_eq!(
            t.keyboard(KeyboardEvent::Pressed {
                code: 0x73,
                extended: false
            }),
            Some(Action::Key {
                code: 89,
                pressed: true
            })
        );
        assert_eq!(
            t.keyboard(KeyboardEvent::Released {
                code: 0x38,
                extended: true
            }),
            Some(Action::Key {
                code: 100,
                pressed: false
            })
        );
        assert_eq!(
            t.keyboard(KeyboardEvent::UnicodeReleased(0x20AC)),
            Some(Action::Keysym {
                keysym: 0x0100_20AC,
                pressed: false
            })
        );
    }

    #[test]
    fn wheel_accumulates_fractions_and_flips_vertical() {
        let mut t = Translator::default();
        assert_eq!(
            t.mouse(MouseEvent::VerticalScroll { value: 120 }),
            Some(Action::Scroll {
                horizontal: false,
                steps: -1
            }),
            "para a frente rola para cima"
        );
        assert_eq!(t.mouse(MouseEvent::VerticalScroll { value: -60 }), None);
        assert_eq!(
            t.mouse(MouseEvent::VerticalScroll { value: -60 }),
            Some(Action::Scroll {
                horizontal: false,
                steps: 1
            })
        );
        assert_eq!(
            t.mouse(MouseEvent::Scroll { x: 240, y: 0 }),
            Some(Action::Scroll {
                horizontal: true,
                steps: 2
            })
        );
    }

    #[test]
    fn held_input_is_released_once() {
        let mut held = Held::default();
        let ctrl = |pressed| Action::Key { code: 29, pressed };
        held.track(ctrl(true));
        held.track(ctrl(true)); // repetição do teclado
        held.track(Action::Button {
            button: BTN_LEFT,
            pressed: true,
        });
        held.track(Action::Key {
            code: 30,
            pressed: true,
        });
        held.track(Action::Key {
            code: 30,
            pressed: false,
        });
        held.track(Action::MoveTo { x: 1.0, y: 1.0 });
        assert_eq!(
            held.releases(),
            vec![
                ctrl(false),
                Action::Button {
                    button: BTN_LEFT,
                    pressed: false
                }
            ]
        );
    }

    #[test]
    fn buttons_and_moves() {
        let mut t = Translator::default();
        assert_eq!(
            t.mouse(MouseEvent::Move { x: 10, y: 20 }),
            Some(Action::MoveTo { x: 10.0, y: 20.0 })
        );
        assert_eq!(
            t.mouse(MouseEvent::RightPressed),
            Some(Action::Button {
                button: BTN_RIGHT,
                pressed: true
            })
        );
        assert_eq!(
            t.mouse(MouseEvent::Button4Released),
            Some(Action::Button {
                button: BTN_SIDE,
                pressed: false
            })
        );
    }
}
