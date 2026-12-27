//! Tradução pura de [`InputEvent`] para as chamadas de input do FreeRDP (MS-RDPBCGR 2.2.8.1.1.3),
//! com o estado necessário para soltar o que ficou pressionado.

use std::collections::HashSet;

use freerdp_sys as sys;

use crate::{InputEvent, MouseButton, Scancode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RawInput {
    Key { down: bool, code: u32 },
    Unicode { flags: u16, code: u16 },
    Mouse { flags: u16, x: u16, y: u16 },
    ExtendedMouse { flags: u16, x: u16, y: u16 },
}

#[derive(Debug, Default)]
pub(super) struct InputState {
    keys: HashSet<(u8, bool)>,
    buttons: HashSet<MouseButtonKey>,
    x: u16,
    y: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum MouseButtonKey {
    Left,
    Middle,
    Right,
    X1,
    X2,
}

impl From<MouseButton> for MouseButtonKey {
    fn from(button: MouseButton) -> Self {
        match button {
            MouseButton::Left => Self::Left,
            MouseButton::Middle => Self::Middle,
            MouseButton::Right => Self::Right,
            MouseButton::X1 => Self::X1,
            MouseButton::X2 => Self::X2,
        }
    }
}

/// Formato `RDP_SCANCODE` do FreeRDP: código no byte baixo, bit 0x100 para teclas estendidas.
const fn rdp_scancode(scancode: Scancode) -> u32 {
    scancode.code as u32 | if scancode.extended { 0x100 } else { 0 }
}

const fn flags16(value: u32) -> u16 {
    (value & 0xFFFF) as u16
}

pub(super) fn translate(event: InputEvent, state: &mut InputState) -> Vec<RawInput> {
    match event {
        InputEvent::Key { scancode, pressed } => {
            let key = (scancode.code, scancode.extended);
            if pressed {
                state.keys.insert(key);
            } else {
                state.keys.remove(&key);
            }
            vec![RawInput::Key {
                down: pressed,
                code: rdp_scancode(scancode),
            }]
        }
        InputEvent::Unicode { ch, pressed } => {
            let flags = if pressed {
                0
            } else {
                flags16(sys::KBD_FLAGS_RELEASE)
            };
            let mut units = [0u16; 2];
            ch.encode_utf16(&mut units)
                .iter()
                .map(|code| RawInput::Unicode { flags, code: *code })
                .collect()
        }
        InputEvent::MouseMove { x, y } => {
            state.x = x;
            state.y = y;
            vec![RawInput::Mouse {
                flags: flags16(sys::PTR_FLAGS_MOVE),
                x,
                y,
            }]
        }
        InputEvent::MouseButton { button, pressed } => {
            let key = MouseButtonKey::from(button);
            if pressed {
                state.buttons.insert(key);
            } else {
                state.buttons.remove(&key);
            }
            vec![button_event(key, pressed, state.x, state.y)]
        }
        InputEvent::Wheel { vertical, delta } => wheel(vertical, delta, state.x, state.y),
        InputEvent::ReleaseAll => {
            let mut out: Vec<RawInput> = state
                .keys
                .drain()
                .map(|(code, extended)| RawInput::Key {
                    down: false,
                    code: rdp_scancode(Scancode::new(code, extended)),
                })
                .collect();
            let (x, y) = (state.x, state.y);
            out.extend(state.buttons.drain().map(|b| button_event(b, false, x, y)));
            out
        }
    }
}

fn button_event(button: MouseButtonKey, pressed: bool, x: u16, y: u16) -> RawInput {
    match button {
        MouseButtonKey::X1 | MouseButtonKey::X2 => {
            let which = if button == MouseButtonKey::X1 {
                sys::PTR_XFLAGS_BUTTON1
            } else {
                sys::PTR_XFLAGS_BUTTON2
            };
            let down = if pressed { sys::PTR_XFLAGS_DOWN } else { 0 };
            RawInput::ExtendedMouse {
                flags: flags16(which | down),
                x,
                y,
            }
        }
        _ => {
            // MS-RDPBCGR: BUTTON1 é o esquerdo, BUTTON2 o direito e BUTTON3 o do meio.
            let which = match button {
                MouseButtonKey::Left => sys::PTR_FLAGS_BUTTON1,
                MouseButtonKey::Right => sys::PTR_FLAGS_BUTTON2,
                _ => sys::PTR_FLAGS_BUTTON3,
            };
            let down = if pressed { sys::PTR_FLAGS_DOWN } else { 0 };
            RawInput::Mouse {
                flags: flags16(which | down),
                x,
                y,
            }
        }
    }
}

/// O campo de rotação tem 9 bits com sinal (bit 8 = negativo); deltas maiores viram vários
/// eventos para não truncar o movimento.
fn wheel(vertical: bool, delta: i16, x: u16, y: u16) -> Vec<RawInput> {
    let base = if vertical {
        sys::PTR_FLAGS_WHEEL
    } else {
        sys::PTR_FLAGS_HWHEEL
    };
    let mut remaining = i32::from(delta);
    let mut out = Vec::new();
    while remaining != 0 {
        let step = remaining.clamp(-255, 255);
        remaining -= step;
        let rotation = if step < 0 {
            sys::PTR_FLAGS_WHEEL_NEGATIVE | (u32::try_from(256 + step).unwrap_or(0) & 0xFF)
        } else {
            u32::try_from(step).unwrap_or(0) & 0xFF
        };
        out.push(RawInput::Mouse {
            flags: flags16(base | rotation),
            x,
            y,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_keys_set_the_rdp_bit() {
        let mut state = InputState::default();
        let out = translate(
            InputEvent::Key {
                scancode: Scancode::DELETE,
                pressed: true,
            },
            &mut state,
        );
        assert_eq!(
            out,
            vec![RawInput::Key {
                down: true,
                code: 0x153
            }]
        );
    }

    #[test]
    fn unicode_outside_bmp_uses_surrogates_and_release_flag() {
        let mut state = InputState::default();
        let out = translate(
            InputEvent::Unicode {
                ch: '😀',
                pressed: false,
            },
            &mut state,
        );
        assert_eq!(out.len(), 2);
        for raw in out {
            let RawInput::Unicode { flags, .. } = raw else {
                panic!("esperado unicode");
            };
            assert_eq!(u32::from(flags), sys::KBD_FLAGS_RELEASE);
        }
    }

    #[test]
    fn buttons_follow_protocol_mapping_at_last_position() {
        let mut state = InputState::default();
        translate(InputEvent::MouseMove { x: 40, y: 50 }, &mut state);
        let right = translate(
            InputEvent::MouseButton {
                button: MouseButton::Right,
                pressed: true,
            },
            &mut state,
        );
        assert_eq!(
            right,
            vec![RawInput::Mouse {
                flags: flags16(sys::PTR_FLAGS_BUTTON2 | sys::PTR_FLAGS_DOWN),
                x: 40,
                y: 50
            }]
        );
        let x2 = translate(
            InputEvent::MouseButton {
                button: MouseButton::X2,
                pressed: true,
            },
            &mut state,
        );
        assert!(matches!(x2[0], RawInput::ExtendedMouse { .. }));
    }

    #[test]
    fn wheel_encodes_sign_and_splits_large_deltas() {
        let neg = wheel(true, -120, 0, 0);
        assert_eq!(
            neg,
            vec![RawInput::Mouse {
                flags: flags16(sys::PTR_FLAGS_WHEEL | sys::PTR_FLAGS_WHEEL_NEGATIVE | 0x88),
                x: 0,
                y: 0
            }]
        );
        assert_eq!(wheel(true, 600, 0, 0).len(), 3);
        let horizontal = wheel(false, 120, 0, 0);
        let RawInput::Mouse { flags, .. } = horizontal[0] else {
            panic!("esperado mouse");
        };
        assert_ne!(u32::from(flags) & sys::PTR_FLAGS_HWHEEL, 0);
    }

    #[test]
    fn release_all_lets_go_of_everything_once() {
        let mut state = InputState::default();
        translate(
            InputEvent::Key {
                scancode: Scancode::LEFT_CTRL,
                pressed: true,
            },
            &mut state,
        );
        translate(
            InputEvent::MouseButton {
                button: MouseButton::Left,
                pressed: true,
            },
            &mut state,
        );
        let released = translate(InputEvent::ReleaseAll, &mut state);
        assert_eq!(released.len(), 2);
        assert!(translate(InputEvent::ReleaseAll, &mut state).is_empty());
    }
}
