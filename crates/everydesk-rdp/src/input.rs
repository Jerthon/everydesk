use std::fmt;

use serde::Serialize;

/// Scancode PS/2 set 1; independente de layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scancode {
    pub code: u8,
    pub extended: bool,
}

impl Scancode {
    pub const LEFT_CTRL: Scancode = Scancode::new(0x1D, false);
    pub const LEFT_ALT: Scancode = Scancode::new(0x38, false);
    pub const DELETE: Scancode = Scancode::new(0x53, true);

    pub const fn new(code: u8, extended: bool) -> Self {
        Self { code, extended }
    }

    /// Forma `0xE0xx` das tabelas de scancode estendido.
    pub const fn from_u16(value: u16) -> Self {
        Self {
            code: (value & 0x00FF) as u8,
            extended: value & 0xFF00 == 0xE000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
    X1,
    X2,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InputEvent {
    Key {
        scancode: Scancode,
        pressed: bool,
    },
    /// Para IME e teclados virtuais (`TS_UNICODE_KEYBOARD_EVENT`).
    Unicode {
        ch: char,
        pressed: bool,
    },
    MouseMove {
        x: u16,
        y: u16,
    },
    MouseButton {
        button: MouseButton,
        pressed: bool,
    },
    Wheel {
        vertical: bool,
        delta: i16,
    },
    /// Solta tudo que estiver pressionado; usado ao perder o foco para não deixar teclas presas no host.
    ReleaseAll,
}

impl InputEvent {
    /// Sequência da barra de teclas especiais; o host trata como SAS quando aplicável.
    pub fn ctrl_alt_del() -> [InputEvent; 6] {
        let key = |scancode, pressed| InputEvent::Key { scancode, pressed };
        [
            key(Scancode::LEFT_CTRL, true),
            key(Scancode::LEFT_ALT, true),
            key(Scancode::DELETE, true),
            key(Scancode::DELETE, false),
            key(Scancode::LEFT_ALT, false),
            key(Scancode::LEFT_CTRL, false),
        ]
    }
}

impl fmt::Debug for InputEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Teclas nunca vão para logs: só o tipo do evento aparece.
        match self {
            Self::Key { pressed, .. } => write!(f, "Key(<redigida>, pressed={pressed})"),
            Self::Unicode { pressed, .. } => write!(f, "Unicode(<redigido>, pressed={pressed})"),
            Self::MouseMove { x, y } => write!(f, "MouseMove({x}, {y})"),
            Self::MouseButton { button, pressed } => {
                write!(f, "MouseButton({button:?}, pressed={pressed})")
            }
            Self::Wheel { vertical, delta } => write!(f, "Wheel(vertical={vertical}, {delta})"),
            Self::ReleaseAll => f.write_str("ReleaseAll"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Monitor {
    pub left: i32,
    pub top: i32,
    pub width: u32,
    pub height: u32,
    pub scale_percent: u16,
    pub primary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorLayout {
    pub monitors: Vec<Monitor>,
}

impl MonitorLayout {
    pub fn single(width: u32, height: u32, scale_percent: u16) -> Self {
        Self {
            monitors: vec![Monitor {
                left: 0,
                top: 0,
                width,
                height,
                scale_percent,
                primary: true,
            }],
        }
    }

    pub fn primary(&self) -> Option<&Monitor> {
        self.monitors
            .iter()
            .find(|m| m.primary)
            .or_else(|| self.monitors.first())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_scancode_from_table_form() {
        assert_eq!(Scancode::from_u16(0xE053), Scancode::DELETE);
        assert_eq!(Scancode::from_u16(0x001E), Scancode::new(0x1E, false));
    }

    #[test]
    fn debug_never_reveals_keys() {
        let text = format!(
            "{:?} {:?}",
            InputEvent::Unicode {
                ch: 'q',
                pressed: true
            },
            InputEvent::Key {
                scancode: Scancode::new(0x1E, false),
                pressed: true
            }
        );
        assert!(!text.contains('q'));
        assert!(!text.contains("30"));
        assert!(!text.contains("1E") && !text.contains("1e"));
    }

    #[test]
    fn ctrl_alt_del_releases_in_reverse_order() {
        let seq = InputEvent::ctrl_alt_del();
        assert_eq!(
            seq[0],
            InputEvent::Key {
                scancode: Scancode::LEFT_CTRL,
                pressed: true
            }
        );
        assert_eq!(
            seq[5],
            InputEvent::Key {
                scancode: Scancode::LEFT_CTRL,
                pressed: false
            }
        );
    }
}
