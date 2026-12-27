//! Tecla física (uso USB HID, como o Flutter entrega em `PhysicalKeyboardKey.usbHidUsage`) para
//! scancode PS/2 set 1. A tradução fica no Rust para todas as plataformas da UI usarem
//! a mesma tabela, que é a da especificação de scancodes da Microsoft.

const KEYBOARD_PAGE: u32 = 0x07;

/// Scancode no formato aceito por `send_key` (`0xE0xx` para estendidos); `None` quando a tecla
/// não tem equivalente no set 1 (Pause usa o prefixo E1, teclas de mídia são de outra página).
pub fn scancode_from_usb_hid(usage: u32) -> Option<u16> {
    if usage >> 16 != KEYBOARD_PAGE {
        return None;
    }
    let code = match usage & 0xFFFF {
        0x04 => 0x1E, // A
        0x05 => 0x30,
        0x06 => 0x2E,
        0x07 => 0x20,
        0x08 => 0x12,
        0x09 => 0x21,
        0x0A => 0x22,
        0x0B => 0x23,
        0x0C => 0x17,
        0x0D => 0x24,
        0x0E => 0x25,
        0x0F => 0x26,
        0x10 => 0x32,
        0x11 => 0x31,
        0x12 => 0x18,
        0x13 => 0x19,
        0x14 => 0x10,
        0x15 => 0x13,
        0x16 => 0x1F,
        0x17 => 0x14,
        0x18 => 0x16,
        0x19 => 0x2F,
        0x1A => 0x11,
        0x1B => 0x2D,
        0x1C => 0x15,
        0x1D => 0x2C, // Z
        0x1E => 0x02, // 1
        0x1F => 0x03,
        0x20 => 0x04,
        0x21 => 0x05,
        0x22 => 0x06,
        0x23 => 0x07,
        0x24 => 0x08,
        0x25 => 0x09,
        0x26 => 0x0A,
        0x27 => 0x0B,        // 0
        0x28 => 0x1C,        // Enter
        0x29 => 0x01,        // Esc
        0x2A => 0x0E,        // Backspace
        0x2B => 0x0F,        // Tab
        0x2C => 0x39,        // Espaço
        0x2D => 0x0C,        // -
        0x2E => 0x0D,        // =
        0x2F => 0x1A,        // [ (´ no ABNT2)
        0x30 => 0x1B,        // ]
        0x31 | 0x32 => 0x2B, // \ e "#" europeu ocupam a mesma posição
        0x33 => 0x27,        // ; (Ç no ABNT2)
        0x34 => 0x28,        // '
        0x35 => 0x29,        // `
        0x36 => 0x33,        // ,
        0x37 => 0x34,        // .
        0x38 => 0x35,        // /
        0x39 => 0x3A,        // Caps Lock
        0x3A => 0x3B,        // F1
        0x3B => 0x3C,
        0x3C => 0x3D,
        0x3D => 0x3E,
        0x3E => 0x3F,
        0x3F => 0x40,
        0x40 => 0x41,
        0x41 => 0x42,
        0x42 => 0x43,
        0x43 => 0x44,   // F10
        0x44 => 0x57,   // F11
        0x45 => 0x58,   // F12
        0x46 => 0xE037, // Print Screen
        0x47 => 0x46,   // Scroll Lock
        0x49 => 0xE052, // Insert
        0x4A => 0xE047, // Home
        0x4B => 0xE049, // Page Up
        0x4C => 0xE053, // Delete
        0x4D => 0xE04F, // End
        0x4E => 0xE051, // Page Down
        0x4F => 0xE04D, // →
        0x50 => 0xE04B, // ←
        0x51 => 0xE050, // ↓
        0x52 => 0xE048, // ↑
        0x53 => 0x45,   // Num Lock
        0x54 => 0xE035, // KP /
        0x55 => 0x37,   // KP *
        0x56 => 0x4A,   // KP -
        0x57 => 0x4E,   // KP +
        0x58 => 0xE01C, // KP Enter
        0x59 => 0x4F,   // KP 1
        0x5A => 0x50,
        0x5B => 0x51,
        0x5C => 0x4B,
        0x5D => 0x4C,
        0x5E => 0x4D,
        0x5F => 0x47,
        0x60 => 0x48,
        0x61 => 0x49,   // KP 9
        0x62 => 0x52,   // KP 0
        0x63 => 0x53,   // KP .
        0x64 => 0x56,   // tecla 102 (\| do ISO)
        0x65 => 0xE05D, // Menu/Aplicação
        0x66 => 0xE05E, // Power
        0x67 => 0x59,   // KP =
        0x68 => 0x64,   // F13
        0x69 => 0x65,
        0x6A => 0x66,
        0x6B => 0x67,
        0x6C => 0x68,
        0x6D => 0x69,
        0x6E => 0x6A,
        0x6F => 0x6B,
        0x70 => 0x6C,
        0x71 => 0x6D,
        0x72 => 0x6E,
        0x73 => 0x76, // F24
        // ABNT2: o ponto do teclado numérico é KP vírgula, e "/?" ao lado do Shift é International1.
        0x85 => 0x7E,
        0x87 => 0x73,
        0x88 => 0x70,
        0x89 => 0x7D,
        0x8A => 0x79,
        0x8B => 0x7B,
        0xE0 => 0x1D,   // Ctrl esquerdo
        0xE1 => 0x2A,   // Shift esquerdo
        0xE2 => 0x38,   // Alt esquerdo
        0xE3 => 0xE05B, // Super/Win esquerdo
        0xE4 => 0xE01D, // Ctrl direito
        0xE5 => 0x36,   // Shift direito
        0xE6 => 0xE038, // AltGr
        0xE7 => 0xE05C, // Super/Win direito
        _ => return None,
    };
    Some(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn key(id: u32) -> u32 {
        (KEYBOARD_PAGE << 16) | id
    }

    #[test]
    fn letters_digits_and_modifiers() {
        assert_eq!(scancode_from_usb_hid(key(0x04)), Some(0x1E));
        assert_eq!(scancode_from_usb_hid(key(0x27)), Some(0x0B));
        assert_eq!(scancode_from_usb_hid(key(0xE3)), Some(0xE05B));
        assert_eq!(scancode_from_usb_hid(key(0xE6)), Some(0xE038));
    }

    #[test]
    fn abnt2_keys_are_mapped() {
        assert_eq!(scancode_from_usb_hid(key(0x87)), Some(0x73));
        assert_eq!(scancode_from_usb_hid(key(0x85)), Some(0x7E));
        assert_eq!(scancode_from_usb_hid(key(0x33)), Some(0x27));
    }

    #[test]
    fn unmapped_and_other_pages_are_rejected() {
        assert_eq!(
            scancode_from_usb_hid(key(0x48)),
            None,
            "Pause usa prefixo E1"
        );
        assert_eq!(
            scancode_from_usb_hid(0x000C_00E9),
            None,
            "página de consumo"
        );
        assert_eq!(scancode_from_usb_hid(key(0xFFFF)), None);
    }

    #[test]
    fn no_two_keys_collide_except_the_documented_pair() {
        let mut seen = std::collections::HashMap::new();
        for id in 0..=0xFFu32 {
            if let Some(code) = scancode_from_usb_hid(key(id))
                && let Some(previous) = seen.insert(code, id)
            {
                assert_eq!((previous, id), (0x31, 0x32), "colisão em {code:#x}");
            }
        }
    }
}
