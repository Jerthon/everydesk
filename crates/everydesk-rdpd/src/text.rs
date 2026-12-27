//! Texto da área de transferência entre o formato do cliente (CF_UNICODETEXT, com CRLF) e o da sessão
//! (UTF-8, com LF).

/// CF_UNICODETEXT: UTF-16LE até o primeiro NUL; unidade inválida vira U+FFFD.
pub fn decode_utf16(data: &[u8]) -> String {
    let units = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|bytes| u16::from_le_bytes(*bytes))
        .take_while(|&unit| unit != 0);
    char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Quebras de linha do Windows para as da sessão.
pub fn lf(text: &str) -> String {
    text.replace("\r\n", "\n")
}

/// Quebras da sessão para as do Windows, sem dobrar as que já eram CRLF.
pub fn crlf(text: &str) -> String {
    lf(text).replace('\n', "\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn text_conversions() {
        // Para no NUL, ignora o byte que sobra e troca o substituto sem par (0xD800).
        let data = [
            utf16("ação"),
            vec![0x00, 0xD8],
            utf16("!\0depois"),
            vec![b'x'],
        ]
        .concat();
        assert_eq!(decode_utf16(&data), "ação\u{FFFD}!");
        assert_eq!(lf("a\r\nb\nc\r"), "a\nb\nc\r");
        assert_eq!(crlf("a\nb\r\nc"), "a\r\nb\r\nc");
    }
}
