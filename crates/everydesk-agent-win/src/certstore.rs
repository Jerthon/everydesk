//! Formato serializado dos repositórios de certificados do Windows no registro
//! (`HKLM\SOFTWARE\Microsoft\SystemCertificates\<repositório>\Certificates\<SHA-1>`, valor `Blob`).

use std::fmt::Write as _;

use sha2::{Digest, Sha256};

/// `CERT_CERT_PROP_ID`: propriedade que carrega o certificado codificado em DER.
const CERT_CERT_PROP_ID: u32 = 32;
/// Cabeçalho de cada propriedade: id (u32), reservado (u32) e tamanho (u32), little-endian.
const HEADER_LEN: usize = 12;

pub fn der_from_blob(blob: &[u8]) -> Option<&[u8]> {
    let mut rest = blob;
    while rest.len() >= HEADER_LEN {
        let prop_id = read_u32(rest, 0)?;
        let len = usize::try_from(read_u32(rest, 8)?).ok()?;
        let end = HEADER_LEN.checked_add(len)?;
        let body = rest.get(HEADER_LEN..end)?;
        if prop_id == CERT_CERT_PROP_ID {
            return Some(body);
        }
        rest = rest.get(end..)?;
    }
    None
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(raw.try_into().ok()?))
}

pub fn sha256_hex(der: &[u8]) -> String {
    hex_lower(&Sha256::digest(der))
}

pub fn hex_lower(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Formato `AB:CD:…`, o mais usado para conferência visual fora de banda.
pub fn colon_hex(hex: &str) -> String {
    let upper = hex.to_ascii_uppercase();
    let mut out = String::with_capacity(upper.len() + upper.len() / 2);
    for (index, ch) in upper.chars().enumerate() {
        if index > 0 && index % 2 == 0 {
            out.push(':');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prop(id: u32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn finds_certificate_after_other_properties() {
        let der = [0x30, 0x82, 0x01, 0x0a, 0xde, 0xad];
        let mut blob = prop(3, &[0xaa; 20]);
        blob.extend(prop(11, "nome amigável".as_bytes()));
        blob.extend(prop(CERT_CERT_PROP_ID, &der));
        assert_eq!(der_from_blob(&blob), Some(&der[..]));
    }

    #[test]
    fn rejects_blob_without_certificate() {
        let blob = prop(3, &[0xaa; 20]);
        assert_eq!(der_from_blob(&blob), None);
        assert_eq!(der_from_blob(&[]), None);
    }

    #[test]
    fn rejects_truncated_or_oversized_length() {
        let mut blob = prop(CERT_CERT_PROP_ID, &[0x30, 0x01, 0x00]);
        blob.truncate(blob.len() - 1);
        assert_eq!(der_from_blob(&blob), None);

        let mut huge = Vec::new();
        huge.extend_from_slice(&CERT_CERT_PROP_ID.to_le_bytes());
        huge.extend_from_slice(&1u32.to_le_bytes());
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(der_from_blob(&huge), None);
    }

    #[test]
    fn hashes_and_formats_fingerprints() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(hex_lower(&[0x00, 0xab, 0x0f]), "00ab0f");
        assert_eq!(colon_hex("00ab0f"), "00:AB:0F");
        assert_eq!(colon_hex(""), "");
    }
}
