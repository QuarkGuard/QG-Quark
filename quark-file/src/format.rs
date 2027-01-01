//! On-disk container format used by the QG-Quark CLI.
//! The salt and nonce are public header fields. The complete header is
//! authenticated as associated data by the AEAD wrapper.

use thiserror::Error;

/// File-format magic bytes.
pub const MAGIC: &[u8; 4] = b"QGQF";
/// Current file-format version.
pub const VERSION: u8 = 0x01;
/// Argon2id salt size in bytes.
pub const SALT_LEN: usize = 16;
/// AEAD nonce size in bytes.
pub const NONCE_LEN: usize = 24;
/// Total header size in bytes.
pub const HEADER_LEN: usize = 4 + 1 + SALT_LEN + NONCE_LEN;
const MAC_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("file too short to contain a valid header")]
    TooShort,
    #[error("invalid magic bytes — this is not a QG-Quark encrypted file")]
    InvalidMagic,
    #[error("unsupported format version: {0}")]
    UnsupportedVersion(u8),
    #[error("file body ({0} bytes) is shorter than the minimum possible ciphertext+MAC tag ({MAC_LEN} bytes) — file is truncated or corrupted")]
    BodyTooShort(usize),
}

pub struct ParsedHeader<'a> {
    pub salt: &'a [u8],
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext_and_tag: &'a [u8],
    pub header_bytes: &'a [u8],
}

/// Encodes the header and encrypted payload into one file buffer.
pub fn build_file(salt: &[u8; SALT_LEN], nonce: &[u8; NONCE_LEN], ciphertext_and_tag: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext_and_tag.len());
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce);
    out.extend_from_slice(ciphertext_and_tag);
    out
}

/// Parses and validates the public container structure.
pub fn parse_file(data: &[u8]) -> Result<ParsedHeader<'_>, FormatError> {
    if data.len() < HEADER_LEN {
        return Err(FormatError::TooShort);
    }
    if &data[0..4] != MAGIC {
        return Err(FormatError::InvalidMagic);
    }
    let version = data[4];
    if version != VERSION {
        return Err(FormatError::UnsupportedVersion(version));
    }

    let salt = &data[5..5 + SALT_LEN];
    let nonce_start = 5 + SALT_LEN;
    let nonce_end = nonce_start + NONCE_LEN;
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&data[nonce_start..nonce_end]);

    let ciphertext_and_tag = &data[nonce_end..];
    if ciphertext_and_tag.len() < MAC_LEN {
        return Err(FormatError::BodyTooShort(ciphertext_and_tag.len()));
    }
    let header_bytes = &data[0..nonce_end];

    Ok(ParsedHeader {
        salt,
        nonce,
        ciphertext_and_tag,
        header_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_and_parse_roundtrip() {
        let salt = [0x11u8; SALT_LEN];
        let nonce = [0x22u8; NONCE_LEN];
        let body = b"fake ciphertext and tag bytes here";

        let file_bytes = build_file(&salt, &nonce, body);
        let parsed = parse_file(&file_bytes).unwrap();

        assert_eq!(parsed.salt, &salt);
        assert_eq!(parsed.nonce, nonce);
        assert_eq!(parsed.ciphertext_and_tag, body);
        assert_eq!(parsed.header_bytes.len(), HEADER_LEN);
        assert_eq!(&parsed.header_bytes[0..4], MAGIC);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut file_bytes = build_file(&[0u8; SALT_LEN], &[0u8; NONCE_LEN], b"x");
        file_bytes[0] = b'X';
        assert!(matches!(parse_file(&file_bytes), Err(FormatError::InvalidMagic)));
    }

    #[test]
    fn rejects_too_short() {
        assert!(matches!(parse_file(b"short"), Err(FormatError::TooShort)));
    }

    #[test]
    fn rejects_body_shorter_than_mac_len() {
        let file_bytes = build_file(&[0u8; SALT_LEN], &[0u8; NONCE_LEN], b"short_body");
        let result = parse_file(&file_bytes);
        assert!(matches!(result, Err(FormatError::BodyTooShort(_))));
    }

    #[test]
    fn accepts_body_exactly_mac_len() {
        let body = [0u8; MAC_LEN];
        let file_bytes = build_file(&[0u8; SALT_LEN], &[0u8; NONCE_LEN], &body);
        assert!(parse_file(&file_bytes).is_ok());
    }

    #[test]
    fn rejects_unsupported_version() {
        let mut file_bytes = build_file(&[0u8; SALT_LEN], &[0u8; NONCE_LEN], &[0u8; MAC_LEN]);
        file_bytes[4] = 0xFF;
        assert!(matches!(parse_file(&file_bytes), Err(FormatError::UnsupportedVersion(0xFF))));
    }

    #[test]
    fn header_bytes_change_when_salt_or_nonce_changes() {
        let file_a = build_file(&[0x01u8; SALT_LEN], &[0x02u8; NONCE_LEN], &[0u8; MAC_LEN]);
        let file_b = build_file(&[0x03u8; SALT_LEN], &[0x02u8; NONCE_LEN], &[0u8; MAC_LEN]);
        let parsed_a = parse_file(&file_a).unwrap();
        let parsed_b = parse_file(&file_b).unwrap();
        assert_ne!(parsed_a.header_bytes, parsed_b.header_bytes);
    }
}
