//! Experimental authenticated-encryption wrapper for QG-Quark.
//! It combines the custom block transformation in a CTR-like keystream mode
//! with a keyed BLAKE3 authentication tag. This construction is not a
//! standardized or audited AEAD and must not protect real data.

pub mod nonce;

use nonce::NONCE_LEN;
use qg_quark_core::{QuarkKey, BLOCK_SIZE_BYTES};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub use nonce::generate_nonce;

const MAC_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum QuarkAeadError {
    #[error("authentication failed: ciphertext or associated data was modified, or wrong key")]
    AuthenticationFailed,
    #[error("ciphertext too short to contain a valid MAC tag")]
    CiphertextTooShort,
    #[error(
        "keystream counter exhausted (2^64 blocks encrypted with one nonce) — \
         this would require encrypting over 2^64 * 32 bytes with a single nonce; \
         generate a new nonce instead of continuing"
    )]
    CounterExhausted,
}

/// Experimental authenticated-encryption wrapper. Not for production use.
pub struct QuarkAead {
    enc_key: QuarkKey,
    mac_key: Zeroizing<[u8; 32]>,
}

impl QuarkAead {
    /// Derives independent encryption and authentication subkeys.
    pub fn new(mut master_key: [u8; 32]) -> Self {
        let mut enc_key_bytes: [u8; 32] = blake3::derive_key("qg-quark-aead:encryption-key-v1", &master_key);
        let mut mac_key_bytes: [u8; 32] = blake3::derive_key("qg-quark-aead:mac-key-v1", &master_key);

        master_key.zeroize();

        let enc_key = QuarkKey::new(enc_key_bytes);
        enc_key_bytes.zeroize();
        let mac_key = Zeroizing::new(mac_key_bytes);
        mac_key_bytes.zeroize();

        Self { enc_key, mac_key }
    }

    /// Encrypts a message and generates a fresh nonce using `OsRng`.
    pub fn encrypt(
        &self,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<([u8; NONCE_LEN], Vec<u8>), QuarkAeadError> {
        let nonce = generate_nonce();
        let ciphertext_and_tag = self.encrypt_with_nonce(&nonce, plaintext, associated_data)?;
        Ok((nonce, ciphertext_and_tag))
    }

    /// Authenticates and decrypts a message using its stored nonce.
    pub fn decrypt(
        &self,
        nonce: &[u8; NONCE_LEN],
        ciphertext_and_tag: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, QuarkAeadError> {
        self.decrypt_with_nonce(nonce, ciphertext_and_tag, associated_data)
    }

    /// Encrypts with a caller-supplied nonce. The caller must never reuse a
    /// nonce with the same key. Returns ciphertext followed by the tag.
    pub fn encrypt_with_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, QuarkAeadError> {
        let ciphertext = self.apply_keystream(nonce, plaintext)?;

        let mut mac = blake3::Hasher::new_keyed(&self.mac_key);
        mac.update(nonce);
        mac.update(&(associated_data.len() as u64).to_le_bytes());
        mac.update(associated_data);
        mac.update(&ciphertext);
        let tag = mac.finalize();

        let mut out = Vec::with_capacity(ciphertext.len() + MAC_LEN);
        out.extend_from_slice(&ciphertext);
        out.extend_from_slice(tag.as_bytes());
        Ok(out)
    }

    /// Verifies the tag before decrypting a caller-supplied nonce message.
    pub fn decrypt_with_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        ciphertext_and_tag: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, QuarkAeadError> {
        if ciphertext_and_tag.len() < MAC_LEN {
            return Err(QuarkAeadError::CiphertextTooShort);
        }
        let split_at = ciphertext_and_tag.len() - MAC_LEN;
        let ciphertext = &ciphertext_and_tag[..split_at];
        let received_tag = &ciphertext_and_tag[split_at..];

        let mut mac_input = Vec::with_capacity(NONCE_LEN + associated_data.len() + ciphertext.len() + 8);
        mac_input.extend_from_slice(nonce);
        mac_input.extend_from_slice(&(associated_data.len() as u64).to_le_bytes());
        mac_input.extend_from_slice(associated_data);
        mac_input.extend_from_slice(ciphertext);

        let expected_tag = blake3::keyed_hash(&self.mac_key, &mac_input);

        if expected_tag.as_bytes().ct_eq(received_tag).unwrap_u8() != 1 {
            return Err(QuarkAeadError::AuthenticationFailed);
        }

        self.apply_keystream(nonce, ciphertext)
    }

    fn apply_keystream(&self, nonce: &[u8; NONCE_LEN], data: &[u8]) -> Result<Vec<u8>, QuarkAeadError> {
        let mut out = Vec::with_capacity(data.len());
        let mut counter: u64 = 0;

        let chunks = data.chunks(BLOCK_SIZE_BYTES);
        let chunk_count = chunks.len();
        for (index, chunk) in chunks.enumerate() {
            let mut counter_block = [0u8; BLOCK_SIZE_BYTES];
            counter_block[..NONCE_LEN].copy_from_slice(nonce);
            counter_block[NONCE_LEN..].copy_from_slice(&counter.to_le_bytes());

            let mut keystream = self.enc_key.encrypt_block(&counter_block);

            for (byte, key_byte) in chunk.iter().zip(keystream.iter()) {
                out.push(*byte ^ *key_byte);
            }
            keystream.zeroize();
            counter_block.zeroize();

            if index + 1 < chunk_count {
                match counter.checked_add(1) {
                    Some(next) => counter = next,
                    None => {
                        out.zeroize();
                        return Err(QuarkAeadError::CounterExhausted);
                    }
                }
            }
        }

        Ok(out)
    }
}


pub type SensitiveBytes = Zeroizing<Vec<u8>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn high_level_encrypt_decrypt_roundtrip() {
        let aead = QuarkAead::new([0x42; 32]);
        let plaintext = b"QG-Quark experimental cipher - roundtrip test message.";

        let (nonce, ciphertext) = aead.encrypt(plaintext, b"").unwrap();
        let decrypted = aead.decrypt(&nonce, &ciphertext, b"").unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn low_level_encrypt_decrypt_roundtrip_matches_high_level() {
        let aead = QuarkAead::new([0x77; 32]);
        let nonce = generate_nonce();
        let plaintext = b"low level api test message spanning more than one block of data";

        let ciphertext_and_tag = aead.encrypt_with_nonce(&nonce, plaintext, b"").unwrap();
        let decrypted = aead.decrypt_with_nonce(&nonce, &ciphertext_and_tag, b"").unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn tampered_ciphertext_fails_authentication() {
        let aead = QuarkAead::new([0x42; 32]);
        let (nonce, mut ciphertext) = aead.encrypt(b"secret message", b"").unwrap();
        ciphertext[0] ^= 0x01;

        let result = aead.decrypt(&nonce, &ciphertext, b"");
        assert!(matches!(result, Err(QuarkAeadError::AuthenticationFailed)));
    }

    #[test]
    fn tampered_associated_data_fails_authentication() {
        let aead = QuarkAead::new([0x42; 32]);
        let (nonce, ciphertext) = aead.encrypt(b"secret message", b"header-v1").unwrap();
        let result = aead.decrypt(&nonce, &ciphertext, b"header-v2");
        assert!(matches!(result, Err(QuarkAeadError::AuthenticationFailed)));
    }

    #[test]
    fn wrong_key_fails_authentication() {
        let aead_a = QuarkAead::new([0x01; 32]);
        let aead_b = QuarkAead::new([0x02; 32]);

        let (nonce, ciphertext) = aead_a.encrypt(b"data", b"").unwrap();
        let result = aead_b.decrypt(&nonce, &ciphertext, b"");
        assert!(matches!(result, Err(QuarkAeadError::AuthenticationFailed)));
    }

    #[test]
    fn empty_plaintext_roundtrips() {
        let aead = QuarkAead::new([0x99; 32]);
        let (nonce, ciphertext) = aead.encrypt(b"", b"").unwrap();
        let decrypted = aead.decrypt(&nonce, &ciphertext, b"").unwrap();
        assert!(decrypted.is_empty());
    }

    #[test]
    fn two_high_level_encrypt_calls_use_different_nonces() {
        let aead = QuarkAead::new([0x11; 32]);
        let (nonce_a, _) = aead.encrypt(b"message one", b"").unwrap();
        let (nonce_b, _) = aead.encrypt(b"message two", b"").unwrap();
        assert_ne!(nonce_a, nonce_b);
    }

    #[test]
    fn bit_flip_in_nonce_fails_authentication() {
        let aead = QuarkAead::new([0x33; 32]);
        let (mut nonce, ciphertext) = aead.encrypt(b"data", b"").unwrap();
        nonce[0] ^= 0x01;
        let result = aead.decrypt(&nonce, &ciphertext, b"");
        assert!(matches!(result, Err(QuarkAeadError::AuthenticationFailed)));
    }

    #[test]
    fn truncated_ciphertext_at_various_lengths_never_panics() {
        let aead = QuarkAead::new([0x44; 32]);
        let (nonce, ciphertext) = aead.encrypt(b"some plaintext data for truncation testing", b"").unwrap();

        for len in 0..ciphertext.len() {
            let truncated = &ciphertext[..len];
            let result = aead.decrypt(&nonce, truncated, b"");
            assert!(result.is_err(), "truncated ciphertext of length {len} must not decrypt successfully");
        }
    }

    #[test]
    fn empty_ciphertext_is_rejected_not_panicking() {
        let aead = QuarkAead::new([0x55; 32]);
        let nonce = generate_nonce();
        let result = aead.decrypt(&nonce, b"", b"");
        assert!(matches!(result, Err(QuarkAeadError::CiphertextTooShort)));
    }

    #[test]
    fn bit_flip_in_mac_tag_fails_authentication() {
        let aead = QuarkAead::new([0x66; 32]);
        let (nonce, mut ciphertext) = aead.encrypt(b"data", b"").unwrap();
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0x01;
        let result = aead.decrypt(&nonce, &ciphertext, b"");
        assert!(matches!(result, Err(QuarkAeadError::AuthenticationFailed)));
    }
}
