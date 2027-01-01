//! 256-bit block operations for QG-Quark.

use crate::constants::{ROUNDS, WORDS};
use crate::error::QuarkCoreError;
use crate::key_schedule::expand_key;
use crate::round::{forward_round, inverse_round, State};
use zeroize::Zeroize;

/// Block size in bytes.
pub const BLOCK_SIZE_BYTES: usize = 32;

/// Expanded-key owner. Round keys are wiped when this value is dropped.
pub struct QuarkKey {
    round_keys: crate::key_schedule::RoundKeys,
}

impl QuarkKey {
    /// Creates a key from a byte slice and validates its length.
    pub fn try_new(key: &[u8]) -> Result<Self, QuarkCoreError> {
        let mut key_array: [u8; BLOCK_SIZE_BYTES] = key
            .try_into()
            .map_err(|_| QuarkCoreError::InvalidKeyLength(key.len()))?;
        let result = Self::new(key_array);
        key_array.zeroize();
        Ok(result)
    }

    /// Creates a key from exactly 32 bytes.
    pub fn new(mut key: [u8; BLOCK_SIZE_BYTES]) -> Self {
        let mut state: State = [0; WORDS];
        for (word, bytes) in state.iter_mut().zip(key.chunks_exact(4)) {
            *word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
        key.zeroize();
        let round_keys = expand_key(state);
        state.zeroize();
        Self { round_keys }
    }

    /// Encrypts one 256-bit block.
    pub fn encrypt_block(&self, plaintext: &[u8; BLOCK_SIZE_BYTES]) -> [u8; BLOCK_SIZE_BYTES] {
        let mut state = bytes_to_state(plaintext);
        for round_key in self.round_keys.0.iter().take(ROUNDS) {
            xor_state(&mut state, round_key);
            forward_round(&mut state);
        }
        xor_state(&mut state, &self.round_keys.0[ROUNDS]);
        let output = state_to_bytes(&state);
        state.zeroize();
        output
    }

    /// Decrypts one 256-bit block.
    pub fn decrypt_block(&self, ciphertext: &[u8; BLOCK_SIZE_BYTES]) -> [u8; BLOCK_SIZE_BYTES] {
        let mut state = bytes_to_state(ciphertext);
        xor_state(&mut state, &self.round_keys.0[ROUNDS]);
        for round_key in self.round_keys.0.iter().take(ROUNDS).rev() {
            inverse_round(&mut state);
            xor_state(&mut state, round_key);
        }
        let output = state_to_bytes(&state);
        state.zeroize();
        output
    }

    /// Encrypts a byte slice after checking its exact block length.
    pub fn try_encrypt_block(&self, plaintext: &[u8]) -> Result<[u8; BLOCK_SIZE_BYTES], QuarkCoreError> {
        let input: &[u8; BLOCK_SIZE_BYTES] = plaintext
            .try_into()
            .map_err(|_| QuarkCoreError::InvalidBlockLength(plaintext.len()))?;
        Ok(self.encrypt_block(input))
    }

    /// Decrypts a byte slice after checking its exact block length.
    pub fn try_decrypt_block(&self, ciphertext: &[u8]) -> Result<[u8; BLOCK_SIZE_BYTES], QuarkCoreError> {
        let input: &[u8; BLOCK_SIZE_BYTES] = ciphertext
            .try_into()
            .map_err(|_| QuarkCoreError::InvalidBlockLength(ciphertext.len()))?;
        Ok(self.decrypt_block(input))
    }
}

fn bytes_to_state(bytes: &[u8; BLOCK_SIZE_BYTES]) -> State {
    let mut state = [0u32; WORDS];
    for (word, chunk) in state.iter_mut().zip(bytes.chunks_exact(4)) {
        *word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    state
}

fn state_to_bytes(state: &State) -> [u8; BLOCK_SIZE_BYTES] {
    let mut bytes = [0u8; BLOCK_SIZE_BYTES];
    for (chunk, word) in bytes.chunks_exact_mut(4).zip(state.iter()) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

#[inline]
fn xor_state(state: &mut State, round_key: &State) {
    for (word, key_word) in state.iter_mut().zip(round_key.iter()) {
        *word ^= key_word;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_roundtrip() {
        let key = QuarkKey::new([0x42; BLOCK_SIZE_BYTES]);
        let plaintext = [0xA5; BLOCK_SIZE_BYTES];
        assert_eq!(key.decrypt_block(&key.encrypt_block(&plaintext)), plaintext);
    }

    #[test]
    fn checked_api_rejects_wrong_lengths() {
        let key = QuarkKey::new([0; BLOCK_SIZE_BYTES]);
        assert_eq!(
            key.try_encrypt_block(&[0; 31]),
            Err(QuarkCoreError::InvalidBlockLength(31))
        );
        assert_eq!(
            key.try_decrypt_block(&[0; 33]),
            Err(QuarkCoreError::InvalidBlockLength(33))
        );
        assert!(matches!(QuarkKey::try_new(&[0; 31]), Err(QuarkCoreError::InvalidKeyLength(31))));
    }
}
