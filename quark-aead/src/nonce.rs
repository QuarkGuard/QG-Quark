//! Nonce generation for the experimental QG-Quark AEAD wrapper.

use rand::{rngs::OsRng, RngCore};

/// Nonce size in bytes.
pub const NONCE_LEN: usize = 24;

/// Generates a nonce using the operating-system CSPRNG.
pub fn generate_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}
