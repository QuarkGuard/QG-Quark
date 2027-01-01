//! Generates 256-bit keys using the operating-system CSPRNG.
//! This is intended for keys that are not derived from user passwords. Use
//! the KDF crate for password-based derivation.

use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

pub fn generate_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *key);
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_key_of_correct_length() {
        let key = generate_key();
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn two_generated_keys_are_different() {
        let key_a = generate_key();
        let key_b = generate_key();
        assert_ne!(*key_a, *key_b);
    }
}
