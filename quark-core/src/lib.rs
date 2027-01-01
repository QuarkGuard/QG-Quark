//! QG-Quark experimental 256-bit block transformation.
//! This custom construction has not undergone independent cryptanalysis or
//! a professional security audit. It must not be used to protect real data.
//! The crate exposes block encryption and decryption for research and testing.
//! Round-trip behavior does not establish cryptographic security.
//! ```
//! use qg_quark_core::QuarkKey;
//! let key = QuarkKey::new([0x42; 32]);
//! let plaintext = [0u8; 32];
//! let ciphertext = key.encrypt_block(&plaintext);
//! assert_eq!(key.decrypt_block(&ciphertext), plaintext);
//! ```

pub mod block;
pub mod constants;
pub mod error;
mod key_schedule;
pub mod round;

pub use block::{QuarkKey, BLOCK_SIZE_BYTES};
pub use error::QuarkCoreError;
