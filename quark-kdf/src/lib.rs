//! Password hashing and key derivation for QG-Quark.
//! Argon2id derives a master secret; HKDF-SHA-256 derives context-specific
//! subkeys. Password generation uses the operating-system CSPRNG.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use std::collections::HashSet;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Error)]
pub enum QuarkKdfError {
    #[error("argon2 hashing failed: {0}")]
    Argon2(#[from] password_hash::Error),
    #[error("argon2 key derivation failed: {0}")]
    Argon2Core(#[from] argon2::Error),
    #[error("hkdf expand failed (requested output too large)")]
    HkdfExpand,
    #[error("invalid parameter: {0}")]
    InvalidParam(&'static str),
}

#[derive(Debug, Clone, Copy)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub output_len: usize,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 19 * 1024,
            iterations: 2,
            parallelism: 1,
            output_len: 32,
        }
    }
}

/// Password hashing and Argon2id/HKDF-based key derivation.
pub struct QuarkKdf {
    argon2: Argon2<'static>,
    params: KdfParams,
    pepper: Option<Zeroizing<Vec<u8>>>,
}

impl QuarkKdf {
    /// Creates a KDF instance with explicit Argon2id parameters.
    pub fn new(params: KdfParams) -> Result<Self, QuarkKdfError> {
        if !(4..=255 * 32).contains(&params.output_len) {
            return Err(QuarkKdfError::InvalidParam("output_len must be between 4 and 8160 bytes"));
        }

        let argon2_params = Params::new(
            params.memory_kib,
            params.iterations,
            params.parallelism,
            Some(params.output_len),
        )
        .map_err(|_| QuarkKdfError::InvalidParam("bad argon2 params"))?;

        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
        Ok(Self {
            argon2,
            params,
            pepper: None,
        })
    }

    /// Creates a KDF instance with the workspace default parameters.
    pub fn default_params() -> Self {
        Self::new(KdfParams::default()).expect("default params are always valid")
    }

    /// Adds an application secret that must be stored separately from hashes.
    pub fn with_pepper(mut self, pepper: &[u8]) -> Self {
        self.pepper = Some(Zeroizing::new(pepper.to_vec()));
        self
    }

    fn peppered_password(&self, password: &str) -> Zeroizing<Vec<u8>> {
        let mut buf = Zeroizing::new(Vec::with_capacity(password.len() + 32));
        if let Some(pepper) = &self.pepper {
            buf.extend_from_slice(&(password.len() as u64).to_le_bytes());
            buf.extend_from_slice(password.as_bytes());
            buf.extend_from_slice(pepper);
        } else {
            buf.extend_from_slice(password.as_bytes());
        }
        buf
    }

    /// Creates a PHC-format Argon2id password hash with a random salt.
    pub fn hash_password(&self, password: &str) -> Result<String, QuarkKdfError> {
        let salt = SaltString::generate(&mut OsRng);
        let peppered = self.peppered_password(password);
        let hash = self.argon2.hash_password(&peppered, &salt)?;
        Ok(hash.to_string())
    }

    /// Verifies a password against a stored PHC-format hash.
    pub fn verify_password(&self, password: &str, stored_hash: &str) -> Result<bool, QuarkKdfError> {
        let parsed_hash = PasswordHash::new(stored_hash)?;
        let peppered = self.peppered_password(password);
        Ok(self.argon2.verify_password(&peppered, &parsed_hash).is_ok())
    }

    /// Derives a master secret from a password and caller-provided salt.
    pub fn derive_master_secret(
        &self,
        password: &str,
        salt: &[u8],
    ) -> Result<DerivedMasterSecret, QuarkKdfError> {
        let peppered = self.peppered_password(password);
        let mut secret = Zeroizing::new(vec![0u8; self.params.output_len]);
        self.argon2.hash_password_into(&peppered, salt, &mut secret)?;
        Ok(DerivedMasterSecret { secret })
    }

    /// Derives one context-specific key without exposing the master secret.
    pub fn derive_key(
        &self,
        password: &str,
        salt: &[u8],
        context: &[u8],
        output_len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, QuarkKdfError> {
        self.derive_master_secret(password, salt)?
            .derive_subkey(context, output_len)
    }
}

/// Zeroizing master secret that can derive multiple independent subkeys.
pub struct DerivedMasterSecret {
    secret: Zeroizing<Vec<u8>>,
}

impl DerivedMasterSecret {
    /// Derives a context-specific subkey using HKDF-SHA-256.
    ///
    /// ```
    /// # use qg_quark_kdf::QuarkKdf;
    /// let kdf = QuarkKdf::default_params();
    /// let master = kdf.derive_master_secret("password", b"a sufficiently long salt").unwrap();
    /// let subkey = master.derive_subkey(b"application:key-v1", 32).unwrap();
    /// assert_eq!(subkey.len(), 32);
    /// ```
    pub fn derive_subkey(&self, context: &[u8], output_len: usize) -> Result<Zeroizing<Vec<u8>>, QuarkKdfError> {
        if output_len > 255 * 32 {
            return Err(QuarkKdfError::HkdfExpand);
        }
        let hk = Hkdf::<Sha256>::new(None, &self.secret);
        let mut okm = Zeroizing::new(vec![0u8; output_len]);
        hk.expand(context, &mut okm)
            .map_err(|_| QuarkKdfError::HkdfExpand)?;
        Ok(okm)
    }
}

/// Built-in character sets for password generation.
pub struct Charset;
impl Charset {
    pub const LOWER: &'static str = "abcdefghijklmnopqrstuvwxyz";
    pub const UPPER: &'static str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    pub const DIGITS: &'static str = "0123456789";
    pub const SYMBOLS: &'static str = "!@#$%^&*()-_=+[]{}";
    pub const AMBIGUOUS: &'static str = "0O1lI";
}

/// Maximum number of Unicode scalar values accepted by the password generator.
pub const MAX_GENERATED_PASSWORD_LENGTH: usize = 4096;

/// Generates a password using `OsRng` and unbiased rejection sampling.
pub fn generate_password(length: usize, alphabet: &str, exclude_ambiguous: bool) -> Result<String, QuarkKdfError> {
    if length == 0 {
        return Err(QuarkKdfError::InvalidParam("length must be > 0"));
    }
    if length > MAX_GENERATED_PASSWORD_LENGTH {
        return Err(QuarkKdfError::InvalidParam("length exceeds the 4096-character limit"));
    }

    let mut seen = HashSet::new();
    let mut chars: Vec<char> = alphabet.chars().filter(|ch| seen.insert(*ch)).collect();
    if exclude_ambiguous {
        chars.retain(|c| !Charset::AMBIGUOUS.contains(*c));
    }
    if chars.is_empty() {
        return Err(QuarkKdfError::InvalidParam("alphabet is empty after filtering"));
    }

    let n = u32::try_from(chars.len())
        .map_err(|_| QuarkKdfError::InvalidParam("alphabet is too large"))?;
    let range: u64 = 1u64 << 32;
    let limit = range - (range % u64::from(n));

    let mut rng = OsRng;
    let mut password = String::with_capacity(length);
    let mut inserted = 0usize;

    while inserted < length {
        let mut buf = [0u8; 4];
        rng.fill_bytes(&mut buf);
        let val = u32::from_le_bytes(buf);
        buf.zeroize();

        if u64::from(val) >= limit {
            continue;
        }
        let idx = (val % n) as usize;
        password.push(chars[idx]);
        inserted += 1;
    }

    Ok(password)
}

/// Generates a 20-character password from the built-in character set.
pub fn generate_default_password() -> Result<String, QuarkKdfError> {
    let alphabet = format!(
        "{}{}{}{}",
        Charset::LOWER,
        Charset::UPPER,
        Charset::DIGITS,
        Charset::SYMBOLS
    );
    generate_password(20, &alphabet, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify_roundtrip() {
        let kdf = QuarkKdf::default_params();
        let hash = kdf.hash_password("correct horse battery staple").unwrap();
        assert!(kdf.verify_password("correct horse battery staple", &hash).unwrap());
        assert!(!kdf.verify_password("wrong password", &hash).unwrap());
    }

    #[test]
    fn pepper_changes_the_hash() {
        let kdf_no_pepper = QuarkKdf::default_params();
        let kdf_with_pepper = QuarkKdf::default_params().with_pepper(b"app-secret-pepper");

        let hash = kdf_with_pepper.hash_password("pw123").unwrap();
        assert!(kdf_with_pepper.verify_password("pw123", &hash).unwrap());
        assert!(!kdf_no_pepper.verify_password("pw123", &hash).unwrap());
    }

    #[test]
    fn derive_master_secret_and_subkeys_are_domain_separated() {
        let kdf = QuarkKdf::default_params();
        let salt = b"fixed-salt-for-test-only-16b!!";

        let master1 = kdf.derive_master_secret("pw", salt).unwrap();
        let master2 = kdf.derive_master_secret("pw", salt).unwrap();

        let k1 = master1.derive_subkey(b"qg-quark-vault:db", 32).unwrap();
        let k2 = master2.derive_subkey(b"qg-quark-vault:db", 32).unwrap();
        let k3 = master1.derive_subkey(b"qg-quark-vault:field", 32).unwrap();

        assert_eq!(&*k1, &*k2, "same password+salt+context must yield same key");
        assert_ne!(&*k1, &*k3, "different contexts must yield different keys");
    }

    #[test]
    fn generated_password_has_correct_length_and_charset() {
        let pw = generate_default_password().unwrap();
        assert_eq!(pw.len(), 20);
        let alphabet = format!("{}{}{}{}", Charset::LOWER, Charset::UPPER, Charset::DIGITS, Charset::SYMBOLS);
        assert!(pw.chars().all(|c| alphabet.contains(c)));
    }

    #[test]
    fn rejects_invalid_argon2_output_length() {
        let params = KdfParams { output_len: 3, ..KdfParams::default() };
        assert!(QuarkKdf::new(params).is_err());
    }

    #[test]
    fn rejects_empty_length() {
        assert!(generate_password(0, Charset::LOWER, false).is_err());
    }

    #[test]
    fn small_alphabets_and_unicode_produce_exact_character_count() {
        for alphabet in ["ab", "abcd", "é界🙂"] {
            let password = generate_password(64, alphabet, false).unwrap();
            assert_eq!(password.chars().count(), 64);
            assert!(password.chars().all(|ch| alphabet.contains(ch)));
        }
    }

    #[test]
    fn duplicate_alphabet_entries_are_removed() {
        let password = generate_password(128, "aabbcc", false).unwrap();
        assert_eq!(password.chars().count(), 128);
        assert!(password.chars().all(|ch| "abc".contains(ch)));
    }

    #[test]
    fn rejects_unreasonably_large_password_requests() {
        assert!(generate_password(MAX_GENERATED_PASSWORD_LENGTH + 1, "ab", false).is_err());
    }
}
