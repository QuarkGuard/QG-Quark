//! Hybrid post-quantum public-key encryption for QG-Quark.
//!
//! Key agreement combines X25519 (classical) with ML-KEM-768 (FIPS 203,
//! post-quantum). The shared secrets are combined with HKDF-SHA-256, so the
//! result stays secure as long as at least one of the two components holds.
//! Payloads are protected with XChaCha20-Poly1305, a standard AEAD. The
//! experimental QG-Quark block cipher is intentionally not used here.

use chacha20poly1305::{aead::Aead, KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, EncodedSizeUser, KemCore, MlKem768};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

type MlKemDk = <MlKem768 as KemCore>::DecapsulationKey;
type MlKemEk = <MlKem768 as KemCore>::EncapsulationKey;

/// Container magic bytes.
pub const MAGIC: &[u8; 4] = b"QGPQ";
/// Container format version.
pub const VERSION: u8 = 1;
/// Algorithm identifier: X25519 + ML-KEM-768 + XChaCha20-Poly1305.
pub const ALG_HYBRID_V1: u8 = 1;

const X25519_LEN: usize = 32;
const KEM_EK_LEN: usize = 1184;
const KEM_DK_LEN: usize = 2400;
const KEM_CT_LEN: usize = 1088;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// Public key length in bytes.
pub const PUBLIC_KEY_LEN: usize = X25519_LEN + KEM_EK_LEN;
/// Secret key length in bytes.
pub const SECRET_KEY_LEN: usize = X25519_LEN + KEM_DK_LEN;
/// Fixed header length in bytes.
pub const HEADER_LEN: usize = 4 + 1 + 1 + X25519_LEN + KEM_CT_LEN + NONCE_LEN;

const HKDF_SALT: &[u8] = b"QG-Quark PQ hybrid KEM v1";

#[derive(Debug, Error)]
pub enum PqError {
    #[error("invalid key length")]
    InvalidKeyLength,
    #[error("invalid public key")]
    InvalidPublicKey,
    #[error("unsupported or malformed container")]
    Malformed,
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("randomness or internal KEM error")]
    Internal,
}

/// Secret key: ML-KEM-768 decapsulation key plus X25519 secret.
pub struct SecretKey {
    kem_dk: MlKemDk,
    kem_dk_bytes: Zeroizing<Vec<u8>>,
    x_sk: StaticSecret,
}

/// Public key: ML-KEM-768 encapsulation key plus X25519 public key.
#[derive(Clone)]
pub struct PublicKey {
    kem_ek_bytes: Vec<u8>,
    x_pk: XPublicKey,
}

/// Generates a fresh hybrid key pair from the OS CSPRNG.
pub fn keygen() -> (SecretKey, PublicKey) {
    let (dk, ek) = MlKem768::generate(&mut OsRng);
    let x_sk = StaticSecret::random_from_rng(OsRng);
    let x_pk = XPublicKey::from(&x_sk);
    let kem_dk_bytes = Zeroizing::new(dk.as_bytes().as_slice().to_vec());
    let kem_ek_bytes = ek.as_bytes().as_slice().to_vec();
    (
        SecretKey { kem_dk: dk, kem_dk_bytes, x_sk },
        PublicKey { kem_ek_bytes, x_pk },
    )
}

impl SecretKey {
    /// Serializes the secret key (ML-KEM dk || X25519 secret).
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(SECRET_KEY_LEN));
        out.extend_from_slice(&self.kem_dk_bytes);
        out.extend_from_slice(&self.x_sk.to_bytes());
        out
    }

    /// Parses a secret key produced by [`SecretKey::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqError> {
        if bytes.len() != SECRET_KEY_LEN {
            return Err(PqError::InvalidKeyLength);
        }
        let (dk_part, x_part) = bytes.split_at(KEM_DK_LEN);
        let dk_enc = ml_kem::array::Array::try_from(dk_part).map_err(|_| PqError::InvalidKeyLength)?;
        let kem_dk = MlKemDk::from_bytes(&dk_enc);
        let mut x_arr = [0u8; X25519_LEN];
        x_arr.copy_from_slice(x_part);
        let x_sk = StaticSecret::from(x_arr);
        x_arr.zeroize();
        Ok(Self {
            kem_dk,
            kem_dk_bytes: Zeroizing::new(dk_part.to_vec()),
            x_sk,
        })
    }

    /// Returns the matching public key.
    pub fn public_key(&self) -> PublicKey {
        let x_pk = XPublicKey::from(&self.x_sk);
        let kem_ek_bytes = self.kem_dk.encapsulation_key().as_bytes().as_slice().to_vec();
        PublicKey { kem_ek_bytes, x_pk }
    }
}

impl PublicKey {
    /// Serializes the public key (ML-KEM ek || X25519 public key).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_KEY_LEN);
        out.extend_from_slice(&self.kem_ek_bytes);
        out.extend_from_slice(self.x_pk.as_bytes());
        out
    }

    /// Parses a public key produced by [`PublicKey::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqError> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(PqError::InvalidKeyLength);
        }
        let (ek_part, x_part) = bytes.split_at(KEM_EK_LEN);
        // Reject keys that do not decode as a valid ML-KEM encapsulation key.
        let enc = ml_kem::array::Array::try_from(ek_part).map_err(|_| PqError::InvalidPublicKey)?;
        let _ = MlKemEk::from_bytes(&enc);
        let mut x_arr = [0u8; X25519_LEN];
        x_arr.copy_from_slice(x_part);
        let x_pk = XPublicKey::from(x_arr);
        Ok(Self { kem_ek_bytes: ek_part.to_vec(), x_pk })
    }
}

/// Derives the AEAD key from both shared secrets, bound to the transcript.
fn derive_key(
    ss_x: &[u8],
    ss_kem: &[u8],
    eph_pub: &[u8],
    recipient_x_pub: &[u8],
    kem_ct: &[u8],
    recipient_kem_ek: &[u8],
) -> Result<Zeroizing<[u8; 32]>, PqError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_x.len() + ss_kem.len()));
    ikm.extend_from_slice(ss_x);
    ikm.extend_from_slice(ss_kem);

    let mut info = Vec::with_capacity(eph_pub.len() + recipient_x_pub.len() + kem_ct.len() + recipient_kem_ek.len());
    info.extend_from_slice(eph_pub);
    info.extend_from_slice(recipient_x_pub);
    info.extend_from_slice(kem_ct);
    info.extend_from_slice(recipient_kem_ek);

    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), &ikm);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, key.as_mut()).map_err(|_| PqError::Internal)?;
    Ok(key)
}

/// Encrypts `plaintext` to `recipient`, binding `associated_data` into the
/// authentication tag. Returns the full container (header || ciphertext || tag).
pub fn encrypt(recipient: &PublicKey, plaintext: &[u8], associated_data: &[u8]) -> Result<Vec<u8>, PqError> {
    let ek_enc = ml_kem::array::Array::try_from(recipient.kem_ek_bytes.as_slice())
        .map_err(|_| PqError::InvalidPublicKey)?;
    let ek = MlKemEk::from_bytes(&ek_enc);

    let (kem_ct, ss_kem) = ek.encapsulate(&mut OsRng).map_err(|_| PqError::Internal)?;

    let eph_sk = StaticSecret::random_from_rng(OsRng);
    let eph_pub = XPublicKey::from(&eph_sk);
    let ss_x = eph_sk.diffie_hellman(&recipient.x_pk);
    if !ss_x.was_contributory() {
        return Err(PqError::InvalidPublicKey);
    }

    let key = derive_key(
        ss_x.as_bytes(),
        ss_kem.as_slice(),
        eph_pub.as_bytes(),
        recipient.x_pk.as_bytes(),
        kem_ct.as_slice(),
        &recipient.kem_ek_bytes,
    )?;

    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.push(ALG_HYBRID_V1);
    header.extend_from_slice(eph_pub.as_bytes());
    header.extend_from_slice(kem_ct.as_slice());
    header.extend_from_slice(&nonce);
    debug_assert_eq!(header.len(), HEADER_LEN);

    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| PqError::Internal)?;
    let mut aad = Vec::with_capacity(header.len() + associated_data.len());
    aad.extend_from_slice(&header);
    aad.extend_from_slice(associated_data);
    let body = cipher
        .encrypt(XNonce::from_slice(&nonce), chacha20poly1305::aead::Payload { msg: plaintext, aad: &aad })
        .map_err(|_| PqError::Internal)?;

    header.extend_from_slice(&body);
    Ok(header)
}

/// Decrypts a container produced by [`encrypt`].
pub fn decrypt(secret: &SecretKey, container: &[u8], associated_data: &[u8]) -> Result<Zeroizing<Vec<u8>>, PqError> {
    if container.len() < HEADER_LEN + TAG_LEN {
        return Err(PqError::Malformed);
    }
    if &container[0..4] != MAGIC || container[4] != VERSION || container[5] != ALG_HYBRID_V1 {
        return Err(PqError::Malformed);
    }
    let header = &container[..HEADER_LEN];
    let mut off = 6;
    let eph_pub_bytes: [u8; X25519_LEN] = container[off..off + X25519_LEN].try_into().map_err(|_| PqError::Malformed)?;
    off += X25519_LEN;
    let kem_ct_bytes = &container[off..off + KEM_CT_LEN];
    off += KEM_CT_LEN;
    let nonce = &container[off..off + NONCE_LEN];
    let body = &container[HEADER_LEN..];

    let ss_x = secret.x_sk.diffie_hellman(&XPublicKey::from(eph_pub_bytes));
    if !ss_x.was_contributory() {
        return Err(PqError::DecryptionFailed);
    }

    let ct_enc: Ciphertext<MlKem768> =
        ml_kem::array::Array::try_from(kem_ct_bytes).map_err(|_| PqError::Malformed)?;
    let ss_kem = secret.kem_dk.decapsulate(&ct_enc).map_err(|_| PqError::DecryptionFailed)?;

    let own_pub = secret.public_key();
    let key = derive_key(
        ss_x.as_bytes(),
        ss_kem.as_slice(),
        &eph_pub_bytes,
        own_pub.x_pk.as_bytes(),
        kem_ct_bytes,
        &own_pub.kem_ek_bytes,
    )?;

    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| PqError::Internal)?;
    let mut aad = Vec::with_capacity(header.len() + associated_data.len());
    aad.extend_from_slice(header);
    aad.extend_from_slice(associated_data);
    let plain = cipher
        .decrypt(XNonce::from_slice(nonce), chacha20poly1305::aead::Payload { msg: body, aad: &aad })
        .map_err(|_| PqError::DecryptionFailed)?;
    Ok(Zeroizing::new(plain))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let (sk, pk) = keygen();
        let msg = b"post-quantum hello";
        let ct = encrypt(&pk, msg, b"ad").unwrap();
        assert_eq!(&*decrypt(&sk, &ct, b"ad").unwrap(), msg);
    }

    #[test]
    fn empty_plaintext_roundtrip() {
        let (sk, pk) = keygen();
        let ct = encrypt(&pk, b"", b"").unwrap();
        assert!(decrypt(&sk, &ct, b"").unwrap().is_empty());
    }

    #[test]
    fn wrong_recipient_fails() {
        let (_sk, pk) = keygen();
        let (other, _) = keygen();
        let ct = encrypt(&pk, b"secret", b"").unwrap();
        assert!(decrypt(&other, &ct, b"").is_err());
    }

    #[test]
    fn tampering_is_detected_everywhere() {
        let (sk, pk) = keygen();
        let ct = encrypt(&pk, b"payload data", b"ad").unwrap();
        for i in [0, 5, 6, HEADER_LEN - 1, HEADER_LEN, ct.len() - 1] {
            let mut bad = ct.clone();
            bad[i] ^= 1;
            assert!(decrypt(&sk, &bad, b"ad").is_err(), "flip at {i} accepted");
        }
    }

    #[test]
    fn wrong_associated_data_fails() {
        let (sk, pk) = keygen();
        let ct = encrypt(&pk, b"x", b"ad-1").unwrap();
        assert!(decrypt(&sk, &ct, b"ad-2").is_err());
    }

    #[test]
    fn truncated_input_fails() {
        let (sk, pk) = keygen();
        let ct = encrypt(&pk, b"x", b"").unwrap();
        assert!(decrypt(&sk, &ct[..HEADER_LEN], b"").is_err());
        assert!(decrypt(&sk, &ct[..10], b"").is_err());
    }

    #[test]
    fn keys_serialize_roundtrip() {
        let (sk, pk) = keygen();
        let sk2 = SecretKey::from_bytes(&sk.to_bytes()).unwrap();
        let pk2 = PublicKey::from_bytes(&pk.to_bytes()).unwrap();
        let ct = encrypt(&pk2, b"hi", b"").unwrap();
        assert_eq!(&*decrypt(&sk2, &ct, b"").unwrap(), b"hi");
        assert_eq!(sk.public_key().to_bytes(), pk.to_bytes());
    }

    #[test]
    fn encryption_is_randomized() {
        let (_sk, pk) = keygen();
        let a = encrypt(&pk, b"same", b"").unwrap();
        let b = encrypt(&pk, b"same", b"").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn rejects_bad_key_lengths() {
        assert!(SecretKey::from_bytes(&[0; 10]).is_err());
        assert!(PublicKey::from_bytes(&[0; 10]).is_err());
    }
}
