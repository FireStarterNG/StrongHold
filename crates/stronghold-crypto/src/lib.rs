//! `stronghold-crypto`: Post-quantum hybrid (`ML-KEM-768 + X25519`, `ML-DSA-65 + Ed25519`)
//! and memory-hard symmetric (`Argon2id`, `HKDF-SHA-512`, `XChaCha20-Poly1305`) primitives
//! for the StrongHold counter-forensic mobile vault.

pub mod aead;
pub mod kdf;
pub mod pq_kem;
pub mod pq_sig;

use core::fmt;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use aead::{NONCE_LEN, TAG_LEN, open_aead, seal_aead};
pub use kdf::{
    Argon2Params, derive_composite_key, derive_export_passphrase_key, derive_hardware_only_key,
    derive_subkey,
};
pub use pq_kem::{
    PQ_KEM_CT_LEN, PQ_KEM_PK_LEN, PqKemCiphertext, PqKemKeypair, PqKemPublicKey, pq_decapsulate,
    pq_encapsulate,
};
pub use pq_sig::{PQ_SIG_LEN, PQ_VK_LEN, PqSignature, PqSigningKeypair, PqVerifyingKey};

/// Cryptographic failure modes (deliberately opaque to prevent oracle leakage).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("entropy source unavailable")]
    EntropyUnavailable,
    #[error("invalid cryptographic parameter: {0}")]
    InvalidParameter(&'static str),
    #[error("key derivation failed")]
    KeyDerivationFailed,
    #[error("authenticated decryption failed")]
    AuthenticationFailed,
    #[error("post-quantum hybrid encapsulation or decapsulation failed")]
    KemFailed,
    #[error("post-quantum hybrid signature verification failed")]
    SignatureInvalid,
}

/// Move-only 256-bit secret key that zeroizes memory on drop and redacts debug output.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Key32([u8; 32]);

impl Key32 {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }

    #[must_use]
    pub fn is_all_zero(&self) -> bool {
        bool::from(self.0.ct_eq(&[0u8; 32]))
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key32([REDACTED])")
    }
}

/// Cryptographically secure random number source trait.
pub trait Csprng {
    /// Fills `dest` with cryptographically strong random bytes.
    ///
    /// # Errors
    /// Returns [`CryptoError::EntropyUnavailable`] if the OS RNG fails.
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CryptoError>;
}

/// Operating-system CSPRNG backed by `getrandom`.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsCsprng;

impl Csprng for OsCsprng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CryptoError> {
        getrandom::fill(dest).map_err(|_| CryptoError::EntropyUnavailable)
    }
}

/// Deterministic `BLAKE3`-stream CSPRNG strictly for reproducible unit/vector testing.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DeterministicCsprng {
    seed: [u8; 32],
    counter: u64,
}

impl DeterministicCsprng {
    #[must_use]
    pub const fn from_seed(seed: [u8; 32]) -> Self {
        Self { seed, counter: 0 }
    }
}

impl Csprng for DeterministicCsprng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CryptoError> {
        let mut offset = 0usize;
        while offset < dest.len() {
            let mut hasher = blake3::Hasher::new_keyed(&self.seed);
            hasher.update(b"stronghold.test.rng.v1");
            hasher.update(&self.counter.to_le_bytes());
            self.counter = self.counter.wrapping_add(1);
            let block = hasher.finalize();
            let take = (dest.len() - offset).min(32);
            if let (Some(dst), Some(src)) = (
                dest.get_mut(offset..offset + take),
                block.as_bytes().get(..take),
            ) {
                dst.copy_from_slice(src);
            }
            offset += take;
        }
        Ok(())
    }
}
