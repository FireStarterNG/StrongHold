//! Post-quantum hybrid key encapsulation: NIST `FIPS 203` `ML-KEM-768` + `X25519`
//! combined via dual-PRF transcript-bound `HKDF-SHA-512`.

use core::fmt;
use fips203::ml_kem_768;
use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, Csprng, Key32};

/// Hybrid `ML-KEM-768 + X25519` public key size (`1,184 + 32 = 1,216` bytes).
pub const PQ_KEM_PK_LEN: usize = ml_kem_768::EK_LEN + 32;
/// Hybrid `ML-KEM-768 + X25519` ciphertext size (`1,088 + 32 = 1,120` bytes).
pub const PQ_KEM_CT_LEN: usize = ml_kem_768::CT_LEN + 32;

const PQ_KEM_DOMAIN: &[u8] = b"stronghold.pqkem.v1";

/// Public encapsulation key (`ML-KEM-768` `ek` `1,184 B` + `X25519` `pk` `32 B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqKemPublicKey {
    ml_kem_ek: Vec<u8>,
    x25519_pk: [u8; 32],
}

impl PqKemPublicKey {
    /// Parses a `1,216`-byte hybrid public key and validates the `ML-KEM-768` modulus check.
    ///
    /// # Errors
    /// Returns [`CryptoError::KemFailed`] if length or `FIPS 203` validation fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != PQ_KEM_PK_LEN {
            return Err(CryptoError::KemFailed);
        }
        let ek_arr: [u8; ml_kem_768::EK_LEN] = bytes
            .get(..ml_kem_768::EK_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::KemFailed)?;
        let _ =
            ml_kem_768::EncapsKey::try_from_bytes(ek_arr).map_err(|_| CryptoError::KemFailed)?;
        let x25519_pk: [u8; 32] = bytes
            .get(ml_kem_768::EK_LEN..PQ_KEM_PK_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::KemFailed)?;
        Ok(Self {
            ml_kem_ek: ek_arr.to_vec(),
            x25519_pk,
        })
    }

    /// Serializes into canonical `1,216`-byte representation.
    ///
    /// # Errors
    /// Returns [`CryptoError::KemFailed`] if internal slice lengths are invalid.
    pub fn to_bytes(&self) -> Result<[u8; PQ_KEM_PK_LEN], CryptoError> {
        if self.ml_kem_ek.len() != ml_kem_768::EK_LEN {
            return Err(CryptoError::KemFailed);
        }
        let mut out = [0u8; PQ_KEM_PK_LEN];
        out[..ml_kem_768::EK_LEN].copy_from_slice(&self.ml_kem_ek);
        out[ml_kem_768::EK_LEN..].copy_from_slice(&self.x25519_pk);
        Ok(out)
    }

    /// Returns a 32-byte `BLAKE3` fingerprint for UI/export recipient verification.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("stronghold.pqkem.fingerprint.v1");
        h.update(&self.ml_kem_ek);
        h.update(&self.x25519_pk);
        *h.finalize().as_bytes()
    }
}

/// Hybrid `ML-KEM-768 + X25519` encapsulated ciphertext (`1,120 B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqKemCiphertext {
    ml_kem_ct: Vec<u8>,
    x25519_eph_pk: [u8; 32],
}

impl PqKemCiphertext {
    /// Parses a `1,120`-byte hybrid ciphertext.
    ///
    /// # Errors
    /// Returns [`CryptoError::KemFailed`] if length is invalid.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != PQ_KEM_CT_LEN {
            return Err(CryptoError::KemFailed);
        }
        let ct = bytes
            .get(..ml_kem_768::CT_LEN)
            .ok_or(CryptoError::KemFailed)?
            .to_vec();
        let x25519_eph_pk: [u8; 32] = bytes
            .get(ml_kem_768::CT_LEN..PQ_KEM_CT_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::KemFailed)?;
        Ok(Self {
            ml_kem_ct: ct,
            x25519_eph_pk,
        })
    }

    /// Serializes into canonical `1,120`-byte representation.
    ///
    /// # Errors
    /// Returns [`CryptoError::KemFailed`] if internal slice lengths are invalid.
    pub fn to_bytes(&self) -> Result<[u8; PQ_KEM_CT_LEN], CryptoError> {
        if self.ml_kem_ct.len() != ml_kem_768::CT_LEN {
            return Err(CryptoError::KemFailed);
        }
        let mut out = [0u8; PQ_KEM_CT_LEN];
        out[..ml_kem_768::CT_LEN].copy_from_slice(&self.ml_kem_ct);
        out[ml_kem_768::CT_LEN..].copy_from_slice(&self.x25519_eph_pk);
        Ok(out)
    }
}

/// Secret decapsulation keypair (`ZeroizeOnDrop`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqKemKeypair {
    ml_kem_dk: Vec<u8>,
    x25519_sk: [u8; 32],
    #[zeroize(skip)]
    public: PqKemPublicKey,
}

impl fmt::Debug for PqKemKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PqKemKeypair([REDACTED])")
    }
}

impl PqKemKeypair {
    /// Derives a hybrid `ML-KEM-768 + X25519` keypair deterministically from a 64-byte master seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        let mut xof = blake3::Hasher::new_derive_key("stronghold.pqkem.keygen.v1");
        xof.update(seed);
        let mut expanded = Zeroizing::new([0u8; 96]);
        xof.finalize_xof().fill(&mut *expanded);

        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        let mut x_seed = [0u8; 32];
        d.copy_from_slice(&expanded[..32]);
        z.copy_from_slice(&expanded[32..64]);
        x_seed.copy_from_slice(&expanded[64..96]);

        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
        d.zeroize();
        z.zeroize();

        let x_sk = X25519Secret::from(x_seed);
        x_seed.zeroize();
        let x_pk = X25519Public::from(&x_sk);
        let x25519_sk = x_sk.to_bytes();

        Self {
            ml_kem_dk: dk.into_bytes().to_vec(),
            x25519_sk,
            public: PqKemPublicKey {
                ml_kem_ek: ek.into_bytes().to_vec(),
                x25519_pk: x_pk.to_bytes(),
            },
        }
    }

    #[must_use]
    pub const fn public_key(&self) -> &PqKemPublicKey {
        &self.public
    }
}

struct FixedSeedRng32 {
    bytes: [u8; 32],
    used: bool,
}

impl fips203::RngCore for FixedSeedRng32 {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let _ = self.try_fill_bytes(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fips203::RngError> {
        if self.used || dest.len() != 32 {
            let code = core::num::NonZeroU32::new(1).unwrap_or(core::num::NonZeroU32::MIN);
            return Err(fips203::RngError::from(code));
        }
        dest.copy_from_slice(&self.bytes);
        self.bytes.zeroize();
        self.used = true;
        Ok(())
    }
}

impl fips203::CryptoRng for FixedSeedRng32 {}

fn combine_hybrid_shared_secret(
    pq_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    ml_kem_ct: &[u8],
    ml_kem_ek: &[u8],
    x25519_ct: &[u8; 32],
    x25519_pk: &[u8; 32],
) -> Result<Key32, CryptoError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(pq_ss);
    ikm[32..].copy_from_slice(x25519_ss);

    let mut transcript =
        Vec::with_capacity(ml_kem_ct.len() + ml_kem_ek.len() + 64 + PQ_KEM_DOMAIN.len());
    transcript.extend_from_slice(ml_kem_ct);
    transcript.extend_from_slice(ml_kem_ek);
    transcript.extend_from_slice(x25519_ct);
    transcript.extend_from_slice(x25519_pk);
    transcript.extend_from_slice(PQ_KEM_DOMAIN);

    let hk = Hkdf::<Sha512>::new(None, &*ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&transcript, &mut *out)
        .map_err(|_| CryptoError::KemFailed)?;
    Ok(Key32::from_bytes(*out))
}

/// Encapsulates a fresh 256-bit post-quantum hybrid shared secret to `recipient`.
///
/// # Errors
/// Returns [`CryptoError`] on RNG failure, malformed public key, or non-contributory `X25519` point.
pub fn pq_encapsulate(
    recipient: &PqKemPublicKey,
    rng: &mut dyn Csprng,
) -> Result<(PqKemCiphertext, Key32), CryptoError> {
    let ek_arr: [u8; ml_kem_768::EK_LEN] = recipient
        .ml_kem_ek
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::KemFailed)?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr).map_err(|_| CryptoError::KemFailed)?;

    let mut eph_entropy = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut *eph_entropy)?;

    let mut pq_m = [0u8; 32];
    let mut x_eph_bytes = Zeroizing::new([0u8; 32]);
    pq_m.copy_from_slice(&eph_entropy[..32]);
    x_eph_bytes.copy_from_slice(&eph_entropy[32..64]);

    let mut seed_rng = FixedSeedRng32 {
        bytes: pq_m,
        used: false,
    };
    pq_m.zeroize();

    let (pq_ss, kem_ct) = ek
        .try_encaps_with_rng(&mut seed_rng)
        .map_err(|_| CryptoError::KemFailed)?;
    let pq_ss_bytes = Zeroizing::new(pq_ss.into_bytes());
    let kem_ct_bytes = kem_ct.into_bytes();

    let eph_sk = X25519Secret::from(*x_eph_bytes);
    let eph_pk = X25519Public::from(&eph_sk);
    let peer_pk = X25519Public::from(recipient.x25519_pk);
    let x_shared = eph_sk.diffie_hellman(&peer_pk);
    if !x_shared.was_contributory() {
        return Err(CryptoError::KemFailed);
    }

    let eph_pk_bytes = eph_pk.to_bytes();
    let shared_key = combine_hybrid_shared_secret(
        &pq_ss_bytes,
        x_shared.as_bytes(),
        &kem_ct_bytes,
        &recipient.ml_kem_ek,
        &eph_pk_bytes,
        &recipient.x25519_pk,
    )?;

    Ok((
        PqKemCiphertext {
            ml_kem_ct: kem_ct_bytes.to_vec(),
            x25519_eph_pk: eph_pk_bytes,
        },
        shared_key,
    ))
}

/// Decapsulates a `PqKemCiphertext` into the shared 256-bit `Key32`.
///
/// # Errors
/// Returns [`CryptoError::KemFailed`] if decapsulation or `X25519` contributory check fails.
pub fn pq_decapsulate(
    keypair: &PqKemKeypair,
    ciphertext: &PqKemCiphertext,
) -> Result<Key32, CryptoError> {
    let dk_arr = Zeroizing::new(
        <[u8; ml_kem_768::DK_LEN]>::try_from(keypair.ml_kem_dk.as_slice())
            .map_err(|_| CryptoError::KemFailed)?,
    );
    let ct_arr: [u8; ml_kem_768::CT_LEN] = ciphertext
        .ml_kem_ct
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::KemFailed)?;

    let dk = ml_kem_768::DecapsKey::try_from_bytes(*dk_arr).map_err(|_| CryptoError::KemFailed)?;
    let kem_ct =
        ml_kem_768::CipherText::try_from_bytes(ct_arr).map_err(|_| CryptoError::KemFailed)?;
    let pq_ss = dk.try_decaps(&kem_ct).map_err(|_| CryptoError::KemFailed)?;
    let pq_ss_bytes = Zeroizing::new(pq_ss.into_bytes());

    let x_sk = X25519Secret::from(keypair.x25519_sk);
    let peer_pk = X25519Public::from(ciphertext.x25519_eph_pk);
    let x_shared = x_sk.diffie_hellman(&peer_pk);
    if !x_shared.was_contributory() {
        return Err(CryptoError::KemFailed);
    }

    combine_hybrid_shared_secret(
        &pq_ss_bytes,
        x_shared.as_bytes(),
        &ciphertext.ml_kem_ct,
        &keypair.public.ml_kem_ek,
        &ciphertext.x25519_eph_pk,
        &keypair.public.x25519_pk,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::DeterministicCsprng;

    #[test]
    fn pq_kem_roundtrip_serialization_and_fingerprint() {
        let mut rng = DeterministicCsprng::from_seed([0x71; 32]);
        let kp_a = PqKemKeypair::from_seed(&[0x19; 64]);
        let kp_b = PqKemKeypair::from_seed(&[0x2A; 64]);
        assert_ne!(
            kp_a.public_key().fingerprint(),
            kp_b.public_key().fingerprint()
        );

        let pk_bytes = kp_a.public_key().to_bytes().unwrap();
        assert_eq!(pk_bytes.len(), PQ_KEM_PK_LEN);
        let parsed_pk = PqKemPublicKey::from_bytes(&pk_bytes).unwrap();
        assert_eq!(&parsed_pk, kp_a.public_key());

        let (ct, ss_enc) = pq_encapsulate(&parsed_pk, &mut rng).unwrap();
        let ct_bytes = ct.to_bytes().unwrap();
        assert_eq!(ct_bytes.len(), PQ_KEM_CT_LEN);
        let parsed_ct = PqKemCiphertext::from_bytes(&ct_bytes).unwrap();

        let ss_dec = pq_decapsulate(&kp_a, &parsed_ct).unwrap();
        assert!(ss_enc.ct_eq(&ss_dec));

        let ss_wrong_recipient = pq_decapsulate(&kp_b, &parsed_ct).unwrap();
        assert!(!ss_enc.ct_eq(&ss_wrong_recipient));
    }

    #[test]
    fn pq_kem_rejects_malformed_public_keys_ciphertexts_and_low_order_x25519() {
        let mut rng = DeterministicCsprng::from_seed([0x82; 32]);
        assert!(PqKemPublicKey::from_bytes(&[0u8; 64]).is_err());
        assert!(PqKemCiphertext::from_bytes(&[0u8; 64]).is_err());

        // FIPS 203 ML-KEM-768 modulus check rejects 0xFF-saturated coefficients (>= q = 3329)
        assert!(PqKemPublicKey::from_bytes(&[0xFF; PQ_KEM_PK_LEN]).is_err());

        // All-zero X25519 public key yields non-contributory shared secret -> rejected fail-closed!
        let kp = PqKemKeypair::from_seed(&[0x55; 64]);
        let mut zero_x25519_pk_bytes = kp.public_key().to_bytes().unwrap();
        zero_x25519_pk_bytes[ml_kem_768::EK_LEN..].fill(0);
        let bad_recipient = PqKemPublicKey::from_bytes(&zero_x25519_pk_bytes).unwrap();
        assert_eq!(
            pq_encapsulate(&bad_recipient, &mut rng).unwrap_err(),
            CryptoError::KemFailed
        );

        // Non-contributory all-zero X25519 ephemeral point in ciphertext is rejected on decapsulate
        let (valid_ct, valid_ss) = pq_encapsulate(kp.public_key(), &mut rng).unwrap();
        let mut raw_ct = valid_ct.to_bytes().unwrap();
        raw_ct[ml_kem_768::CT_LEN..].fill(0);
        let low_order_ct = PqKemCiphertext::from_bytes(&raw_ct).unwrap();
        assert_eq!(
            pq_decapsulate(&kp, &low_order_ct).unwrap_err(),
            CryptoError::KemFailed
        );

        // Tampering with ML-KEM ciphertext triggers implicit rejection -> distinct key
        let mut tampered_raw = valid_ct.to_bytes().unwrap();
        tampered_raw[0] ^= 0x55;
        let tampered_ct = PqKemCiphertext::from_bytes(&tampered_raw).unwrap();
        let rejected_ss = pq_decapsulate(&kp, &tampered_ct).unwrap();
        assert!(!valid_ss.ct_eq(&rejected_ss));
    }
}
