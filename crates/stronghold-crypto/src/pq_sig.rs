//! Post-quantum hybrid digital signatures: NIST `FIPS 204` `ML-DSA-65` + `Ed25519`.
//! Both algorithms must verify over the domain-separated message transcript.

use core::fmt;
use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey, Verifier as _, VerifyingKey,
};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, Csprng};

/// Hybrid `ML-DSA-65 + Ed25519` public verifying key length (`1,952 + 32 = 1,984` bytes).
pub const PQ_VK_LEN: usize = ml_dsa_65::PK_LEN + 32;
/// Hybrid `ML-DSA-65 + Ed25519` signature length (`3,309 + 64 = 3,373` bytes).
pub const PQ_SIG_LEN: usize = ml_dsa_65::SIG_LEN + 64;

const PQ_SIG_CONTEXT: &[u8] = b"stronghold.pqsig.v1";

/// Public verifying key (`ML-DSA-65` `1,952 B` + `Ed25519` `32 B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqVerifyingKey {
    ml_dsa_pk: Vec<u8>,
    ed25519_pk: [u8; 32],
}

impl PqVerifyingKey {
    /// Parses and validates a `1,984`-byte hybrid verifying key.
    ///
    /// # Errors
    /// Returns [`CryptoError::SignatureInvalid`] on malformed key bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != PQ_VK_LEN {
            return Err(CryptoError::SignatureInvalid);
        }
        let pq_arr: [u8; ml_dsa_65::PK_LEN] = bytes
            .get(..ml_dsa_65::PK_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::SignatureInvalid)?;
        let _ = ml_dsa_65::PublicKey::try_from_bytes(pq_arr)
            .map_err(|_| CryptoError::SignatureInvalid)?;
        let ed_arr: [u8; 32] = bytes
            .get(ml_dsa_65::PK_LEN..PQ_VK_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::SignatureInvalid)?;
        let _ = VerifyingKey::from_bytes(&ed_arr).map_err(|_| CryptoError::SignatureInvalid)?;
        Ok(Self {
            ml_dsa_pk: pq_arr.to_vec(),
            ed25519_pk: ed_arr,
        })
    }

    /// Serializes into canonical `1,984`-byte representation.
    ///
    /// # Errors
    /// Returns [`CryptoError::SignatureInvalid`] if internal lengths are invalid.
    pub fn to_bytes(&self) -> Result<[u8; PQ_VK_LEN], CryptoError> {
        if self.ml_dsa_pk.len() != ml_dsa_65::PK_LEN {
            return Err(CryptoError::SignatureInvalid);
        }
        let mut out = [0u8; PQ_VK_LEN];
        out[..ml_dsa_65::PK_LEN].copy_from_slice(&self.ml_dsa_pk);
        out[ml_dsa_65::PK_LEN..].copy_from_slice(&self.ed25519_pk);
        Ok(out)
    }

    /// Verifies that **both** `ML-DSA-65` and `Ed25519` signatures are valid over `(domain, message)`.
    ///
    /// # Errors
    /// Returns [`CryptoError::SignatureInvalid`] if either signature check fails.
    pub fn verify(
        &self,
        domain: &[u8],
        message: &[u8],
        sig: &PqSignature,
    ) -> Result<(), CryptoError> {
        let transcript = build_transcript(domain, message);
        let pq_pk_arr: [u8; ml_dsa_65::PK_LEN] = self
            .ml_dsa_pk
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::SignatureInvalid)?;
        let pq_sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig
            .ml_dsa_sig
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::SignatureInvalid)?;
        let ed_sig_arr: [u8; 64] = sig
            .ed25519_sig
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::SignatureInvalid)?;

        let pq_pk = ml_dsa_65::PublicKey::try_from_bytes(pq_pk_arr)
            .map_err(|_| CryptoError::SignatureInvalid)?;
        if !pq_pk.verify(&transcript, &pq_sig_arr, PQ_SIG_CONTEXT) {
            return Err(CryptoError::SignatureInvalid);
        }

        let ed_vk = VerifyingKey::from_bytes(&self.ed25519_pk)
            .map_err(|_| CryptoError::SignatureInvalid)?;
        let ed_sig = EdSignature::from_bytes(&ed_sig_arr);
        ed_vk
            .verify(&transcript, &ed_sig)
            .map_err(|_| CryptoError::SignatureInvalid)
    }
}

/// Hybrid `ML-DSA-65 + Ed25519` signature (`3,373 B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqSignature {
    ml_dsa_sig: Vec<u8>,
    ed25519_sig: Vec<u8>,
}

impl PqSignature {
    /// Parses a `3,373`-byte hybrid signature.
    ///
    /// # Errors
    /// Returns [`CryptoError::SignatureInvalid`] if length != `3,373`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != PQ_SIG_LEN {
            return Err(CryptoError::SignatureInvalid);
        }
        Ok(Self {
            ml_dsa_sig: bytes[..ml_dsa_65::SIG_LEN].to_vec(),
            ed25519_sig: bytes[ml_dsa_65::SIG_LEN..].to_vec(),
        })
    }

    /// Serializes into canonical `3,373`-byte representation.
    ///
    /// # Errors
    /// Returns [`CryptoError::SignatureInvalid`] if internal lengths are invalid.
    pub fn to_bytes(&self) -> Result<[u8; PQ_SIG_LEN], CryptoError> {
        if self.ml_dsa_sig.len() != ml_dsa_65::SIG_LEN || self.ed25519_sig.len() != 64 {
            return Err(CryptoError::SignatureInvalid);
        }
        let mut out = [0u8; PQ_SIG_LEN];
        out[..ml_dsa_65::SIG_LEN].copy_from_slice(&self.ml_dsa_sig);
        out[ml_dsa_65::SIG_LEN..].copy_from_slice(&self.ed25519_sig);
        Ok(out)
    }
}

/// Dual signing keypair (`ZeroizeOnDrop`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqSigningKeypair {
    ml_dsa_sk: Vec<u8>,
    ed25519_sk: [u8; 32],
    #[zeroize(skip)]
    verifying: PqVerifyingKey,
}

impl fmt::Debug for PqSigningKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PqSigningKeypair([REDACTED])")
    }
}

struct DsaRngBridge<'a> {
    rng: &'a mut dyn Csprng,
    failed: bool,
}

impl fips204::RngCore for DsaRngBridge<'_> {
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
        if self.rng.fill_bytes(dest).is_err() {
            self.failed = true;
            dest.zeroize();
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fips204::RngError> {
        if self.rng.fill_bytes(dest).is_err() {
            self.failed = true;
            dest.zeroize();
            let code = core::num::NonZeroU32::new(1).unwrap_or(core::num::NonZeroU32::MIN);
            return Err(fips204::RngError::from(code));
        }
        Ok(())
    }
}

impl fips204::CryptoRng for DsaRngBridge<'_> {}

fn build_transcript(domain: &[u8], message: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(PQ_SIG_CONTEXT);
    h.update((domain.len() as u32).to_be_bytes());
    h.update(domain);
    h.update((message.len() as u64).to_be_bytes());
    h.update(message);
    h.finalize().into()
}

impl PqSigningKeypair {
    /// Deterministically derives an `ML-DSA-65 + Ed25519` signing keypair from a 64-byte master seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        let mut xof = blake3::Hasher::new_derive_key("stronghold.pqsig.keygen.v1");
        xof.update(seed);
        let mut expanded = Zeroizing::new([0u8; 64]);
        xof.finalize_xof().fill(&mut *expanded);

        let mut pq_seed = Zeroizing::new([0u8; 32]);
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        pq_seed.copy_from_slice(&expanded[..32]);
        ed_seed.copy_from_slice(&expanded[32..64]);

        let (pq_pk, pq_sk) = ml_dsa_65::KG::keygen_from_seed(&pq_seed);
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let ed_vk = ed_sk.verifying_key();

        Self {
            ml_dsa_sk: pq_sk.into_bytes().to_vec(),
            ed25519_sk: ed_sk.to_bytes(),
            verifying: PqVerifyingKey {
                ml_dsa_pk: pq_pk.into_bytes().to_vec(),
                ed25519_pk: ed_vk.to_bytes(),
            },
        }
    }

    #[must_use]
    pub const fn verifying_key(&self) -> &PqVerifyingKey {
        &self.verifying
    }

    /// Produces a hedged `ML-DSA-65 + Ed25519` composite signature over `(domain, message)`.
    ///
    /// # Errors
    /// Returns [`CryptoError`] on RNG or signing failure.
    pub fn sign(
        &self,
        domain: &[u8],
        message: &[u8],
        rng: &mut dyn Csprng,
    ) -> Result<PqSignature, CryptoError> {
        let transcript = build_transcript(domain, message);
        let pq_sk_arr = Zeroizing::new(
            <[u8; ml_dsa_65::SK_LEN]>::try_from(self.ml_dsa_sk.as_slice())
                .map_err(|_| CryptoError::SignatureInvalid)?,
        );
        let pq_sk = ml_dsa_65::PrivateKey::try_from_bytes(*pq_sk_arr)
            .map_err(|_| CryptoError::SignatureInvalid)?;
        let mut bridge = DsaRngBridge { rng, failed: false };
        let pq_sig = pq_sk
            .try_sign_with_rng(&mut bridge, &transcript, PQ_SIG_CONTEXT)
            .map_err(|_| CryptoError::SignatureInvalid)?;
        if bridge.failed {
            return Err(CryptoError::EntropyUnavailable);
        }

        let ed_sk = SigningKey::from_bytes(&self.ed25519_sk);
        let ed_sig = ed_sk.sign(&transcript);

        Ok(PqSignature {
            ml_dsa_sig: pq_sig.to_vec(),
            ed25519_sig: ed_sig.to_bytes().to_vec(),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{
        Argon2Params, DeterministicCsprng, derive_composite_key, open_aead, pq_decapsulate,
        pq_encapsulate, seal_aead,
    };

    #[test]
    fn composite_kdf_aead_pq_kem_and_pq_sig_roundtrip_and_tamper_reject() {
        let mut rng = DeterministicCsprng::from_seed([0x42; 32]);
        let hw = [0x11; 32];
        let salt = [0x22; 32];
        let k1 = derive_composite_key(
            &hw,
            b"correct horse battery staple",
            &salt,
            Argon2Params::FAST_TEST_8MIB,
        )
        .unwrap();
        let k2 = derive_composite_key(
            &hw,
            b"wrong passphrase",
            &salt,
            Argon2Params::FAST_TEST_8MIB,
        )
        .unwrap();
        assert!(!k1.ct_eq(&k2));

        let ct = seal_aead(&k1, b"top secret source list", b"aad-v1", &mut rng).unwrap();
        assert_eq!(
            &*open_aead(&k1, &ct, b"aad-v1").unwrap(),
            b"top secret source list"
        );
        assert!(open_aead(&k2, &ct, b"aad-v1").is_err());
        assert!(open_aead(&k1, &ct, b"wrong-aad").is_err());

        // Post-quantum ML-KEM-768 + X25519 roundtrip
        let mut kem_seed = [0u8; 64];
        rng.fill_bytes(&mut kem_seed).unwrap();
        let kem_kp = crate::PqKemKeypair::from_seed(&kem_seed);
        let (kem_ct, ss_sender) = pq_encapsulate(kem_kp.public_key(), &mut rng).unwrap();
        let ss_receiver = pq_decapsulate(&kem_kp, &kem_ct).unwrap();
        assert!(ss_sender.ct_eq(&ss_receiver));

        // Post-quantum ML-DSA-65 + Ed25519 roundtrip & single-component tamper failure
        let mut sig_seed = [0u8; 64];
        rng.fill_bytes(&mut sig_seed).unwrap();
        let sig_kp = PqSigningKeypair::from_seed(&sig_seed);
        let sig = sig_kp
            .sign(b"export.v1", b"dead-drop-archive", &mut rng)
            .unwrap();
        sig_kp
            .verifying_key()
            .verify(b"export.v1", b"dead-drop-archive", &sig)
            .unwrap();
        assert!(
            sig_kp
                .verifying_key()
                .verify(b"export.v1", b"tampered", &sig)
                .is_err()
        );

        let mut raw_sig = sig.to_bytes().unwrap();
        // Flip 1 bit in ML-DSA-65 portion -> fails
        raw_sig[10] ^= 0x01;
        let bad_pq = PqSignature::from_bytes(&raw_sig).unwrap();
        assert!(
            sig_kp
                .verifying_key()
                .verify(b"export.v1", b"dead-drop-archive", &bad_pq)
                .is_err()
        );

        // Restore ML-DSA-65 bit, flip 1 bit in Ed25519 portion -> fails
        raw_sig[10] ^= 0x01;
        raw_sig[PQ_SIG_LEN - 1] ^= 0x01;
        let bad_ed = PqSignature::from_bytes(&raw_sig).unwrap();
        assert!(
            sig_kp
                .verifying_key()
                .verify(b"export.v1", b"dead-drop-archive", &bad_ed)
                .is_err()
        );
    }

    #[test]
    fn pq_sig_domain_framing_and_malformed_key_rejection() {
        let mut rng = DeterministicCsprng::from_seed([0x67; 32]);
        let kp = PqSigningKeypair::from_seed(&[0x93; 64]);

        // Length-prefixed domain framing prevents ("ab", "c") == ("a", "bc") ambiguity
        let sig = kp.sign(b"ab", b"c", &mut rng).unwrap();
        kp.verifying_key().verify(b"ab", b"c", &sig).unwrap();
        assert!(kp.verifying_key().verify(b"a", b"bc", &sig).is_err());

        let vk_bytes = kp.verifying_key().to_bytes().unwrap();
        assert_eq!(vk_bytes.len(), PQ_VK_LEN);
        let parsed_vk = PqVerifyingKey::from_bytes(&vk_bytes).unwrap();
        parsed_vk.verify(b"ab", b"c", &sig).unwrap();

        assert!(PqVerifyingKey::from_bytes(&[0u8; 100]).is_err());
        assert!(PqSignature::from_bytes(&[0u8; 100]).is_err());
    }
}
