//! Headerless `4096 B` Chameleon Two-Slot Manifest (`manifest.bin`).
//!
//! Layout (`4096 B` total, `0` magic bytes, uniform keystream/ciphertext distribution):
//! - `[0..32]`     (`32 B`):   `vault_instance_id`
//! - `[32..44]`    (`12 B`):   `Argon2Params` XOR-masked with `BLAKE3` keystream of `vault_instance_id`
//! - `[44..1324]`  (`1280 B`): `Slot 0` (`32 B` slot_salt + `320 B` PassphraseWrap + `320 B` BiometricWrap + `608 B` chaff)
//! - `[1324..2604]`(`1280 B`): `Slot 1` (`32 B` slot_salt + `320 B` PassphraseWrap + `320 B` BiometricWrap + `608 B` chaff)
//! - `[2604..3820]`(`1216 B`): `PqKemPublicKey` XOR-masked with `BLAKE3` XOF of `vault_instance_id` (or chaff)
//! - `[3820..4096]`(`276 B`):  CSPRNG chaff

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use stronghold_crypto::{
    Argon2Params, Csprng, PQ_KEM_PK_LEN, PqKemKeypair, PqKemPublicKey, derive_composite_key,
    derive_hardware_only_key, open_aead, seal_aead,
};

use crate::StoreError;

/// Exact byte length of `manifest.bin` (`4096 B`).
pub const MANIFEST_BYTES: usize = 4096;

const SLOT_BYTES: usize = 1280;
const WRAP_FRAME_BYTES: usize = 320;
const PAYLOAD_BYTES: usize = 180;
const SEALED_PAYLOAD_BYTES: usize = 24 + PAYLOAD_BYTES + 16; // 220 B <= 320 B

const SLOT0_OFFSET: usize = 44;
const SLOT1_OFFSET: usize = SLOT0_OFFSET + SLOT_BYTES; // 1324
const QDROP_OFFSET: usize = SLOT1_OFFSET + SLOT_BYTES; // 2604
const CHAFF_TAIL_OFFSET: usize = QDROP_OFFSET + PQ_KEM_PK_LEN; // 3820

const _: () = assert!(CHAFF_TAIL_OFFSET < MANIFEST_BYTES);
const _: () = assert!(SEALED_PAYLOAD_BYTES <= WRAP_FRAME_BYTES);

/// Logical role of an unwrapped vault compartment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompartmentRole {
    Primary,
    Decoy,
}

impl CompartmentRole {
    const fn to_byte(self) -> u8 {
        match self {
            Self::Primary => 0xA1,
            Self::Decoy => 0xB2,
        }
    }

    const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0xA1 => Some(Self::Primary),
            0xB2 => Some(Self::Decoy),
            _ => None,
        }
    }
}

/// Secret compartment credentials stored inside an encrypted key slot (`180 B`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SlotPayload {
    #[zeroize(skip)]
    pub role: CompartmentRole,
    /// Hardware silicon key alias index (`0` -> `k0`, `1` -> `k1`).
    pub hw_alias_index: u8,
    /// Whether the "Any Biometric = Silent Duress" trap is armed.
    pub biometric_trap_armed: bool,
    pub vmk: [u8; 32],
    pub index_block_id: [u8; 16],
    pub pq_kem_seed: [u8; 64],
    pub pq_sig_seed: [u8; 64],
}

impl SlotPayload {
    fn encode(&self) -> Zeroizing<[u8; PAYLOAD_BYTES]> {
        let mut buf = Zeroizing::new([0u8; PAYLOAD_BYTES]);
        buf[0] = self.role.to_byte();
        buf[1] = self.hw_alias_index;
        buf[2] = u8::from(self.biometric_trap_armed);
        buf[3] = 1; // internal payload format v1
        buf[4..36].copy_from_slice(&self.vmk);
        buf[36..52].copy_from_slice(&self.index_block_id);
        buf[52..116].copy_from_slice(&self.pq_kem_seed);
        buf[116..180].copy_from_slice(&self.pq_sig_seed);
        buf
    }

    fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        if bytes.len() != PAYLOAD_BYTES || bytes[3] != 1 {
            return Err(StoreError::CorruptFormat("slot_payload_len_or_ver"));
        }
        let role = CompartmentRole::from_byte(bytes[0])
            .ok_or(StoreError::CorruptFormat("slot_role_byte"))?;
        let hw_alias_index = bytes[1];
        if hw_alias_index > 1 {
            return Err(StoreError::CorruptFormat("slot_hw_alias_index"));
        }
        let biometric_trap_armed = bytes[2] != 0;
        let mut vmk = [0u8; 32];
        let mut index_block_id = [0u8; 16];
        let mut pq_kem_seed = [0u8; 64];
        let mut pq_sig_seed = [0u8; 64];
        vmk.copy_from_slice(&bytes[4..36]);
        index_block_id.copy_from_slice(&bytes[36..52]);
        pq_kem_seed.copy_from_slice(&bytes[52..116]);
        pq_sig_seed.copy_from_slice(&bytes[116..180]);
        Ok(Self {
            role,
            hw_alias_index,
            biometric_trap_armed,
            vmk,
            index_block_id,
            pq_kem_seed,
            pq_sig_seed,
        })
    }
}

/// Result of successfully unlocking one of the two slots.
pub struct UnwrappedCompartment {
    pub slot_index: usize,
    pub payload: SlotPayload,
}

fn mask_params(vault_id: &[u8; 32], raw12: &[u8; 12]) -> [u8; 12] {
    let mut xof = blake3::Hasher::new_derive_key("stronghold.manifest.params_mask.v1");
    xof.update(vault_id);
    let mut mask = [0u8; 12];
    xof.finalize_xof().fill(&mut mask);
    for (m, &r) in mask.iter_mut().zip(raw12.iter()) {
        *m ^= r;
    }
    mask
}

fn mask_qdrop_pk(vault_id: &[u8; 32], raw_pk: &[u8; PQ_KEM_PK_LEN]) -> [u8; PQ_KEM_PK_LEN] {
    let mut xof = blake3::Hasher::new_derive_key("stronghold.manifest.qdrop_mask.v1");
    xof.update(vault_id);
    let mut mask = [0u8; PQ_KEM_PK_LEN];
    xof.finalize_xof().fill(&mut mask);
    for (m, &r) in mask.iter_mut().zip(raw_pk.iter()) {
        *m ^= r;
    }
    mask
}

fn build_slot_aad(vault_id: &[u8; 32], slot_index: usize, sub_frame: u8) -> [u8; 52] {
    let mut aad = [0u8; 52];
    aad[..18].copy_from_slice(b"stronghold.slot.v1");
    aad[18..50].copy_from_slice(vault_id);
    aad[50] = u8::try_from(slot_index).unwrap_or(0);
    aad[51] = sub_frame;
    aad
}

/// In-memory wrapper around the `4096 B` raw `manifest.bin` buffer.
#[derive(Clone)]
pub struct ManifestHeader {
    raw: [u8; MANIFEST_BYTES],
}

/// Optional Decoy slot initialization tuple `(payload, decoy_hw_secret, duress_passphrase, bio_hw_secret)`.
pub type DecoySlotConfig<'a> = (
    &'a SlotPayload,
    &'a [u8; 32],
    Option<&'a [u8]>,
    Option<&'a [u8; 32]>,
);

impl ManifestHeader {
    /// Parses an existing `4096 B` `manifest.bin` buffer and validates masked `Argon2Params` bounds.
    ///
    /// # Errors
    /// Returns [`StoreError::CorruptFormat`] if `bytes.len() != 4096` or KDF bounds fail.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StoreError> {
        if bytes.len() != MANIFEST_BYTES {
            return Err(StoreError::CorruptFormat("manifest_not_4096_bytes"));
        }
        let mut raw = [0u8; MANIFEST_BYTES];
        raw.copy_from_slice(bytes);
        let hdr = Self { raw };
        let _ = hdr.argon2_params()?;
        Ok(hdr)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MANIFEST_BYTES] {
        &self.raw
    }

    #[must_use]
    pub fn vault_instance_id(&self) -> [u8; 32] {
        let mut id = [0u8; 32];
        id.copy_from_slice(&self.raw[..32]);
        id
    }

    /// Unmasks and validates the `Argon2Params` stored in `[32..44]`.
    ///
    /// # Errors
    /// Returns [`StoreError`] if unmasked parameters violate safety bounds.
    pub fn argon2_params(&self) -> Result<Argon2Params, StoreError> {
        let vid = self.vault_instance_id();
        let mut masked = [0u8; 12];
        masked.copy_from_slice(&self.raw[32..44]);
        let unmasked = mask_params(&vid, &masked);
        let m_cost_kib = u32::from_be_bytes([unmasked[0], unmasked[1], unmasked[2], unmasked[3]]);
        let t_cost = u32::from_be_bytes([unmasked[4], unmasked[5], unmasked[6], unmasked[7]]);
        let p_cost = u32::from_be_bytes([unmasked[8], unmasked[9], unmasked[10], unmasked[11]]);
        let params = Argon2Params {
            m_cost_kib,
            t_cost,
            p_cost,
        };
        params.validate()?;
        Ok(params)
    }

    /// Initializes a brand-new `4096 B` Chameleon manifest filled completely with CSPRNG chaff first.
    ///
    /// # Errors
    /// Returns [`StoreError`] on KDF/RNG failure.
    #[allow(clippy::too_many_arguments)]
    pub fn initialize_chameleon(
        params: Argon2Params,
        primary_slot_index: usize,
        primary_payload: &SlotPayload,
        primary_hw_secret: &[u8; 32],
        primary_passphrase: &[u8],
        quick_drop_pubkey: &PqKemPublicKey,
        decoy_config: Option<DecoySlotConfig<'_>>,
        rng: &mut dyn Csprng,
    ) -> Result<Self, StoreError> {
        params.validate()?;
        if primary_slot_index > 1 {
            return Err(StoreError::CorruptFormat("slot_index_out_of_range"));
        }
        let mut raw = [0u8; MANIFEST_BYTES];
        rng.fill_bytes(&mut raw)?;

        let mut vid = [0u8; 32];
        vid.copy_from_slice(&raw[..32]);

        let mut p12 = [0u8; 12];
        p12[..4].copy_from_slice(&params.m_cost_kib.to_be_bytes());
        p12[4..8].copy_from_slice(&params.t_cost.to_be_bytes());
        p12[8..12].copy_from_slice(&params.p_cost.to_be_bytes());
        let masked_p = mask_params(&vid, &p12);
        raw[32..44].copy_from_slice(&masked_p);

        let pk_bytes = quick_drop_pubkey.to_bytes()?;
        let masked_pk = mask_qdrop_pk(&vid, &pk_bytes);
        raw[QDROP_OFFSET..QDROP_OFFSET + PQ_KEM_PK_LEN].copy_from_slice(&masked_pk);

        let mut hdr = Self { raw };
        hdr.write_slot(
            primary_slot_index,
            params,
            primary_payload,
            Some((primary_hw_secret, primary_passphrase)),
            None,
            rng,
        )?;

        if let Some((decoy_payload, decoy_hw_secret, decoy_pass, bio_hw_secret)) = decoy_config {
            let decoy_slot_index = 1 - primary_slot_index;
            hdr.write_slot(
                decoy_slot_index,
                params,
                decoy_payload,
                decoy_pass.map(|p| (decoy_hw_secret, p)),
                bio_hw_secret,
                rng,
            )?;
        }

        Ok(hdr)
    }

    fn slot_offset(slot_index: usize) -> Result<usize, StoreError> {
        match slot_index {
            0 => Ok(SLOT0_OFFSET),
            1 => Ok(SLOT1_OFFSET),
            _ => Err(StoreError::CorruptFormat("slot_index_bounds")),
        }
    }

    /// Writes or updates a slot's passphrase and/or biometric wrap sub-frames (`1280 B`).
    ///
    /// # Errors
    /// Returns [`StoreError`] on key derivation or AEAD failure.
    pub fn write_slot(
        &mut self,
        slot_index: usize,
        params: Argon2Params,
        payload: &SlotPayload,
        passphrase_binding: Option<(&[u8; 32], &[u8])>,
        biometric_hw_secret: Option<&[u8; 32]>,
        rng: &mut dyn Csprng,
    ) -> Result<(), StoreError> {
        let base = Self::slot_offset(slot_index)?;
        let vid = self.vault_instance_id();

        let mut slot_buf = [0u8; SLOT_BYTES];
        rng.fill_bytes(&mut slot_buf)?;

        let mut slot_salt = [0u8; 32];
        slot_salt.copy_from_slice(&slot_buf[..32]);
        // Guarantee non-zero salt
        if slot_salt == [0u8; 32] {
            slot_salt[0] = 0x5A;
            slot_buf[0] = 0x5A;
        }

        let encoded_payload = payload.encode();

        if let Some((hw_secret, passphrase)) = passphrase_binding {
            let k_comp = derive_composite_key(hw_secret, passphrase, &slot_salt, params)?;
            let aad = build_slot_aad(&vid, slot_index, 0);
            let sealed = seal_aead(&k_comp, &encoded_payload[..], &aad, rng)?;
            slot_buf[32..32 + SEALED_PAYLOAD_BYTES].copy_from_slice(&sealed);
        }

        if let Some(bio_hw) = biometric_hw_secret {
            let k_bio = derive_hardware_only_key(bio_hw, &slot_salt)?;
            let aad = build_slot_aad(&vid, slot_index, 1);
            let sealed = seal_aead(&k_bio, &encoded_payload[..], &aad, rng)?;
            let bio_off = 32 + WRAP_FRAME_BYTES;
            slot_buf[bio_off..bio_off + SEALED_PAYLOAD_BYTES].copy_from_slice(&sealed);
        }

        self.raw[base..base + SLOT_BYTES].copy_from_slice(&slot_buf);
        Ok(())
    }

    /// Attempts to unlock across both slots (`Slot 0` and `Slot 1`) using `(k0_secret, k1_secret)` and `passphrase`.
    /// Evaluates both slots so slot ordering leaks nothing.
    ///
    /// # Errors
    /// Returns [`StoreError::Crypto`] (`AuthenticationFailed`) if neither slot matches.
    pub fn try_unlock_with_passphrase(
        &self,
        hw_secrets: &[Option<[u8; 32]>; 2],
        passphrase: &[u8],
    ) -> Result<UnwrappedCompartment, StoreError> {
        let params = self.argon2_params()?;
        let vid = self.vault_instance_id();
        let mut matched: Option<UnwrappedCompartment> = None;

        for slot_idx in 0..=1 {
            let base = Self::slot_offset(slot_idx)?;
            let mut slot_salt = [0u8; 32];
            slot_salt.copy_from_slice(&self.raw[base..base + 32]);
            let ct = &self.raw[base + 32..base + 32 + SEALED_PAYLOAD_BYTES];
            let aad = build_slot_aad(&vid, slot_idx, 0);

            for hw_opt in hw_secrets.iter().flatten() {
                if let Ok(k_comp) = derive_composite_key(hw_opt, passphrase, &slot_salt, params)
                    && let Ok(pt) = open_aead(&k_comp, ct, &aad)
                    && let Ok(payload) = SlotPayload::decode(&pt)
                {
                    matched = Some(UnwrappedCompartment {
                        slot_index: slot_idx,
                        payload,
                    });
                }
            }
        }

        matched.ok_or(StoreError::Crypto(
            stronghold_crypto::CryptoError::AuthenticationFailed,
        ))
    }

    /// Unlocks the Decoy slot via the Biometric Honey-Trap hardware secret (`< 5 ms`, no `Argon2id` pause).
    ///
    /// # Errors
    /// Returns [`StoreError::Crypto`] (`AuthenticationFailed`) if no biometric duress slot is armed.
    pub fn try_unlock_biometric_duress(
        &self,
        bio_hw_secrets: &[Option<[u8; 32]>; 2],
    ) -> Result<UnwrappedCompartment, StoreError> {
        let vid = self.vault_instance_id();
        for slot_idx in 0..=1 {
            let base = Self::slot_offset(slot_idx)?;
            let mut slot_salt = [0u8; 32];
            slot_salt.copy_from_slice(&self.raw[base..base + 32]);
            let bio_off = base + 32 + WRAP_FRAME_BYTES;
            let ct = &self.raw[bio_off..bio_off + SEALED_PAYLOAD_BYTES];
            let aad = build_slot_aad(&vid, slot_idx, 1);

            for bio_hw in bio_hw_secrets.iter().flatten() {
                if let Ok(k_bio) = derive_hardware_only_key(bio_hw, &slot_salt)
                    && let Ok(pt) = open_aead(&k_bio, ct, &aad)
                    && let Ok(payload) = SlotPayload::decode(&pt)
                    && payload.role == CompartmentRole::Decoy
                    && payload.biometric_trap_armed
                {
                    return Ok(UnwrappedCompartment {
                        slot_index: slot_idx,
                        payload,
                    });
                }
            }
        }
        Err(StoreError::Crypto(
            stronghold_crypto::CryptoError::AuthenticationFailed,
        ))
    }

    /// Reads and unmasks the `ML-KEM-768 + X25519` public key for Zero-Unlock Quick-Drop.
    ///
    /// # Errors
    /// Returns [`StoreError::Crypto`] (`KemFailed`) if Quick-Drop was wiped (e.g., post-duress chaff).
    pub fn quick_drop_public_key(&self) -> Result<PqKemPublicKey, StoreError> {
        let vid = self.vault_instance_id();
        let mut masked = [0u8; PQ_KEM_PK_LEN];
        masked.copy_from_slice(&self.raw[QDROP_OFFSET..QDROP_OFFSET + PQ_KEM_PK_LEN]);
        let unmasked = mask_qdrop_pk(&vid, &masked);
        Ok(PqKemPublicKey::from_bytes(&unmasked)?)
    }

    /// Permanently overwrites `slot_index_to_shred` with fresh CSPRNG chaff and installs
    /// `replacement_pk` (XOR-masked with `vault_instance_id`) in the Quick-Drop public key region
    /// so post-duress `manifest.bin` always passes `FIPS 203` `ML-KEM-768` modulus checks.
    ///
    /// # Errors
    /// Returns [`StoreError`] on RNG, public key encoding, or slot index failure.
    pub fn shred_slot_and_set_qdrop_pk(
        &mut self,
        slot_index_to_shred: usize,
        replacement_pk: &PqKemPublicKey,
        rng: &mut dyn Csprng,
    ) -> Result<(), StoreError> {
        let base = Self::slot_offset(slot_index_to_shred)?;
        rng.fill_bytes(&mut self.raw[base..base + SLOT_BYTES])?;
        let pk_bytes = replacement_pk.to_bytes()?;
        let masked_pk = mask_qdrop_pk(&self.vault_instance_id(), &pk_bytes);
        self.raw[QDROP_OFFSET..QDROP_OFFSET + PQ_KEM_PK_LEN].copy_from_slice(&masked_pk);
        Ok(())
    }

    /// Permanently overwrites the non-decoy slot with fresh CSPRNG chaff and rotates the Quick-Drop
    /// public key region to a freshly minted throwaway `ML-KEM-768 + X25519` public key whose
    /// secret seed is immediately zeroized and dropped (`quick_drop_public_key().is_ok()` stays `true`).
    ///
    /// # Errors
    /// Returns [`StoreError`] on RNG or slot index failure.
    pub fn shred_slot_and_qdrop(
        &mut self,
        slot_index_to_shred: usize,
        rng: &mut dyn Csprng,
    ) -> Result<(), StoreError> {
        let mut seed = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut *seed)?;
        let throwaway = PqKemKeypair::from_seed(&seed);
        self.shred_slot_and_set_qdrop_pk(slot_index_to_shred, throwaway.public_key(), rng)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use stronghold_crypto::DeterministicCsprng;

    #[test]
    fn manifest_slot_randomization_and_chaff_overwrite() {
        let mut rng = DeterministicCsprng::from_seed([0x88; 32]);
        let pq_kp = PqKemKeypair::from_seed(&[0x17; 64]);
        let hw0 = [0x31; 32];
        let hw1 = [0x32; 32];
        let bio = [0x33; 32];

        for primary_slot in [0usize, 1usize] {
            let primary = SlotPayload {
                role: CompartmentRole::Primary,
                hw_alias_index: 0,
                biometric_trap_armed: true,
                vmk: [0xA1; 32],
                index_block_id: [0x11; 16],
                pq_kem_seed: [0x17; 64],
                pq_sig_seed: [0x28; 64],
            };
            let decoy = SlotPayload {
                role: CompartmentRole::Decoy,
                hw_alias_index: 1,
                biometric_trap_armed: true,
                vmk: [0xB2; 32],
                index_block_id: [0x22; 16],
                pq_kem_seed: [0x39; 64],
                pq_sig_seed: [0x4A; 64],
            };

            let mut hdr = ManifestHeader::initialize_chameleon(
                Argon2Params::FAST_TEST_8MIB,
                primary_slot,
                &primary,
                &hw0,
                b"primary-secret-pass",
                pq_kp.public_key(),
                Some((&decoy, &hw1, Some(b"duress-pin"), Some(&bio))),
                &mut rng,
            )
            .unwrap();
            assert_eq!(hdr.as_bytes().len(), MANIFEST_BYTES);

            let u_prim = hdr
                .try_unlock_with_passphrase(&[Some(hw0), Some(hw1)], b"primary-secret-pass")
                .unwrap();
            assert_eq!(u_prim.slot_index, primary_slot);
            assert_eq!(u_prim.payload.role, CompartmentRole::Primary);

            // Shred Primary slot & rotate Quick-Drop key -> Primary unlock fails, Decoy survives,
            // AND quick_drop_public_key() remains valid FIPS 203 ML-KEM-768 (zero post-duress oracle)!
            let pre_pk = hdr.quick_drop_public_key().unwrap();
            hdr.shred_slot_and_qdrop(primary_slot, &mut rng).unwrap();
            let post_throwaway_pk = hdr.quick_drop_public_key().unwrap();
            assert_ne!(pre_pk, post_throwaway_pk);
            assert!(
                hdr.try_unlock_with_passphrase(&[Some(hw0), Some(hw1)], b"primary-secret-pass")
                    .is_err()
            );

            // Also verify shred_slot_and_set_qdrop_pk installs Decoy's exact ML-KEM-768+X25519 key
            let decoy_kp = PqKemKeypair::from_seed(&[0x39; 64]);
            hdr.shred_slot_and_set_qdrop_pk(primary_slot, decoy_kp.public_key(), &mut rng)
                .unwrap();
            assert_eq!(&hdr.quick_drop_public_key().unwrap(), decoy_kp.public_key());

            let u_decoy = hdr
                .try_unlock_with_passphrase(&[Some(hw0), Some(hw1)], b"duress-pin")
                .unwrap();
            assert_eq!(u_decoy.slot_index, 1 - primary_slot);
            assert_eq!(u_decoy.payload.role, CompartmentRole::Decoy);
            assert!(hdr.try_unlock_biometric_duress(&[Some(bio), None]).is_ok());
        }
    }

    #[test]
    fn manifest_rejects_wrong_size_and_corrupted_argon2_params() {
        assert!(ManifestHeader::from_bytes(&[0u8; 1024]).is_err());
        assert!(ManifestHeader::from_bytes(&[0u8; MANIFEST_BYTES + 16]).is_err());

        let mut rng = DeterministicCsprng::from_seed([0x77; 32]);
        let pq_kp = PqKemKeypair::from_seed(&[0x12; 64]);
        let primary = SlotPayload {
            role: CompartmentRole::Primary,
            hw_alias_index: 0,
            biometric_trap_armed: false,
            vmk: [0x44; 32],
            index_block_id: [0x01; 16],
            pq_kem_seed: [0x12; 64],
            pq_sig_seed: [0x34; 64],
        };
        let hdr = ManifestHeader::initialize_chameleon(
            Argon2Params::FAST_TEST_8MIB,
            0,
            &primary,
            &[0x99; 32],
            b"valid-pass",
            pq_kp.public_key(),
            None,
            &mut rng,
        )
        .unwrap();

        // Corrupt masked Argon2Params bytes [32..44] to out-of-range m_cost_kib = 0
        let vid = hdr.vault_instance_id();
        let bad_masked = mask_params(&vid, &[0u8; 12]);
        let mut tampered = *hdr.as_bytes();
        tampered[32..44].copy_from_slice(&bad_masked);
        assert!(ManifestHeader::from_bytes(&tampered).is_err());
    }
}
