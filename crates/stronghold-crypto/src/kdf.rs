//! Memory-hard `Argon2id` + hardware secret `HKDF-SHA-512` composite key schedule.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{CryptoError, Key32};

const COMPOSITE_DOMAIN: &[u8] = b"stronghold.composite.v1";
const HW_ONLY_DOMAIN: &[u8] = b"stronghold.hw_duress.v1";
const EXPORT_KDF_DOMAIN: &[u8] = b"stronghold.export_kdf.v1";

/// Bounded `Argon2id` memory-hard parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    /// Memory size in KiB (`8_192..=262_144`).
    pub m_cost_kib: u32,
    /// Iterations (`1..=10`).
    pub t_cost: u32,
    /// Lanes (`1..=4`).
    pub p_cost: u32,
}

impl Argon2Params {
    /// Standard mobile counter-forensic floor (`128 MiB`, `t = 3`, `p = 1`).
    pub const STANDARD_128MIB: Self = Self {
        m_cost_kib: 131_072,
        t_cost: 3,
        p_cost: 1,
    };

    /// Low-RAM mobile floor (`64 MiB`, `t = 4`, `p = 1`) for devices with `<= 4 GiB` RAM.
    pub const LOW_RAM_64MIB: Self = Self {
        m_cost_kib: 65_536,
        t_cost: 4,
        p_cost: 1,
    };

    /// Fast bounded profile (`8 MiB`, `t = 1`, `p = 1`) for fast integration tests.
    pub const FAST_TEST_8MIB: Self = Self {
        m_cost_kib: 8_192,
        t_cost: 1,
        p_cost: 1,
    };

    /// Validates parameter safety bounds to block malformed-header OOM or degenerate KDFs.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidParameter`] if parameters fall outside bounds.
    pub const fn validate(self) -> Result<(), CryptoError> {
        if self.m_cost_kib < 8_192 || self.m_cost_kib > 262_144 {
            return Err(CryptoError::InvalidParameter("argon2_m_cost_bounds"));
        }
        if self.t_cost < 1 || self.t_cost > 10 {
            return Err(CryptoError::InvalidParameter("argon2_t_cost_bounds"));
        }
        if self.p_cost < 1 || self.p_cost > 4 {
            return Err(CryptoError::InvalidParameter("argon2_p_cost_bounds"));
        }
        Ok(())
    }
}

/// Allocates a caller-owned `Zeroizing<Vec<argon2::Block>>` scratchpad (`params.block_count()`)
/// so the entire `128 MiB` (or `64 MiB`) Argon2id memory arena is zeroed before deallocation.
fn stretch_argon2id_zeroized(
    params: Argon2Params,
    passphrase: &[u8],
    salt: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    let block_count = argon_params.block_count();
    let mut arena: Zeroizing<Vec<argon2::Block>> = Zeroizing::new(Vec::new());
    arena
        .try_reserve_exact(block_count)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    arena.resize_with(block_count, argon2::Block::default);

    let mut output = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params)
        .hash_password_into_with_memory(passphrase, salt, &mut *output, &mut arena)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(output)
}

/// Derives `K_composite = HKDF-SHA-512(s_hw || Argon2id(K_user, slot_salt), slot_salt, "stronghold.composite.v1")`.
///
/// # Errors
/// Returns [`CryptoError`] if `hw_secret` is all-zero, `passphrase` is empty, or `params` are invalid.
pub fn derive_composite_key(
    hw_secret: &[u8; 32],
    passphrase: &[u8],
    slot_salt: &[u8; 32],
    params: Argon2Params,
) -> Result<Key32, CryptoError> {
    params.validate()?;
    if bool::from(hw_secret.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::InvalidParameter("zero_hw_secret"));
    }
    if passphrase.is_empty() {
        return Err(CryptoError::InvalidParameter("empty_passphrase"));
    }
    if bool::from(slot_salt.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::InvalidParameter("zero_slot_salt"));
    }

    let user_derived = stretch_argon2id_zeroized(params, passphrase, slot_salt)?;

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(hw_secret);
    ikm[32..].copy_from_slice(&*user_derived);

    let hk = Hkdf::<Sha512>::new(Some(slot_salt), &*ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(COMPOSITE_DOMAIN, &mut *out)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(Key32::from_bytes(*out))
}

/// Derives the biometric-duress decoy slot key `HKDF-SHA-512(s_bio_hw, slot_salt, "stronghold.hw_duress.v1")`.
///
/// # Errors
/// Returns [`CryptoError`] if `bio_hw_secret` or `slot_salt` is all-zero.
pub fn derive_hardware_only_key(
    bio_hw_secret: &[u8; 32],
    slot_salt: &[u8; 32],
) -> Result<Key32, CryptoError> {
    if bool::from(bio_hw_secret.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::InvalidParameter("zero_bio_hw_secret"));
    }
    if bool::from(slot_salt.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::InvalidParameter("zero_slot_salt"));
    }
    let hk = Hkdf::<Sha512>::new(Some(slot_salt), bio_hw_secret);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(HW_ONLY_DOMAIN, &mut *out)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(Key32::from_bytes(*out))
}

/// Derives an offline `.shvault` export key from an export passphrase via `Argon2id` + `HKDF-SHA-512`.
///
/// # Errors
/// Returns [`CryptoError`] on empty passphrase, all-zero salt, or invalid `Argon2Params`.
pub fn derive_export_passphrase_key(
    passphrase: &[u8],
    export_salt: &[u8; 32],
    params: Argon2Params,
) -> Result<Key32, CryptoError> {
    params.validate()?;
    if passphrase.is_empty() {
        return Err(CryptoError::InvalidParameter("empty_export_passphrase"));
    }
    if bool::from(export_salt.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::InvalidParameter("zero_export_salt"));
    }
    let stretched = stretch_argon2id_zeroized(params, passphrase, export_salt)?;

    let hk = Hkdf::<Sha512>::new(Some(export_salt), &*stretched);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(EXPORT_KDF_DOMAIN, &mut *out)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(Key32::from_bytes(*out))
}

/// Derives a domain-separated 256-bit subkey from a parent 256-bit key (`VMK` -> index/blob subkeys).
///
/// # Errors
/// Returns [`CryptoError`] if `parent` is all-zero or HKDF expansion fails.
pub fn derive_subkey(
    parent: &Key32,
    salt: &[u8],
    domain_label: &str,
) -> Result<Key32, CryptoError> {
    if parent.is_all_zero() {
        return Err(CryptoError::InvalidParameter("zero_parent_key"));
    }
    let hk = Hkdf::<Sha512>::new(Some(salt), parent.as_bytes());
    let mut info = Vec::with_capacity(14 + domain_label.len());
    info.extend_from_slice(b"stronghold.v1.");
    info.extend_from_slice(domain_label.as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *out)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(Key32::from_bytes(*out))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn argon2_params_bounds_validation_rejects_out_of_range() {
        assert!(Argon2Params::STANDARD_128MIB.validate().is_ok());
        assert!(Argon2Params::LOW_RAM_64MIB.validate().is_ok());
        assert!(Argon2Params::FAST_TEST_8MIB.validate().is_ok());

        assert!(
            Argon2Params {
                m_cost_kib: 4_096,
                t_cost: 3,
                p_cost: 1
            }
            .validate()
            .is_err()
        );
        assert!(
            Argon2Params {
                m_cost_kib: 524_288,
                t_cost: 3,
                p_cost: 1
            }
            .validate()
            .is_err()
        );
        assert!(
            Argon2Params {
                m_cost_kib: 8_192,
                t_cost: 0,
                p_cost: 1
            }
            .validate()
            .is_err()
        );
        assert!(
            Argon2Params {
                m_cost_kib: 8_192,
                t_cost: 11,
                p_cost: 1
            }
            .validate()
            .is_err()
        );
        assert!(
            Argon2Params {
                m_cost_kib: 8_192,
                t_cost: 1,
                p_cost: 0
            }
            .validate()
            .is_err()
        );
        assert!(
            Argon2Params {
                m_cost_kib: 8_192,
                t_cost: 1,
                p_cost: 5
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn distinct_emoji_utf8_passphrases_derive_distinct_keys() {
        let hw = [0x42; 32];
        let salt = [0x7B; 32];
        let params = Argon2Params::FAST_TEST_8MIB;

        let k_fire = derive_composite_key(&hw, "🔥🔥🔥🔥".as_bytes(), &salt, params).unwrap();
        let k_grin = derive_composite_key(&hw, "😀😀😀😀".as_bytes(), &salt, params).unwrap();
        let k_mixed = derive_composite_key(&hw, "pässwörd🔑🔥".as_bytes(), &salt, params).unwrap();
        assert!(!k_fire.ct_eq(&k_grin));
        assert!(!k_fire.ct_eq(&k_mixed));
        assert!(!k_grin.ct_eq(&k_mixed));

        let exp_fire = derive_export_passphrase_key("🔥🔥🔥🔥".as_bytes(), &salt, params).unwrap();
        let exp_grin = derive_export_passphrase_key("😀😀😀😀".as_bytes(), &salt, params).unwrap();
        assert!(!exp_fire.ct_eq(&exp_grin));
        assert!(!exp_fire.ct_eq(&k_fire));

        // Zero secrets, empty passphrases, and zero salts are rejected fail-closed
        assert!(derive_composite_key(&[0u8; 32], b"valid", &salt, params).is_err());
        assert!(derive_composite_key(&hw, b"", &salt, params).is_err());
        assert!(derive_composite_key(&hw, b"valid", &[0u8; 32], params).is_err());
        assert!(derive_export_passphrase_key(b"", &salt, params).is_err());
        assert!(derive_export_passphrase_key(b"valid", &[0u8; 32], params).is_err());
    }

    #[test]
    fn zeroized_arena_128mib_kdf_stretch_deterministic() {
        let hw = [0x91; 32];
        let salt = [0x3C; 32];
        let arena_128mib_one_pass = Argon2Params {
            m_cost_kib: 131_072,
            t_cost: 1,
            p_cost: 1,
        };
        let d1 = derive_composite_key(
            &hw,
            b"arena-128mib-zeroize-check",
            &salt,
            arena_128mib_one_pass,
        )
        .unwrap();
        let d2 = derive_composite_key(
            &hw,
            b"arena-128mib-zeroize-check",
            &salt,
            arena_128mib_one_pass,
        )
        .unwrap();
        assert!(d1.ct_eq(&d2));
        assert!(!d1.is_all_zero());
    }

    #[test]
    fn domain_separation_composite_vs_hw_duress_vs_subkeys() {
        let secret = [0x5E; 32];
        let salt = [0xA9; 32];
        let k_hw_duress = derive_hardware_only_key(&secret, &salt).unwrap();
        assert!(derive_hardware_only_key(&[0u8; 32], &salt).is_err());
        assert!(derive_hardware_only_key(&secret, &[0u8; 32]).is_err());

        let sub_idx = derive_subkey(&k_hw_duress, &salt, "catalog.index").unwrap();
        let sub_dek = derive_subkey(&k_hw_duress, &salt, "item.dek_wrap").unwrap();
        assert!(!sub_idx.ct_eq(&sub_dek));
        assert!(!sub_idx.ct_eq(&k_hw_duress));
        assert!(derive_subkey(&Key32::from_bytes([0u8; 32]), &salt, "catalog.index").is_err());
    }
}
