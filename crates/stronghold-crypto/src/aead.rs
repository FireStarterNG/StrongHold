//! `XChaCha20-Poly1305` (`256-bit` key, `192-bit` random nonce, `128-bit` tag) authenticated encryption.

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use zeroize::Zeroizing;

use crate::{CryptoError, Csprng, Key32};

/// `XChaCha20-Poly1305` nonce size in bytes (`192 bits`).
pub const NONCE_LEN: usize = 24;
/// `Poly1305` authentication tag size in bytes (`128 bits`).
pub const TAG_LEN: usize = 16;

/// Encrypts `plaintext` with `XChaCha20-Poly1305`, returning `nonce_24B || ciphertext || tag_16B`.
///
/// # Errors
/// Returns [`CryptoError`] if `key` is all-zero, `rng` fails, or AEAD sealing fails.
pub fn seal_aead(
    key: &Key32,
    plaintext: &[u8],
    aad: &[u8],
    rng: &mut dyn Csprng,
) -> Result<Vec<u8>, CryptoError> {
    if key.is_all_zero() {
        return Err(CryptoError::InvalidParameter("zero_aead_key"));
    }
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce)?;

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let ct = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let mut framed = Vec::with_capacity(NONCE_LEN + ct.len());
    framed.extend_from_slice(&nonce);
    framed.extend_from_slice(&ct);
    Ok(framed)
}

/// Authenticates and decrypts `nonce_24B || ciphertext || tag_16B` under `key` and `aad`.
///
/// # Errors
/// Returns [`CryptoError::AuthenticationFailed`] if truncated, tampered, or decrypted with the wrong key/AAD.
pub fn open_aead(
    key: &Key32,
    framed_ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if key.is_all_zero() {
        return Err(CryptoError::InvalidParameter("zero_aead_key"));
    }
    if framed_ciphertext.len() < NONCE_LEN + TAG_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }
    let nonce: [u8; NONCE_LEN] = framed_ciphertext
        .get(..NONCE_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or(CryptoError::AuthenticationFailed)?;
    let body = framed_ciphertext
        .get(NONCE_LEN..)
        .ok_or(CryptoError::AuthenticationFailed)?;

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let pt = cipher
        .decrypt((&nonce).into(), Payload { msg: body, aad })
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::DeterministicCsprng;

    #[test]
    fn aead_roundtrip_and_empty_plaintext() {
        let mut rng = DeterministicCsprng::from_seed([0x12; 32]);
        let key = Key32::from_bytes([0xAB; 32]);

        let empty_ct = seal_aead(&key, b"", b"empty-aad", &mut rng).unwrap();
        assert_eq!(empty_ct.len(), NONCE_LEN + TAG_LEN);
        let empty_pt = open_aead(&key, &empty_ct, b"empty-aad").unwrap();
        assert!(empty_pt.is_empty());

        let msg = b"StrongHold XChaCha20-Poly1305 page payload";
        let ct = seal_aead(&key, msg, b"page-aad", &mut rng).unwrap();
        let pt = open_aead(&key, &ct, b"page-aad").unwrap();
        assert_eq!(pt.as_slice(), msg);
    }

    #[test]
    fn aead_rejects_bitflips_aad_mismatch_and_truncation() {
        let mut rng = DeterministicCsprng::from_seed([0x34; 32]);
        let key = Key32::from_bytes([0xCD; 32]);
        let wrong_key = Key32::from_bytes([0xCE; 32]);
        let ct = seal_aead(&key, b"authenticated secret record", b"aad-1", &mut rng).unwrap();

        // Nonce bitflip
        let mut bad_nonce = ct.clone();
        bad_nonce[0] ^= 0x01;
        assert_eq!(
            open_aead(&key, &bad_nonce, b"aad-1").unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // Ciphertext body bitflip
        let mut bad_body = ct.clone();
        bad_body[NONCE_LEN + 3] ^= 0x80;
        assert_eq!(
            open_aead(&key, &bad_body, b"aad-1").unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // Poly1305 tag bitflip
        let mut bad_tag = ct.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x01;
        assert_eq!(
            open_aead(&key, &bad_tag, b"aad-1").unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // Wrong AAD, wrong key, and truncated frame
        assert!(open_aead(&key, &ct, b"aad-2").is_err());
        assert!(open_aead(&wrong_key, &ct, b"aad-1").is_err());
        assert!(open_aead(&key, &ct[..NONCE_LEN + TAG_LEN - 1], b"aad-1").is_err());
    }

    #[test]
    fn aead_rejects_all_zero_key() {
        let mut rng = DeterministicCsprng::from_seed([0x56; 32]);
        let zero_key = Key32::from_bytes([0u8; 32]);
        assert_eq!(
            seal_aead(&zero_key, b"data", b"aad", &mut rng).unwrap_err(),
            CryptoError::InvalidParameter("zero_aead_key")
        );
        assert_eq!(
            open_aead(&zero_key, &[0xAA; NONCE_LEN + TAG_LEN], b"aad").unwrap_err(),
            CryptoError::InvalidParameter("zero_aead_key")
        );
    }
}
