//! Quantum-Safe `.shvault` Dead-Drop / Portable Export Archive (`ML-KEM-768 + X25519` + `ML-DSA-65 + Ed25519`).
//!
//! Enables a user to export an encrypted, post-quantum signed archive of selected items
//! (or the active compartment) before crossing a border where Biometric Duress may be triggered.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use stronghold_crypto::{
    Argon2Params, Csprng, Key32, PqKemCiphertext, PqKemKeypair, PqKemPublicKey, PqSignature,
    PqSigningKeypair, PqVerifyingKey, derive_export_passphrase_key, derive_subkey, open_aead,
    pq_decapsulate, pq_encapsulate, seal_aead,
};
use stronghold_store::ItemKind;

use crate::CoreError;

const SHVAULT_SIG_DOMAIN: &[u8] = b"stronghold.shvault.bundle.v1";
const SHVAULT_AEAD_AAD: &[u8] = b"stronghold.shvault.aead.v1";

/// One exported item inside the encrypted `.shvault` payload.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ExportedItemRecord {
    #[zeroize(skip)]
    pub kind: ItemKind,
    pub title: String,
    pub subtitle: String,
    pub tags: Vec<String>,
    pub mime_type: String,
    pub created_at_unix: u64,
    pub data: Vec<u8>,
}

/// Wire envelope of a `.shvault` post-quantum dead-drop archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShVaultArchive {
    pub version: u16,
    /// Optional `ML-KEM-768 + X25519` encapsulation wrapping the bundle key to a recipient public key.
    pub pq_kem_wrap: Option<(PqKemCiphertext, Vec<u8>)>,
    /// Optional `Argon2id` passphrase wrap `(salt_32B, params, wrapped_bundle_key)`.
    pub passphrase_wrap: Option<([u8; 32], Argon2Params, Vec<u8>)>,
    /// `XChaCha20-Poly1305` ciphertext of `Vec<ExportedItemRecord>`.
    pub payload_ciphertext: Vec<u8>,
    /// Sender's `ML-DSA-65 + Ed25519` verifying key (`1,984 B`).
    pub sender_verifying_key: PqVerifyingKey,
    /// Dual post-quantum signature (`3,373 B`) over `(version || payload_ciphertext_blake3)`.
    pub signature: PqSignature,
}

fn compute_bundle_digest(version: u16, ciphertext: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("stronghold.shvault.digest.v1");
    h.update(&version.to_be_bytes());
    h.update(ciphertext);
    *h.finalize().as_bytes()
}

/// Seals `items` into a signed post-quantum `.shvault` archive serialized as bytes.
///
/// Requires at least one of `recipient_pq_pk` or `export_passphrase`.
///
/// # Errors
/// Returns [`CoreError`] if neither recipient key nor passphrase is supplied, or crypto fails.
pub fn create_shvault_archive(
    items: &[ExportedItemRecord],
    sender_sig_kp: &PqSigningKeypair,
    recipient_pq_pk: Option<&PqKemPublicKey>,
    export_passphrase: Option<&[u8]>,
    kdf_params: Argon2Params,
    rng: &mut dyn Csprng,
) -> Result<Vec<u8>, CoreError> {
    let has_pass = export_passphrase.is_some_and(|p| !p.is_empty());
    if recipient_pq_pk.is_none() && !has_pass {
        return Err(CoreError::InvalidInput(
            "shvault_requires_recipient_pubkey_or_passphrase",
        ));
    }

    let mut bundle_key_raw = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *bundle_key_raw)?;
    if *bundle_key_raw == [0u8; 32] {
        bundle_key_raw[0] = 0x4D;
    }
    let bundle_key = Key32::from_bytes(*bundle_key_raw);

    let plain_json = Zeroizing::new(
        serde_json::to_vec(items).map_err(|_| CoreError::InvalidInput("shvault_encode"))?,
    );
    let payload_ciphertext = seal_aead(&bundle_key, &plain_json, SHVAULT_AEAD_AAD, rng)?;

    let pq_kem_wrap = if let Some(pk) = recipient_pq_pk {
        let (kem_ct, shared) = pq_encapsulate(pk, rng)?;
        let wrap_key = derive_subkey(&shared, b"shvault", "pq_wrap")?;
        let wrapped = seal_aead(&wrap_key, bundle_key.as_bytes(), b"shvault.pq.key.v1", rng)?;
        Some((kem_ct, wrapped))
    } else {
        None
    };

    let passphrase_wrap = if let Some(pass) = export_passphrase.filter(|p| !p.is_empty()) {
        let mut salt = [0u8; 32];
        rng.fill_bytes(&mut salt)?;
        if salt == [0u8; 32] {
            salt[0] = 0x3C;
        }
        let pass_key = derive_export_passphrase_key(pass, &salt, kdf_params)?;
        let wrapped = seal_aead(&pass_key, bundle_key.as_bytes(), b"shvault.pw.key.v1", rng)?;
        Some((salt, kdf_params, wrapped))
    } else {
        None
    };

    let digest = compute_bundle_digest(1, &payload_ciphertext);
    let signature = sender_sig_kp.sign(SHVAULT_SIG_DOMAIN, &digest, rng)?;

    let archive = ShVaultArchive {
        version: 1,
        pq_kem_wrap,
        passphrase_wrap,
        payload_ciphertext,
        sender_verifying_key: sender_sig_kp.verifying_key().clone(),
        signature,
    };
    serde_json::to_vec(&archive).map_err(|_| CoreError::InvalidInput("shvault_outer_encode"))
}

/// Verifies the dual `ML-DSA-65 + Ed25519` signature on a `.shvault` archive and unseals its items.
///
/// # Errors
/// Returns [`CoreError`] on tampered signature, wrong PQ key/passphrase, or malformed archive.
pub fn open_shvault_archive(
    archive_bytes: &[u8],
    recipient_kem_kp: Option<&PqKemKeypair>,
    export_passphrase: Option<&[u8]>,
) -> Result<Vec<ExportedItemRecord>, CoreError> {
    let archive: ShVaultArchive = serde_json::from_slice(archive_bytes)
        .map_err(|_| CoreError::InvalidInput("shvault_outer_decode"))?;
    if archive.version != 1 {
        return Err(CoreError::InvalidInput("shvault_unsupported_version"));
    }

    // Verify dual ML-DSA-65 + Ed25519 post-quantum signature BEFORE attempting decryption!
    let digest = compute_bundle_digest(archive.version, &archive.payload_ciphertext);
    archive
        .sender_verifying_key
        .verify(SHVAULT_SIG_DOMAIN, &digest, &archive.signature)?;

    let mut unwrapped_bundle_key: Option<Key32> = None;

    if let (Some((kem_ct, wrapped)), Some(kp)) = (&archive.pq_kem_wrap, recipient_kem_kp)
        && let Ok(shared) = pq_decapsulate(kp, kem_ct)
        && let Ok(wrap_key) = derive_subkey(&shared, b"shvault", "pq_wrap")
        && let Ok(raw) = open_aead(&wrap_key, wrapped, b"shvault.pq.key.v1")
        && let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice())
    {
        unwrapped_bundle_key = Some(Key32::from_bytes(arr));
    }

    if unwrapped_bundle_key.is_none()
        && let (Some((salt, params, wrapped)), Some(pass)) =
            (&archive.passphrase_wrap, export_passphrase)
        && let Ok(pass_key) = derive_export_passphrase_key(pass, salt, *params)
        && let Ok(raw) = open_aead(&pass_key, wrapped, b"shvault.pw.key.v1")
        && let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice())
    {
        unwrapped_bundle_key = Some(Key32::from_bytes(arr));
    }

    let bundle_key = unwrapped_bundle_key.ok_or(CoreError::Unauthorized)?;
    let plain_json = open_aead(&bundle_key, &archive.payload_ciphertext, SHVAULT_AEAD_AAD)?;
    serde_json::from_slice(&plain_json).map_err(|_| CoreError::InvalidInput("shvault_items_decode"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use stronghold_crypto::DeterministicCsprng;

    fn sample_records() -> Vec<ExportedItemRecord> {
        vec![ExportedItemRecord {
            kind: ItemKind::Note,
            title: "Border Dead-Drop".to_owned(),
            subtitle: "Encrypted Archive".to_owned(),
            tags: vec!["dead-drop".to_owned()],
            mime_type: "text/markdown".to_owned(),
            created_at_unix: 1_710_000_000,
            data: b"Quantum-safe dead-drop payload".to_vec(),
        }]
    }

    #[test]
    fn shvault_pq_kem_and_passphrase_dual_wrap_roundtrip() {
        let mut rng = DeterministicCsprng::from_seed([0xA4; 32]);
        let sender_sig = PqSigningKeypair::from_seed(&[0x11; 64]);
        let recipient_kem = PqKemKeypair::from_seed(&[0x22; 64]);
        let wrong_kem = PqKemKeypair::from_seed(&[0x33; 64]);
        let items = sample_records();

        // Must reject archive creation with neither recipient key nor passphrase
        assert!(
            create_shvault_archive(
                &items,
                &sender_sig,
                None,
                None,
                Argon2Params::FAST_TEST_8MIB,
                &mut rng
            )
            .is_err()
        );

        let bundle = create_shvault_archive(
            &items,
            &sender_sig,
            Some(recipient_kem.public_key()),
            Some("portable-passphrase-🔑".as_bytes()),
            Argon2Params::FAST_TEST_8MIB,
            &mut rng,
        )
        .unwrap();

        // Decrypt via recipient ML-KEM-768 + X25519 keypair alone (no passphrase)
        let opened_by_pq = open_shvault_archive(&bundle, Some(&recipient_kem), None).unwrap();
        assert_eq!(opened_by_pq.len(), 1);
        assert_eq!(opened_by_pq[0].data, b"Quantum-safe dead-drop payload");

        // Decrypt via export passphrase alone (no PQ keypair)
        let opened_by_pw =
            open_shvault_archive(&bundle, None, Some("portable-passphrase-🔑".as_bytes())).unwrap();
        assert_eq!(opened_by_pw.len(), 1);
        assert_eq!(opened_by_pw[0].title, "Border Dead-Drop");

        // Wrong PQ key + wrong passphrase fails with Unauthorized
        assert!(matches!(
            open_shvault_archive(&bundle, Some(&wrong_kem), Some(b"wrong-pass")),
            Err(CoreError::Unauthorized)
        ));
    }

    #[test]
    fn shvault_rejects_ciphertext_tamper_and_signature_bitflips() {
        let mut rng = DeterministicCsprng::from_seed([0xB5; 32]);
        let sender_sig = PqSigningKeypair::from_seed(&[0x44; 64]);
        let recipient_kem = PqKemKeypair::from_seed(&[0x55; 64]);
        let items = sample_records();

        let bundle = create_shvault_archive(
            &items,
            &sender_sig,
            Some(recipient_kem.public_key()),
            None,
            Argon2Params::FAST_TEST_8MIB,
            &mut rng,
        )
        .unwrap();

        // Tamper 1 bit in payload_ciphertext -> rejected by ML-DSA-65 + Ed25519 pre-decrypt signature check
        let mut bad_ct: ShVaultArchive = serde_json::from_slice(&bundle).unwrap();
        bad_ct.payload_ciphertext[0] ^= 0x01;
        let bad_ct_bytes = serde_json::to_vec(&bad_ct).unwrap();
        assert!(open_shvault_archive(&bad_ct_bytes, Some(&recipient_kem), None).is_err());

        // Tamper 1 bit in ML-DSA-65 half of dual signature -> rejected
        let mut bad_pq_sig: ShVaultArchive = serde_json::from_slice(&bundle).unwrap();
        let mut sig_bytes = bad_pq_sig.signature.to_bytes().unwrap();
        sig_bytes[5] ^= 0x01;
        bad_pq_sig.signature = PqSignature::from_bytes(&sig_bytes).unwrap();
        let bad_pq_bytes = serde_json::to_vec(&bad_pq_sig).unwrap();
        assert!(open_shvault_archive(&bad_pq_bytes, Some(&recipient_kem), None).is_err());

        // Restore ML-DSA-65 bit, tamper 1 bit in Ed25519 half of dual signature -> rejected
        sig_bytes[5] ^= 0x01;
        sig_bytes[sig_bytes.len() - 2] ^= 0x01;
        let mut bad_ed_sig: ShVaultArchive = serde_json::from_slice(&bundle).unwrap();
        bad_ed_sig.signature = PqSignature::from_bytes(&sig_bytes).unwrap();
        let bad_ed_bytes = serde_json::to_vec(&bad_ed_sig).unwrap();
        assert!(open_shvault_archive(&bad_ed_bytes, Some(&recipient_kem), None).is_err());
    }
}
