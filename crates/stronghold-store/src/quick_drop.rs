//! Zero-Unlock Post-Quantum Quick-Drop (`ML-KEM-768 + X25519`).
//!
//! Seals urgent items while the vault is locked into uniform `<hex32>.blk` `4096 B`-multiple files
//! with masked `ML-KEM-768 + X25519` headers so Quick-Drop blocks have zero distinguishing magic bytes
//! or filename prefixes on flash.

use std::fs::File;
use std::io::Read as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use stronghold_crypto::{
    Csprng, PQ_KEM_CT_LEN, PqKemCiphertext, PqKemKeypair, PqKemPublicKey, pq_decapsulate,
    pq_encapsulate,
};

use crate::{
    ItemKind, MAX_IN_RAM_GET_BYTES, MAX_ITEM_PAYLOAD_BYTES, PAGE_BYTES, PAGE_DATA_CAP, StoreError,
    block_path, decode_pages, encode_pages, verify_first_page_only, write_synced,
};

/// Exact on-disk byte ceiling enforced symmetrically by [`seal_quick_drop_block`],
/// [`seal_quick_drop_chunked_v2`], and [`try_open_quick_drop_block`] (`64 MiB + 4 MiB = 68 MiB`).
pub const MAX_QUICK_DROP_BLOCK_BYTES: u64 = MAX_IN_RAM_GET_BYTES + (4 * 1024 * 1024);

/// Computes the exact on-disk `.blk` byte size (`4096 B` masked KEM preamble + `N * 4096 B` AEAD pages)
/// for a serialized Quick-Drop JSON payload of `serialized_len` bytes.
#[must_use]
pub const fn encoded_quick_drop_block_bytes(serialized_len: usize) -> Option<u64> {
    let payload_pages = if serialized_len == 0 {
        1usize
    } else {
        serialized_len.div_ceil(PAGE_DATA_CAP)
    };
    let Some(total_pages) = payload_pages.checked_add(1) else {
        return None;
    };
    (total_pages as u64).checked_mul(PAGE_BYTES as u64)
}

/// Decrypted contents of a legacy/inline pending Quick-Drop item (`v1`, `<= 64 MiB`) swept during Primary Vault unlock.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct QuickDropPayload {
    #[zeroize(skip)]
    pub kind: ItemKind,
    pub title: String,
    pub subtitle: String,
    pub tags: Vec<String>,
    pub mime_type: String,
    pub created_at_unix: u64,
    pub data: Vec<u8>,
}

/// Chunked Quick-Drop `v2` header (`<= 2 GiB`) referencing pre-encrypted `4 MiB` `.blk` segments
/// under `raw_dek` so Primary unlock sweeps `2 GiB` drops in `O(1)` metadata time (`< 5 ms`, zero re-encryption).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct QuickDropChunkedV2 {
    pub version: u8,
    #[zeroize(skip)]
    pub kind: ItemKind,
    pub title: String,
    pub subtitle: String,
    pub tags: Vec<String>,
    pub mime_type: String,
    pub created_at_unix: u64,
    pub size_bytes: u64,
    pub raw_dek: [u8; 32],
    pub chunk_blocks: Vec<[u8; 16]>,
    #[serde(default)]
    pub search_body: String,
}

/// Decapsulated Quick-Drop record (`InlineV1` backward-compatible or `ChunkedV2` streaming).
pub enum OpenedQuickDrop {
    InlineV1(QuickDropPayload),
    ChunkedV2(QuickDropChunkedV2),
}

fn mask_qdrop_ct(
    vault_id: &[u8; 32],
    block_id: &[u8; 16],
    raw_ct: &[u8; PQ_KEM_CT_LEN],
) -> [u8; PQ_KEM_CT_LEN] {
    let mut xof = blake3::Hasher::new_derive_key("stronghold.qdrop.ct_mask.v1");
    xof.update(vault_id);
    xof.update(block_id);
    let mut mask = [0u8; PQ_KEM_CT_LEN];
    xof.finalize_xof().fill(&mut mask);
    for (m, &r) in mask.iter_mut().zip(raw_ct.iter()) {
        *m ^= r;
    }
    mask
}

/// Seals a `QuickDropPayload` under `recipient_pk` (`ML-KEM-768 + X25519`) into a `4096 B`-aligned `.blk` file.
///
/// The first `4096 B` preamble frame holds `[0..1120]` XOR-masked `PqKemCiphertext` + `[1120..4096]` CSPRNG chaff,
/// followed by `N >= 1` headerless `4096 B` `XChaCha20-Poly1305` pages encrypted under the hybrid shared secret.
///
/// # Errors
/// Returns [`StoreError`] if `payload.data.len() > 64 MiB` or PQ encapsulation/I/O fails.
pub fn seal_quick_drop_block(
    store_dir: &Path,
    vault_id: &[u8; 32],
    recipient_pk: &PqKemPublicKey,
    payload: &QuickDropPayload,
    rng: &mut dyn Csprng,
) -> Result<[u8; 16], StoreError> {
    let data_len = payload.data.len() as u64;
    if data_len > MAX_ITEM_PAYLOAD_BYTES {
        return Err(StoreError::PayloadTooLarge);
    }
    if data_len > MAX_IN_RAM_GET_BYTES {
        return Err(StoreError::RequiresStreamingAccess);
    }

    let serialized = Zeroizing::new(
        serde_json::to_vec(payload).map_err(|_| StoreError::CorruptFormat("qdrop_json_encode"))?,
    );
    let Some(expected_disk_bytes) = encoded_quick_drop_block_bytes(serialized.len()) else {
        return Err(StoreError::PayloadTooLarge);
    };
    if expected_disk_bytes > MAX_QUICK_DROP_BLOCK_BYTES {
        return Err(StoreError::PayloadTooLarge);
    }

    let mut block_id = [0u8; 16];
    rng.fill_bytes(&mut block_id)?;
    while block_path(store_dir, &block_id).exists() {
        rng.fill_bytes(&mut block_id)?;
    }

    let (kem_ct, pq_shared_key) = pq_encapsulate(recipient_pk, rng)?;
    let kem_ct_bytes = kem_ct.to_bytes()?;
    let masked_ct = mask_qdrop_ct(vault_id, &block_id, &kem_ct_bytes);

    let mut preamble = [0u8; PAGE_BYTES];
    rng.fill_bytes(&mut preamble)?;
    preamble[..PQ_KEM_CT_LEN].copy_from_slice(&masked_ct);

    let encrypted_pages = encode_pages(&pq_shared_key, vault_id, &block_id, &serialized, rng)?;

    let mut full_file = Vec::with_capacity(PAGE_BYTES + encrypted_pages.len());
    full_file.extend_from_slice(&preamble);
    full_file.extend_from_slice(&encrypted_pages);
    if (full_file.len() as u64) > MAX_QUICK_DROP_BLOCK_BYTES {
        return Err(StoreError::PayloadTooLarge);
    }

    write_synced(&block_path(store_dir, &block_id), &full_file)?;
    Ok(block_id)
}

/// Seals a `QuickDropChunkedV2` header under `recipient_pk` (`ML-KEM-768 + X25519`) into a
/// `4096 B`-aligned `.blk` file using the identical masked preamble + `encode_pages` envelope.
///
/// # Errors
/// Returns [`StoreError`] if `header.version != 2`, `header.size_bytes > 2 GiB`, `chunk_blocks` is empty,
/// or PQ encapsulation/I/O fails.
pub fn seal_quick_drop_chunked_v2(
    store_dir: &Path,
    vault_id: &[u8; 32],
    recipient_pk: &PqKemPublicKey,
    header: &QuickDropChunkedV2,
    rng: &mut dyn Csprng,
) -> Result<[u8; 16], StoreError> {
    if header.version != 2 {
        return Err(StoreError::CorruptFormat("qdrop_v2_version"));
    }
    if header.size_bytes > MAX_ITEM_PAYLOAD_BYTES {
        return Err(StoreError::PayloadTooLarge);
    }
    if header.chunk_blocks.is_empty() {
        return Err(StoreError::CorruptFormat("qdrop_v2_empty_chunks"));
    }

    let serialized = Zeroizing::new(
        serde_json::to_vec(header)
            .map_err(|_| StoreError::CorruptFormat("qdrop_v2_json_encode"))?,
    );
    let Some(expected_disk_bytes) = encoded_quick_drop_block_bytes(serialized.len()) else {
        return Err(StoreError::PayloadTooLarge);
    };
    if expected_disk_bytes > MAX_QUICK_DROP_BLOCK_BYTES {
        return Err(StoreError::PayloadTooLarge);
    }

    let mut block_id = [0u8; 16];
    rng.fill_bytes(&mut block_id)?;
    while block_path(store_dir, &block_id).exists() {
        rng.fill_bytes(&mut block_id)?;
    }

    let (kem_ct, pq_shared_key) = pq_encapsulate(recipient_pk, rng)?;
    let kem_ct_bytes = kem_ct.to_bytes()?;
    let masked_ct = mask_qdrop_ct(vault_id, &block_id, &kem_ct_bytes);

    let mut preamble = [0u8; PAGE_BYTES];
    rng.fill_bytes(&mut preamble)?;
    preamble[..PQ_KEM_CT_LEN].copy_from_slice(&masked_ct);

    let encrypted_pages = encode_pages(&pq_shared_key, vault_id, &block_id, &serialized, rng)?;

    let mut full_file = Vec::with_capacity(PAGE_BYTES + encrypted_pages.len());
    full_file.extend_from_slice(&preamble);
    full_file.extend_from_slice(&encrypted_pages);
    if (full_file.len() as u64) > MAX_QUICK_DROP_BLOCK_BYTES {
        return Err(StoreError::PayloadTooLarge);
    }

    write_synced(&block_path(store_dir, &block_id), &full_file)?;
    Ok(block_id)
}

/// Attempts to decapsulate and authenticate an unindexed `.blk` file as a Quick-Drop (`InlineV1` or `ChunkedV2`).
///
/// Reads ONLY the first `8,192 B` (`4096 B` masked KEM preamble + `4096 B` AEAD page `0`) and calls
/// [`verify_first_page_only`] before reading the remaining file, rejecting `4 MiB` Quick-Drop payload
/// chunks, Decoy blocks, and chaff blocks in microseconds with only `8 KiB` read I/O.
///
/// # Errors
/// Returns [`StoreError`] if the block is not a valid Quick-Drop for `keypair`.
pub fn try_open_quick_drop_block(
    store_dir: &Path,
    vault_id: &[u8; 32],
    block_id: &[u8; 16],
    keypair: &PqKemKeypair,
) -> Result<OpenedQuickDrop, StoreError> {
    let mut f = File::open(block_path(store_dir, block_id)).map_err(|_| StoreError::Io)?;
    let file_len = f.metadata().map_err(|_| StoreError::Io)?.len();
    let min_bytes = (PAGE_BYTES * 2) as u64;
    if file_len < min_bytes
        || !file_len.is_multiple_of(PAGE_BYTES as u64)
        || file_len > MAX_QUICK_DROP_BLOCK_BYTES
    {
        return Err(StoreError::CorruptFormat("qdrop_size_bounds"));
    }

    let mut probe = [0u8; PAGE_BYTES * 2];
    f.read_exact(&mut probe).map_err(|_| StoreError::Io)?;

    let mut masked_ct = [0u8; PQ_KEM_CT_LEN];
    masked_ct.copy_from_slice(&probe[..PQ_KEM_CT_LEN]);
    let ct_bytes = mask_qdrop_ct(vault_id, block_id, &masked_ct);
    let kem_ct = PqKemCiphertext::from_bytes(&ct_bytes)?;
    let pq_shared_key = pq_decapsulate(keypair, &kem_ct)?;

    let cipher_bytes_u64 = file_len - (PAGE_BYTES as u64);
    let total_pages = u32::try_from(cipher_bytes_u64 / (PAGE_BYTES as u64))
        .map_err(|_| StoreError::CorruptFormat("qdrop_page_count_overflow"))?;

    verify_first_page_only(
        &pq_shared_key,
        vault_id,
        block_id,
        &probe[PAGE_BYTES..],
        total_pages,
    )?;

    let cipher_len = usize::try_from(cipher_bytes_u64)
        .map_err(|_| StoreError::CorruptFormat("qdrop_cipher_len_overflow"))?;
    let mut cipher_pages = vec![0u8; cipher_len];
    cipher_pages[..PAGE_BYTES].copy_from_slice(&probe[PAGE_BYTES..]);
    if cipher_len > PAGE_BYTES {
        f.read_exact(&mut cipher_pages[PAGE_BYTES..])
            .map_err(|_| StoreError::Io)?;
    }

    let plain = decode_pages(&pq_shared_key, vault_id, block_id, &cipher_pages)?;
    if let Ok(v2) = serde_json::from_slice::<QuickDropChunkedV2>(&plain)
        && v2.version == 2
    {
        return Ok(OpenedQuickDrop::ChunkedV2(v2));
    }
    serde_json::from_slice::<QuickDropPayload>(&plain)
        .map(OpenedQuickDrop::InlineV1)
        .map_err(|_| StoreError::CorruptFormat("qdrop_json_decode"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{
        CompartmentRole, ManifestHeader, STREAM_CHUNK_PLAIN_MAX, SlotPayload, VaultCatalog,
        index::MAX_ITEM_PAYLOAD_BYTES, list_block_ids, shred_and_unlink, shred_complement_blocks,
    };
    use std::collections::BTreeSet;
    use std::fs;
    use std::time::Instant;
    use stronghold_crypto::{Argon2Params, DeterministicCsprng, Key32, OsCsprng};

    #[test]
    fn chameleon_manifest_pages_qdrop_and_complement_duress_shred_roundtrip() {
        let _ = MAX_ITEM_PAYLOAD_BYTES;
        let tmp =
            std::env::temp_dir().join(format!("stronghold_store_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x99; 32]);
        let mut kem_seed = [0u8; 64];
        rng.fill_bytes(&mut kem_seed).unwrap();
        let pq_kp = PqKemKeypair::from_seed(&kem_seed);

        let primary_payload = SlotPayload {
            role: CompartmentRole::Primary,
            hw_alias_index: 0,
            biometric_trap_armed: true,
            vmk: [0xA5; 32],
            index_block_id: [0x10; 16],
            pq_kem_seed: kem_seed,
            pq_sig_seed: [0x33; 64],
        };
        let decoy_payload = SlotPayload {
            role: CompartmentRole::Decoy,
            hw_alias_index: 1,
            biometric_trap_armed: true,
            vmk: [0xB6; 32],
            index_block_id: [0x20; 16],
            pq_kem_seed: [0x44; 64],
            pq_sig_seed: [0x55; 64],
        };

        let hw0 = [0x71; 32];
        let hw1 = [0x72; 32];
        let bio_hw = [0x73; 32];

        let mut hdr = ManifestHeader::initialize_chameleon(
            Argon2Params::FAST_TEST_8MIB,
            1, // Primary placed in Slot 1, Decoy in Slot 0!
            &primary_payload,
            &hw0,
            b"journalist-real-passphrase",
            pq_kp.public_key(),
            Some((&decoy_payload, &hw1, Some(b"123456"), Some(&bio_hw))),
            &mut rng,
        )
        .unwrap();

        // Zero SQLite or ASCII magic markers in manifest.bin
        assert!(
            !hdr.as_bytes()
                .windows(6)
                .any(|w| w == b"SQLite" || w == b"strong")
        );

        let vid = hdr.vault_instance_id();
        let primary_vmk = Key32::from_bytes([0xA5; 32]);
        let decoy_vmk = Key32::from_bytes([0xB6; 32]);

        let mut primary_cat = VaultCatalog::new();
        primary_cat
            .put_item(
                &tmp,
                &vid,
                &[0x10; 16],
                &primary_vmk,
                None,
                ItemKind::Note,
                "Confidential Source Alpha".to_owned(),
                "Harbor Investigation".to_owned(),
                vec!["whistleblower".to_owned()],
                "text/markdown".to_owned(),
                b"Meeting coordinates and ledger evidence",
                1_700_000_000,
                &mut rng,
            )
            .unwrap();

        let mut decoy_cat = VaultCatalog::new();
        decoy_cat
            .put_item(
                &tmp,
                &vid,
                &[0x20; 16],
                &decoy_vmk,
                None,
                ItemKind::Note,
                "Grocery & Packing List".to_owned(),
                "Personal".to_owned(),
                vec!["travel".to_owned()],
                "text/plain".to_owned(),
                b"Coffee, chargers, train ticket PDF",
                1_700_000_010,
                &mut rng,
            )
            .unwrap();

        // Drop an item while LOCKED using only manifest's PQ public key!
        let qdrop_pk = hdr.quick_drop_public_key().unwrap();
        let qdrop_blk = seal_quick_drop_block(
            &tmp,
            &vid,
            &qdrop_pk,
            &QuickDropPayload {
                kind: ItemKind::Note,
                title: "Border Checkpoint Plate".to_owned(),
                subtitle: "Quick-Drop".to_owned(),
                tags: vec!["urgent".to_owned()],
                mime_type: "text/plain".to_owned(),
                created_at_unix: 1_700_000_050,
                data: b"Urgent field observation".to_vec(),
            },
            &mut rng,
        )
        .unwrap();

        let recovered_qdrop = try_open_quick_drop_block(&tmp, &vid, &qdrop_blk, &pq_kp).unwrap();
        match recovered_qdrop {
            OpenedQuickDrop::InlineV1(v1) => assert_eq!(v1.title, "Border Checkpoint Plate"),
            OpenedQuickDrop::ChunkedV2(_) => unreachable!("expected InlineV1"),
        }

        // Trigger Biometric Honey-Trap Duress!
        let unwrapped_decoy = hdr
            .try_unlock_biometric_duress(&[Some(bio_hw), None])
            .unwrap();
        assert_eq!(unwrapped_decoy.payload.role, CompartmentRole::Decoy);

        let primary_slot_to_shred = 1 - unwrapped_decoy.slot_index;
        hdr.shred_slot_and_qdrop(primary_slot_to_shred, &mut rng)
            .unwrap();

        let keep = decoy_cat.live_block_set(unwrapped_decoy.payload.index_block_id);
        let shredded_count = shred_complement_blocks(&tmp, &keep, &mut rng).unwrap();
        assert!(shredded_count >= 3); // Primary index + Primary item chunk + Quick-Drop block all shredded!

        // Post-duress: real passphrase + real hw0 fails completely, and only Decoy blocks remain!
        assert!(
            hdr.try_unlock_with_passphrase(&[Some(hw0), Some(hw1)], b"journalist-real-passphrase")
                .is_err()
        );
        let remaining: BTreeSet<[u8; 16]> = list_block_ids(&tmp).unwrap().into_iter().collect();
        assert_eq!(remaining, keep);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn quick_drop_chunked_v2_8kib_fast_probe_and_sub_50ms_window_shred_on_12mib_blocks() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_qdrop_v2_shred_bench_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x88; 32]);
        let mut kem_seed = [0u8; 64];
        rng.fill_bytes(&mut kem_seed).unwrap();
        let pq_kp = PqKemKeypair::from_seed(&kem_seed);
        let vid = [0x42; 32];
        let raw_dek = [0x79; 32];
        let dek = Key32::from_bytes(raw_dek);

        // Write 3 x 4 MiB streamed payload chunks (12 MiB total encrypted data)
        let chunk_plain = vec![0x6D; STREAM_CHUNK_PLAIN_MAX];
        let mut chunk_ids = Vec::with_capacity(3);
        for _ in 0..3 {
            let cid = VaultCatalog::write_encrypted_stream_block(
                &tmp,
                &vid,
                &dek,
                &chunk_plain,
                &mut rng,
            )
            .unwrap();
            // 8 KiB fast-probe in try_open_quick_drop_block MUST reject 4 MiB payload blocks cleanly!
            assert!(try_open_quick_drop_block(&tmp, &vid, &cid, &pq_kp).is_err());
            chunk_ids.push(cid);
        }

        let header = QuickDropChunkedV2 {
            version: 2,
            kind: ItemKind::Document,
            title: "Checkpoint Dashcam.mp4".to_owned(),
            subtitle: "PQ Quick-Drop v2".to_owned(),
            tags: vec!["urgent".to_owned(), "video".to_owned()],
            mime_type: "video/mp4".to_owned(),
            created_at_unix: 1_700_200_000,
            size_bytes: (3 * STREAM_CHUNK_PLAIN_MAX) as u64,
            raw_dek,
            chunk_blocks: chunk_ids.clone(),
            search_body: String::new(),
        };
        let hdr_blk =
            seal_quick_drop_chunked_v2(&tmp, &vid, pq_kp.public_key(), &header, &mut rng).unwrap();

        match try_open_quick_drop_block(&tmp, &vid, &hdr_blk, &pq_kp).unwrap() {
            OpenedQuickDrop::ChunkedV2(v2) => {
                assert_eq!(v2.version, 2);
                assert_eq!(v2.title, "Checkpoint Dashcam.mp4");
                assert_eq!(v2.size_bytes, (3 * STREAM_CHUNK_PLAIN_MAX) as u64);
                assert_eq!(v2.raw_dek, raw_dek);
                assert_eq!(v2.chunk_blocks, chunk_ids);
            }
            OpenedQuickDrop::InlineV1(_) => unreachable!("expected ChunkedV2"),
        }

        // Write 1 decoy block to keep, then benchmark shred_complement_blocks over 12 MiB + header
        let decoy_keep_id = [0xFE; 16];
        write_synced(&block_path(&tmp, &decoy_keep_id), &[0x11; PAGE_BYTES]).unwrap();
        let mut keep = BTreeSet::new();
        keep.insert(decoy_keep_id);

        let mut os_rng = OsCsprng;
        let t0 = Instant::now();
        let shredded = shred_complement_blocks(&tmp, &keep, &mut os_rng).unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(shredded, 4); // 3 x 4 MiB chunks + 1 Quick-Drop v2 header
        assert!(
            elapsed.as_millis() < 50,
            "64 KiB window complement shred took {} ms (expected < 50 ms)",
            elapsed.as_millis()
        );
        assert_eq!(list_block_ids(&tmp).unwrap(), vec![decoy_keep_id]);

        // Also verify single large-file shred_and_unlink (< 50 ms)
        let big_single =
            VaultCatalog::write_encrypted_stream_block(&tmp, &vid, &dek, &chunk_plain, &mut rng)
                .unwrap();
        let single_path = block_path(&tmp, &big_single);
        let t1 = Instant::now();
        shred_and_unlink(&single_path, &mut os_rng).unwrap();
        assert!(t1.elapsed().as_millis() < 50);
        assert!(!single_path.exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn quick_drop_inline_v1_writer_enforces_exact_on_disk_reader_bound() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_qdrop_v1_writer_bound_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x7A; 32]);
        let mut kem_seed = [0u8; 64];
        rng.fill_bytes(&mut kem_seed).unwrap();
        let pq_kp = PqKemKeypair::from_seed(&kem_seed);
        let vid = [0x3C; 32];

        // Exact payload-page capacity under `MAX_QUICK_DROP_BLOCK_BYTES` (1 preamble page + 17,407 AEAD pages).
        let max_payload_pages = usize::try_from(MAX_QUICK_DROP_BLOCK_BYTES / (PAGE_BYTES as u64))
            .unwrap()
            .checked_sub(1)
            .unwrap();
        let max_serialized_len = max_payload_pages * PAGE_DATA_CAP;
        assert_eq!(
            encoded_quick_drop_block_bytes(0),
            Some((2 * PAGE_BYTES) as u64)
        );
        assert_eq!(
            encoded_quick_drop_block_bytes(PAGE_DATA_CAP),
            Some((2 * PAGE_BYTES) as u64)
        );
        assert_eq!(
            encoded_quick_drop_block_bytes(PAGE_DATA_CAP + 1),
            Some((3 * PAGE_BYTES) as u64)
        );
        assert_eq!(
            encoded_quick_drop_block_bytes(max_serialized_len),
            Some(MAX_QUICK_DROP_BLOCK_BYTES)
        );
        assert_eq!(
            encoded_quick_drop_block_bytes(max_serialized_len + 1),
            Some(MAX_QUICK_DROP_BLOCK_BYTES + (PAGE_BYTES as u64))
        );

        // 1. A 20 MiB binary `data` buffer (`<= 64 MiB` single-buffer cap) whose decimal JSON array
        //    expands past `MAX_QUICK_DROP_BLOCK_BYTES` must fail closed before writing to disk.
        let expanded_binary = QuickDropPayload {
            kind: ItemKind::Document,
            title: "ExpandedJsonBinary.bin".to_owned(),
            subtitle: String::new(),
            tags: Vec::new(),
            mime_type: "application/octet-stream".to_owned(),
            created_at_unix: 1_700_300_000,
            data: vec![0xFF; 20 * 1024 * 1024],
        };
        assert!(matches!(
            seal_quick_drop_block(&tmp, &vid, pq_kp.public_key(), &expanded_binary, &mut rng),
            Err(StoreError::PayloadTooLarge)
        ));
        assert!(list_block_ids(&tmp).unwrap().is_empty());

        // 2. Construct an InlineV1 payload whose serialized JSON hits `max_serialized_len` to the byte:
        //    writer accepts it (`== MAX_QUICK_DROP_BLOCK_BYTES` on disk) and reader reopens it cleanly.
        let mut exact_payload = QuickDropPayload {
            kind: ItemKind::Note,
            title: "ExactCeiling".to_owned(),
            subtitle: String::new(),
            tags: Vec::new(),
            mime_type: "text/plain".to_owned(),
            created_at_unix: 1_700_300_001,
            data: Vec::new(),
        };
        let base_json_len = serde_json::to_vec(&exact_payload).unwrap().len();
        let pad_len = max_serialized_len - base_json_len;
        exact_payload.subtitle = "a".repeat(pad_len);
        assert_eq!(
            serde_json::to_vec(&exact_payload).unwrap().len(),
            max_serialized_len
        );

        let exact_blk =
            seal_quick_drop_block(&tmp, &vid, pq_kp.public_key(), &exact_payload, &mut rng)
                .unwrap();
        let disk_len = fs::metadata(block_path(&tmp, &exact_blk)).unwrap().len();
        assert_eq!(disk_len, MAX_QUICK_DROP_BLOCK_BYTES);

        match try_open_quick_drop_block(&tmp, &vid, &exact_blk, &pq_kp).unwrap() {
            OpenedQuickDrop::InlineV1(opened) => {
                assert_eq!(opened.title, "ExactCeiling");
                assert_eq!(opened.subtitle.len(), pad_len);
            }
            OpenedQuickDrop::ChunkedV2(_) => unreachable!("expected InlineV1"),
        }
        shred_and_unlink(&block_path(&tmp, &exact_blk), &mut rng).unwrap();

        // 3. One byte beyond `max_serialized_len` (`+1` page past reader's cap) is rejected with
        //    `StoreError::PayloadTooLarge` before touching disk.
        exact_payload.subtitle.push('z');
        assert_eq!(
            serde_json::to_vec(&exact_payload).unwrap().len(),
            max_serialized_len + 1
        );
        assert!(matches!(
            seal_quick_drop_block(&tmp, &vid, pq_kp.public_key(), &exact_payload, &mut rng),
            Err(StoreError::PayloadTooLarge)
        ));
        assert!(list_block_ids(&tmp).unwrap().is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }
}
