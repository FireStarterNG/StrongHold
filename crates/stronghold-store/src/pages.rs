//! Headerless `4096 B` `XChaCha20-Poly1305` page encoder and decoder (`0` magic header bytes on disk).

use zeroize::Zeroizing;

use stronghold_crypto::{Csprng, Key32, NONCE_LEN, TAG_LEN, open_aead, seal_aead};

use crate::StoreError;

/// Exact on-disk page frame size (`4096 B` matching NAND/OS page alignment).
pub const PAGE_BYTES: usize = 4096;
/// Maximum payload bytes per `64 KiB` attachment chunk before page framing (`65,536 B`).
pub const CHUNK_PLAIN_MAX: usize = 65_536;
/// Maximum payload bytes per `4 MiB` streamed attachment chunk before page framing (`4,194,304 B` -> `1,035` pages).
pub const STREAM_CHUNK_PLAIN_MAX: usize = 4 * 1024 * 1024;

const PAGE_PLAIN_BYTES: usize = PAGE_BYTES - NONCE_LEN - TAG_LEN; // 4056 B
/// Maximum plaintext bytes carried per `4096 B` encrypted page (`4054 B`, after 2-byte big-endian length header).
pub const PAGE_DATA_CAP: usize = PAGE_PLAIN_BYTES - 2; // 4054 B (2-byte big-endian used length)
const PAGE_DOMAIN: &[u8; 18] = b"stronghold.page.v1";
const PAGE_AAD_LEN: usize = 18 + 32 + 16 + 4 + 4; // 74 B

const _: () = assert!(NONCE_LEN + PAGE_PLAIN_BYTES + TAG_LEN == PAGE_BYTES);

fn build_page_aad(
    vault_id: &[u8; 32],
    block_id: &[u8; 16],
    page_index: u32,
    total_pages: u32,
) -> [u8; PAGE_AAD_LEN] {
    let mut aad = [0u8; PAGE_AAD_LEN];
    aad[..18].copy_from_slice(PAGE_DOMAIN);
    aad[18..50].copy_from_slice(vault_id);
    aad[50..66].copy_from_slice(block_id);
    aad[66..70].copy_from_slice(&page_index.to_be_bytes());
    aad[70..74].copy_from_slice(&total_pages.to_be_bytes());
    aad
}

/// Encodes arbitrary `plaintext` into `N >= 1` exact `4096 B` headerless `XChaCha20-Poly1305` pages.
///
/// Unused trailing bytes inside the final `4056 B` plaintext frame are filled with CSPRNG bytes
/// prior to encryption, ensuring uniform high entropy and hiding sub-page exact lengths on flash.
///
/// # Errors
/// Returns [`StoreError`] on key, size overflow, or RNG failure.
pub fn encode_pages(
    page_key: &Key32,
    vault_id: &[u8; 32],
    block_id: &[u8; 16],
    plaintext: &[u8],
    rng: &mut dyn Csprng,
) -> Result<Vec<u8>, StoreError> {
    let chunks: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[][..]]
    } else {
        plaintext.chunks(PAGE_DATA_CAP).collect()
    };
    let total_pages = u32::try_from(chunks.len())
        .map_err(|_| StoreError::CorruptFormat("page_count_overflow"))?;

    let mut out = Vec::with_capacity(chunks.len() * PAGE_BYTES);
    for (idx, slice) in chunks.iter().enumerate() {
        let page_index =
            u32::try_from(idx).map_err(|_| StoreError::CorruptFormat("page_idx_overflow"))?;
        let used = u16::try_from(slice.len())
            .map_err(|_| StoreError::CorruptFormat("page_len_overflow"))?;

        let mut frame_plain = Zeroizing::new([0u8; PAGE_PLAIN_BYTES]);
        // Fill padding with random bytes before overwriting the active prefix
        rng.fill_bytes(&mut frame_plain[2 + slice.len()..])?;
        frame_plain[..2].copy_from_slice(&used.to_be_bytes());
        frame_plain[2..2 + slice.len()].copy_from_slice(slice);

        let aad = build_page_aad(vault_id, block_id, page_index, total_pages);
        let sealed = seal_aead(page_key, &frame_plain[..], &aad, rng)?;
        if sealed.len() != PAGE_BYTES {
            return Err(StoreError::CorruptFormat("unexpected_sealed_page_len"));
        }
        out.extend_from_slice(&sealed);
    }
    Ok(out)
}

/// Authenticates and decodes `N >= 1` headerless `4096 B` pages back into `Zeroizing<Vec<u8>>`.
///
/// # Errors
/// Returns [`StoreError`] if `disk_bytes` is empty, not `4096 B`-aligned, reordered, truncated,
/// or decrypted with the wrong key/vault/block AAD.
pub fn decode_pages(
    page_key: &Key32,
    vault_id: &[u8; 32],
    block_id: &[u8; 16],
    disk_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    if disk_bytes.is_empty() || !disk_bytes.len().is_multiple_of(PAGE_BYTES) {
        return Err(StoreError::CorruptFormat("not_4096_page_aligned"));
    }
    let page_count = disk_bytes.len() / PAGE_BYTES;
    let total_pages =
        u32::try_from(page_count).map_err(|_| StoreError::CorruptFormat("page_count_overflow"))?;

    let mut out = Zeroizing::new(Vec::with_capacity(page_count * PAGE_DATA_CAP));
    for idx in 0..page_count {
        let page_index =
            u32::try_from(idx).map_err(|_| StoreError::CorruptFormat("page_idx_overflow"))?;
        let start = idx * PAGE_BYTES;
        let frame = disk_bytes
            .get(start..start + PAGE_BYTES)
            .ok_or(StoreError::CorruptFormat("page_slice_bounds"))?;
        let aad = build_page_aad(vault_id, block_id, page_index, total_pages);
        let plain = open_aead(page_key, frame, &aad)?;
        if plain.len() != PAGE_PLAIN_BYTES {
            return Err(StoreError::CorruptFormat("plain_page_size"));
        }
        let used = u16::from_be_bytes([plain[0], plain[1]]) as usize;
        if used > PAGE_DATA_CAP {
            return Err(StoreError::CorruptFormat("page_used_len_exceeds_cap"));
        }
        out.extend_from_slice(&plain[2..2 + used]);
    }
    Ok(out)
}

/// Authenticates strictly `page_index` of a `total_pages` headerless `XChaCha20-Poly1305` stream
/// without reading or allocating other pages, returning the authenticated `used_bytes` (`0..=4054`)
/// encoded inside that page.
///
/// Enforces `used_bytes == PAGE_DATA_CAP` whenever `page_index + 1 < total_pages`.
///
/// # Errors
/// Returns [`StoreError`] if `page_bytes.len() != 4096`, `total_pages == 0`, `page_index >= total_pages`,
/// AEAD authentication fails, or the internal 2-byte length header is out of bounds.
pub fn verify_page_at_index(
    page_key: &Key32,
    vault_id: &[u8; 32],
    block_id: &[u8; 16],
    page_bytes: &[u8],
    page_index: u32,
    total_pages: u32,
) -> Result<usize, StoreError> {
    if page_bytes.len() != PAGE_BYTES || total_pages == 0 || page_index >= total_pages {
        return Err(StoreError::CorruptFormat("page_verify_bounds"));
    }
    let aad = build_page_aad(vault_id, block_id, page_index, total_pages);
    let plain = open_aead(page_key, page_bytes, &aad)?;
    if plain.len() != PAGE_PLAIN_BYTES {
        return Err(StoreError::CorruptFormat("plain_page_size"));
    }
    let used = usize::from(u16::from_be_bytes([plain[0], plain[1]]));
    if used > PAGE_DATA_CAP {
        return Err(StoreError::CorruptFormat("page_used_len_exceeds_cap"));
    }
    if page_index + 1 < total_pages && used != PAGE_DATA_CAP {
        return Err(StoreError::CorruptFormat("non_terminal_page_not_full"));
    }
    Ok(used)
}

/// Authenticates strictly page `0` of a multi-page headerless `XChaCha20-Poly1305` stream
/// without reading or allocating the remaining pages.
///
/// Used by `try_open_quick_drop_block` to fast-reject `4 MiB` payload `.blk` files, Decoy blocks,
/// and chaff blocks after reading only `8 KiB` from flash.
///
/// # Errors
/// Returns [`StoreError`] if `first_page` is not `4096 B`, `total_pages == 0`, AEAD authentication
/// fails, or the internal 2-byte page data length header is invalid.
pub fn verify_first_page_only(
    page_key: &Key32,
    vault_id: &[u8; 32],
    block_id: &[u8; 16],
    first_page: &[u8],
    total_pages: u32,
) -> Result<(), StoreError> {
    let _ = verify_page_at_index(page_key, vault_id, block_id, first_page, 0, total_pages)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use stronghold_crypto::DeterministicCsprng;

    #[test]
    fn pages_multi_page_boundary_exact_and_spanning_roundtrip() {
        let mut rng = DeterministicCsprng::from_seed([0x21; 32]);
        let key = Key32::from_bytes([0x44; 32]);
        let vid = [0x11; 32];
        let bid = [0x22; 16];

        for len in [0usize, 1, 4054, 4055, 8108, 8109, 12_500] {
            let mut payload = vec![0u8; len];
            for (i, slot) in payload.iter_mut().enumerate() {
                *slot = (i % 251) as u8;
            }
            let disk = encode_pages(&key, &vid, &bid, &payload, &mut rng).unwrap();
            assert_eq!(disk.len() % PAGE_BYTES, 0);
            let expected_pages = if len == 0 { 1 } else { len.div_ceil(4054) };
            assert_eq!(disk.len(), expected_pages * PAGE_BYTES);

            let recovered = decode_pages(&key, &vid, &bid, &disk).unwrap();
            assert_eq!(recovered.as_slice(), payload.as_slice());
        }
    }

    #[test]
    fn pages_reject_page_swap_reorder_and_aad_mismatch() {
        let mut rng = DeterministicCsprng::from_seed([0x32; 32]);
        let key = Key32::from_bytes([0x55; 32]);
        let vid = [0xAA; 32];
        let bid = [0xBB; 16];

        let mut payload = vec![0u8; 10_000]; // 3 pages
        rng.fill_bytes(&mut payload).unwrap();
        let disk = encode_pages(&key, &vid, &bid, &payload, &mut rng).unwrap();
        assert_eq!(disk.len(), 3 * PAGE_BYTES);

        // Swap page 0 and page 1 -> AAD page_index mismatch must fail authentication
        let mut swapped = disk.clone();
        let (first, rest) = swapped.split_at_mut(PAGE_BYTES);
        first.swap_with_slice(&mut rest[..PAGE_BYTES]);
        assert!(decode_pages(&key, &vid, &bid, &swapped).is_err());

        // Wrong vault_id or wrong block_id -> AAD failure
        assert!(decode_pages(&key, &[0xCC; 32], &bid, &disk).is_err());
        assert!(decode_pages(&key, &vid, &[0xDD; 16], &disk).is_err());
    }

    #[test]
    fn pages_reject_empty_unaligned_and_truncated_files() {
        let mut rng = DeterministicCsprng::from_seed([0x43; 32]);
        let key = Key32::from_bytes([0x66; 32]);
        let vid = [0x12; 32];
        let bid = [0x34; 16];

        assert!(decode_pages(&key, &vid, &bid, &[]).is_err());
        assert!(decode_pages(&key, &vid, &bid, &[0xAB; PAGE_BYTES - 1]).is_err());
        assert!(decode_pages(&key, &vid, &bid, &[0xAB; PAGE_BYTES + 1]).is_err());

        // Truncating a 2-page block to 1 page fails total_pages AAD check!
        let two_page_plain = vec![0x7E; 5000];
        let two_page_disk = encode_pages(&key, &vid, &bid, &two_page_plain, &mut rng).unwrap();
        assert_eq!(two_page_disk.len(), 2 * PAGE_BYTES);
        assert!(decode_pages(&key, &vid, &bid, &two_page_disk[..PAGE_BYTES]).is_err());

        // verify_first_page_only authenticates page 0 with exact total_pages and rejects wrong total_pages/key
        verify_first_page_only(&key, &vid, &bid, &two_page_disk[..PAGE_BYTES], 2).unwrap();
        assert!(verify_first_page_only(&key, &vid, &bid, &two_page_disk[..PAGE_BYTES], 1).is_err());
        assert!(
            verify_first_page_only(
                &Key32::from_bytes([0x99; 32]),
                &vid,
                &bid,
                &two_page_disk[..PAGE_BYTES],
                2
            )
            .is_err()
        );
    }
}
