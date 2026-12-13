//! `stronghold-store`: Headerless `4096 B` `XChaCha20-Poly1305` page cipher, two-slot
//! `manifest.bin` Chameleon key header, pure-Rust `ZeroizeOnDrop` full-text index,
//! post-quantum `ML-KEM-768 + X25519` locked Quick-Drop blocks, and set-complement duress shredder.

pub mod index;
pub mod manifest;
pub mod pages;
pub mod quick_drop;

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

use stronghold_crypto::{CryptoError, Csprng, OsCsprng};

pub use index::{
    ItemKind, ItemSummary, MAX_ENCODED_CATALOG_BYTES, MAX_IN_RAM_GET_BYTES, MAX_ITEM_PAYLOAD_BYTES,
    VaultCatalog, VaultItemMeta, read_bounded_payload_block,
};
pub use manifest::{
    CompartmentRole, MANIFEST_BYTES, ManifestHeader, SlotPayload, UnwrappedCompartment,
};
pub use pages::{
    CHUNK_PLAIN_MAX, PAGE_BYTES, PAGE_DATA_CAP, STREAM_CHUNK_PLAIN_MAX, decode_pages, encode_pages,
    verify_first_page_only, verify_page_at_index,
};
pub use quick_drop::{
    MAX_QUICK_DROP_BLOCK_BYTES, OpenedQuickDrop, QuickDropChunkedV2, QuickDropPayload,
    encoded_quick_drop_block_bytes, seal_quick_drop_block, seal_quick_drop_chunked_v2,
    try_open_quick_drop_block,
};

/// Fixed `64 KiB` CSPRNG chaff threshold for metadata/small-block in-place overwrite before unlink.
const SHRED_WINDOW_BYTES: usize = 65_536;

/// Storage layer errors.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("cryptographic failure: {0}")]
    Crypto(#[from] CryptoError),
    #[error("storage format or frame corrupted: {0}")]
    CorruptFormat(&'static str),
    #[error("item not found")]
    ItemNotFound,
    #[error("chunk index out of range")]
    ChunkOutOfRange,
    #[error("item exceeds 64 MiB single-buffer RAM limit; use chunked streaming")]
    RequiresStreamingAccess,
    #[error("payload exceeds 2 GiB item ceiling")]
    PayloadTooLarge,
    #[error("vault index is full (32 MiB encoded catalog limit); delete items before adding more")]
    CatalogCapacityExceeded,
    #[error("filesystem I/O error")]
    Io,
}

/// Converts a 16-byte block identifier into a lowercase 32-char hex string (`<hex>.blk`).
#[must_use]
pub fn hex_encode_16(id: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in id {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Parses a 32-char hex block filename stem back into `[u8; 16]`.
#[must_use]
pub fn hex_decode_16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    let bytes = s.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_nibble(*bytes.get(i * 2)?)?;
        let lo = decode_nibble(*bytes.get(i * 2 + 1)?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

const fn decode_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Returns `<store_dir>/<hex32>.blk`.
#[must_use]
pub fn block_path(store_dir: &Path, block_id: &[u8; 16]) -> PathBuf {
    store_dir.join(format!("{}.blk", hex_encode_16(block_id)))
}

/// Atomically writes `bytes` via a sibling `<name>.tmp.<random_hex>` file in the same directory,
/// calling `sync_all()` on the temporary file, atomically renaming into `path`, and syncing the
/// parent directory handle once `path` is published.
///
/// Returns `Ok(true)` if post-rename parent-directory `sync_all()` succeeded and `Ok(false)` if
/// opening or syncing the parent directory failed after `fs::rename` committed `path`.
///
/// # Errors
/// Returns [`StoreError::Io`] or [`StoreError::Crypto`] if writing, syncing the temp file, or
/// renaming fails (never returning an error after `fs::rename` has published `path`).
pub fn write_synced_durable(path: &Path, bytes: &[u8]) -> Result<bool, StoreError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|_| StoreError::Io)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or(StoreError::Io)?;

    let mut rand_suffix = [0u8; 8];
    OsCsprng.fill_bytes(&mut rand_suffix)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut suffix_hex = String::with_capacity(16);
    for &b in &rand_suffix {
        suffix_hex.push(HEX[usize::from(b >> 4)] as char);
        suffix_hex.push(HEX[usize::from(b & 0x0f)] as char);
    }
    let tmp_path = parent.join(format!("{file_name}.tmp.{suffix_hex}"));

    let write_res = (|| -> Result<(), StoreError> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|_| StoreError::Io)?;
        f.write_all(bytes).map_err(|_| StoreError::Io)?;
        f.sync_all().map_err(|_| StoreError::Io)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if fs::rename(&tmp_path, path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(StoreError::Io);
    }

    Ok(sync_parent_dir(parent).is_ok())
}

/// Atomically writes `bytes` via [`write_synced_durable`], discarding the post-rename directory
/// durability boolean for callers that only require file-level atomic replacement.
///
/// # Errors
/// Returns [`StoreError::Io`] or [`StoreError::Crypto`] if writing, syncing the temp file, or
/// renaming fails (never returning an error after `fs::rename` has published `path`).
pub fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    write_synced_durable(path, bytes).map(|_| ())
}

#[cfg(unix)]
fn sync_parent_dir(parent: &Path) -> Result<(), StoreError> {
    let dir = File::open(parent).map_err(|_| StoreError::Io)?;
    dir.sync_all().map_err(|_| StoreError::Io)
}

#[cfg(not(unix))]
fn sync_parent_dir(_parent: &Path) -> Result<(), StoreError> {
    Ok(())
}

fn shred_file_contents_and_unlink(
    path: &Path,
    chaff: &mut [u8],
    rng: &mut dyn Csprng,
    sync_each: bool,
) -> Result<bool, StoreError> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(StoreError::Io),
    };
    let file_len = meta.len();
    if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
        if file_len <= SHRED_WINDOW_BYTES as u64 {
            if file_len > 0 {
                let overwrite_len = usize::try_from(file_len)
                    .unwrap_or(PAGE_BYTES)
                    .max(PAGE_BYTES)
                    .min(chaff.len());
                rng.fill_bytes(&mut chaff[..overwrite_len])?;
                let _ = f.write_all(&chaff[..overwrite_len]);
                if sync_each {
                    let _ = f.sync_data();
                }
            }
        } else {
            let _ = f.set_len(0);
            if sync_each {
                let _ = f.sync_data();
            }
        }
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(StoreError::Io),
    }
}

/// Overwrites files `<= 64 KiB` in place with CSPRNG chaff + `sync_data` (or truncates `> 64 KiB`
/// encrypted payload blocks directly via `set_len(0)` without wasted page-cache writes), then
/// unlinks `path` and syncs the parent directory.
///
/// # Errors
/// Returns [`StoreError::Io`] or [`StoreError::Crypto`] on I/O or RNG failure.
pub fn shred_and_unlink(path: &Path, rng: &mut dyn Csprng) -> Result<(), StoreError> {
    if !path.exists() {
        return Ok(());
    }
    let mut chaff = Zeroizing::new(vec![0u8; SHRED_WINDOW_BYTES]);
    let _ = shred_file_contents_and_unlink(path, &mut chaff, rng, true)?;
    if let Some(parent) = path.parent() {
        let parent_dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let _ = sync_parent_dir(parent_dir);
    }
    Ok(())
}

fn is_stale_temp_filename(name: &str) -> bool {
    let Some((prefix, suffix)) = name.rsplit_once(".tmp.") else {
        return false;
    };
    !prefix.is_empty() && suffix.len() == 16 && suffix.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Sweeps and shreds any leftover `<name>.tmp.<16hex>` files inside `store_dir` created by
/// interrupted [`write_synced`] calls.
///
/// # Errors
/// Returns [`StoreError`] if directory enumeration or file unlinking fails.
pub fn sweep_stale_temp_files(store_dir: &Path, rng: &mut dyn Csprng) -> Result<usize, StoreError> {
    if !store_dir.exists() {
        return Ok(0);
    }
    let entries = fs::read_dir(store_dir).map_err(|_| StoreError::Io)?;
    let mut chaff: Option<Zeroizing<Vec<u8>>> = None;
    let mut swept = 0usize;
    let mut first_err: Option<StoreError> = None;
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                if first_err.is_none() {
                    first_err = Some(StoreError::Io);
                }
                continue;
            }
        };
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && is_stale_temp_filename(name)
            && path.is_file()
        {
            let buf = chaff.get_or_insert_with(|| Zeroizing::new(vec![0u8; SHRED_WINDOW_BYTES]));
            match shred_file_contents_and_unlink(&path, buf, rng, false) {
                Ok(true) => swept += 1,
                Ok(false) => {}
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
    }
    if swept > 0 {
        let _ = sync_parent_dir(store_dir);
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(swept)
}

/// Lists all `<32-hex>.blk` block IDs present inside `store_dir`.
///
/// # Errors
/// Returns [`StoreError::Io`] if reading the directory fails.
pub fn list_block_ids(store_dir: &Path) -> Result<Vec<[u8; 16]>, StoreError> {
    if !store_dir.exists() {
        return Ok(Vec::new());
    }
    let mut ids = Vec::new();
    let entries = fs::read_dir(store_dir).map_err(|_| StoreError::Io)?;
    for entry in entries {
        let entry = entry.map_err(|_| StoreError::Io)?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("blk")
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            && let Some(id) = hex_decode_16(stem)
        {
            ids.push(id);
        }
    }
    Ok(ids)
}

/// Batch-shreds an explicit slice of `.blk` identifiers inside `store_dir` without per-file
/// `fsync` overhead, sweeps any leftover `<name>.tmp.<16hex>` files, and syncs `store_dir` once.
///
/// # Errors
/// Returns [`StoreError`] if file shredding, temp-file sweeping, or RNG fails.
pub fn shred_block_ids(
    store_dir: &Path,
    ids: &[[u8; 16]],
    rng: &mut dyn Csprng,
) -> Result<usize, StoreError> {
    if !store_dir.exists() {
        return Ok(0);
    }
    let mut chaff = Zeroizing::new(vec![0u8; SHRED_WINDOW_BYTES]);
    let mut shredded = 0usize;
    let mut first_err: Option<StoreError> = None;
    for id in ids {
        let p = block_path(store_dir, id);
        match shred_file_contents_and_unlink(&p, &mut chaff, rng, false) {
            Ok(true) => shredded += 1,
            Ok(false) => {}
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    let swept = match sweep_stale_temp_files(store_dir, rng) {
        Ok(n) => n,
        Err(e) => {
            if first_err.is_none() {
                first_err = Some(e);
            }
            0
        }
    };
    if shredded > 0 || swept > 0 || first_err.is_some() {
        let _ = sync_parent_dir(store_dir);
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(shredded)
}

/// Set-complement Duress Shredder: shreds and unlinks every `.blk` file in `store_dir`
/// whose ID is NOT in `keep_set` (preserving `100%` of Decoy blocks while wiping `100%`
/// of Primary index, Primary attachment, and pending Quick-Drop blocks without needing `K_user`!),
/// sweeps any leftover `<name>.tmp.<16hex>` files, and syncs `store_dir` once at the end.
///
/// Iterates best-effort across all target `.blk` entries so a single unremovable entry never leaves
/// subsequent Primary `.blk` files untouched, returning the first error (if any) after sweeping
/// stale temp files and syncing `store_dir`.
///
/// # Errors
/// Returns [`StoreError`] if directory enumeration or file shredding fails.
pub fn shred_complement_blocks(
    store_dir: &Path,
    keep_set: &BTreeSet<[u8; 16]>,
    rng: &mut dyn Csprng,
) -> Result<usize, StoreError> {
    let all = list_block_ids(store_dir)?;
    let mut chaff = Zeroizing::new(vec![0u8; SHRED_WINDOW_BYTES]);
    let mut shredded = 0usize;
    let mut first_err: Option<StoreError> = None;
    for id in all {
        if !keep_set.contains(&id) {
            let p = block_path(store_dir, &id);
            match shred_file_contents_and_unlink(&p, &mut chaff, rng, false) {
                Ok(true) => shredded += 1,
                Ok(false) => {}
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
    }
    let swept = match sweep_stale_temp_files(store_dir, rng) {
        Ok(n) => n,
        Err(e) => {
            if first_err.is_none() {
                first_err = Some(e);
            }
            0
        }
    };
    if shredded > 0 || swept > 0 || first_err.is_some() {
        let _ = sync_parent_dir(store_dir);
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(shredded)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use stronghold_crypto::DeterministicCsprng;

    #[test]
    fn shred_block_ids_and_complement_blocks_continue_past_per_file_error() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_shred_best_effort_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let mut rng = DeterministicCsprng::from_seed([0x51; 32]);

        let bad_dir_id = [0x01; 16];
        let target_a = [0x10; 16];
        let target_b = [0xFF; 16];
        let keep_id = [0x80; 16];

        // A directory named `<32hex>.blk` causes `fs::remove_file` to fail with `StoreError::Io`
        // (even under privileged UIDs), verifying that subsequent blocks and stale temp files
        // are still shredded before the error is returned.
        fs::create_dir_all(block_path(&tmp, &bad_dir_id)).unwrap();
        write_synced(&block_path(&tmp, &target_a), &[0xAA; PAGE_BYTES]).unwrap();
        write_synced(&block_path(&tmp, &target_b), &[0xBB; PAGE_BYTES]).unwrap();
        write_synced(&block_path(&tmp, &keep_id), &[0xCC; PAGE_BYTES]).unwrap();
        let stale_tmp1 = tmp.join("orphan.blk.tmp.0123456789abcdef");
        fs::write(&stale_tmp1, [0xDD; 512]).unwrap();

        let err1 = shred_block_ids(&tmp, &[bad_dir_id, target_a, target_b], &mut rng);
        assert!(matches!(err1, Err(StoreError::Io)));
        assert!(!block_path(&tmp, &target_a).exists());
        assert!(!block_path(&tmp, &target_b).exists());
        assert!(!stale_tmp1.exists());
        assert!(block_path(&tmp, &keep_id).is_file());

        // Re-populate target `.blk` files + stale temp file and verify `shred_complement_blocks`.
        write_synced(&block_path(&tmp, &target_a), &[0xAA; PAGE_BYTES]).unwrap();
        write_synced(&block_path(&tmp, &target_b), &[0xBB; PAGE_BYTES]).unwrap();
        let stale_tmp2 = tmp.join("manifest.bin.tmp.fedcba9876543210");
        fs::write(&stale_tmp2, [0xEE; 512]).unwrap();

        let mut keep = BTreeSet::new();
        keep.insert(keep_id);
        let err2 = shred_complement_blocks(&tmp, &keep, &mut rng);
        assert!(matches!(err2, Err(StoreError::Io)));
        assert!(!block_path(&tmp, &target_a).exists());
        assert!(!block_path(&tmp, &target_b).exists());
        assert!(!stale_tmp2.exists());
        assert!(block_path(&tmp, &keep_id).is_file());

        let _ = fs::remove_dir_all(&tmp);
    }
}
