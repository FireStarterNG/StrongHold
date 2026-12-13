//! Pure-Rust `ZeroizeOnDrop` In-RAM Vault Catalog, Tokenized Full-Text Search, & Chunked Payload Persistence.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use stronghold_crypto::{Csprng, Key32, derive_subkey, open_aead, seal_aead};

use crate::{
    CHUNK_PLAIN_MAX, PAGE_BYTES, PAGE_DATA_CAP, STREAM_CHUNK_PLAIN_MAX, StoreError, block_path,
    decode_pages, encode_pages, hex_encode_16, shred_and_unlink, shred_block_ids,
    verify_first_page_only, write_synced, write_synced_durable,
};

/// Maximum payload size per item in `v0.2.0` (`2 GiB` = `2,147,483,648` bytes via `4 MiB` chunk streaming).
pub const MAX_ITEM_PAYLOAD_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Maximum payload size readable or writable via legacy single-buffer RAM APIs (`64 MiB`).
pub const MAX_IN_RAM_GET_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum on-disk byte size of a serialized `VaultCatalog` index block (`32 MiB`).
pub const MAX_ENCODED_CATALOG_BYTES: usize = 32 * 1024 * 1024;
/// Maximum on-disk byte size of a single `4 MiB` (`1,035 * 4096 = 4,239,360 B`) encrypted payload `.blk`.
const MAX_ENCODED_PAYLOAD_BLOCK_BYTES: usize =
    STREAM_CHUNK_PLAIN_MAX.div_ceil(PAGE_DATA_CAP) * PAGE_BYTES;
const _: () = assert!(MAX_ENCODED_PAYLOAD_BLOCK_BYTES == 1_035 * PAGE_BYTES);

/// On-disk byte size of a catalog whose serialized JSON is `json_len` bytes (`>= 1` page).
const fn encoded_catalog_len(json_len: usize) -> usize {
    let pages = json_len.div_ceil(PAGE_DATA_CAP);
    let pages = if pages == 0 { 1 } else { pages };
    pages.saturating_mul(PAGE_BYTES)
}

/// Reads, bounds-checks (`<= 1,035 * 4096 B` *before* allocating `Vec`), authenticates, and decrypts
/// a single payload `.blk` chunk (`<= 4 MiB` plaintext) into volatile `Zeroizing<Vec<u8>>` RAM.
///
/// # Errors
/// Returns [`StoreError`] if the file is missing, exceeds `MAX_ENCODED_PAYLOAD_BLOCK_BYTES`,
/// is not `4096 B`-aligned, fails AEAD authentication, or decodes to `> STREAM_CHUNK_PLAIN_MAX`.
pub fn read_bounded_payload_block(
    store_dir: &Path,
    vault_id: &[u8; 32],
    block_id: &[u8; 16],
    dek: &Key32,
) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let f = File::open(block_path(store_dir, block_id)).map_err(|_| StoreError::Io)?;
    let file_len = f.metadata().map_err(|_| StoreError::Io)?.len();
    if file_len == 0
        || file_len > (MAX_ENCODED_PAYLOAD_BLOCK_BYTES as u64)
        || !file_len.is_multiple_of(PAGE_BYTES as u64)
    {
        return Err(StoreError::CorruptFormat("payload_block_size_bounds"));
    }
    let cap = usize::try_from(file_len)
        .map_err(|_| StoreError::CorruptFormat("payload_block_size_bounds"))?;
    let mut disk = Vec::with_capacity(cap);
    f.take((MAX_ENCODED_PAYLOAD_BLOCK_BYTES as u64) + 1)
        .read_to_end(&mut disk)
        .map_err(|_| StoreError::Io)?;
    if disk.is_empty()
        || disk.len() > MAX_ENCODED_PAYLOAD_BLOCK_BYTES
        || !disk.len().is_multiple_of(PAGE_BYTES)
    {
        return Err(StoreError::CorruptFormat("payload_block_size_bounds"));
    }
    let plain = decode_pages(dek, vault_id, block_id, &disk)?;
    if plain.len() > STREAM_CHUNK_PLAIN_MAX {
        return Err(StoreError::CorruptFormat(
            "payload_block_plain_exceeds_4mib",
        ));
    }
    Ok(plain)
}

/// Supported generic vault item types (`v0.1.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Note,
    Credential,
    Photo,
    Document,
}

/// Public UI summary for a vault item (contains zero raw keys or large binary blobs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSummary {
    pub id: String,
    pub kind: ItemKind,
    pub title: String,
    pub subtitle: String,
    pub tags: Vec<String>,
    pub mime_type: String,
    pub size_bytes: u64,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    #[serde(default)]
    pub source_delete_pending: bool,
    #[serde(default)]
    pub revision_tag: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Encrypted item record stored inside the compartment's in-RAM catalog.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItemMeta {
    pub id_bytes: [u8; 16],
    #[zeroize(skip)]
    pub kind: ItemKind,
    pub title: String,
    pub subtitle: String,
    pub tags: Vec<String>,
    pub mime_type: String,
    pub size_bytes: u64,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    /// Per-item 256-bit `DEK` wrapped under the compartment `VMK`.
    pub wrapped_dek: Vec<u8>,
    /// Ordered `64 KiB` / `4 MiB` chunk `.blk` IDs holding the encrypted payload.
    pub chunk_blocks: Vec<[u8; 16]>,
    /// Lowercase searchable text cached strictly inside encrypted index pages / unlocked RAM.
    pub search_body: String,
    /// True when imported via "Move into vault" until post-verify source URI deletion is confirmed.
    #[serde(default, skip_serializing_if = "is_false")]
    pub source_delete_pending: bool,
}

impl VaultItemMeta {
    /// Deterministic 64-character lowercase hex `BLAKE3` revision tag covering item identity,
    /// payload size, timestamp, `source_delete_pending` state, `wrapped_dek`, and `chunk_blocks`.
    #[must_use]
    pub fn revision_tag(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"stronghold.item.rev.v1\0");
        hasher.update(&self.id_bytes);
        hasher.update(&self.size_bytes.to_le_bytes());
        hasher.update(&self.updated_at_unix.to_le_bytes());
        hasher.update(&[u8::from(self.source_delete_pending)]);
        hasher.update(&(self.wrapped_dek.len() as u64).to_le_bytes());
        hasher.update(&self.wrapped_dek);
        hasher.update(&(self.chunk_blocks.len() as u64).to_le_bytes());
        for blk in &self.chunk_blocks {
            hasher.update(blk);
        }
        let digest = hasher.finalize();
        let bytes = digest.as_bytes();
        let mut hi = [0u8; 16];
        let mut lo = [0u8; 16];
        hi.copy_from_slice(&bytes[..16]);
        lo.copy_from_slice(&bytes[16..]);
        let mut out = String::with_capacity(64);
        out.push_str(&hex_encode_16(&hi));
        out.push_str(&hex_encode_16(&lo));
        out
    }

    #[must_use]
    pub fn to_summary(&self) -> ItemSummary {
        ItemSummary {
            id: hex_encode_16(&self.id_bytes),
            kind: self.kind,
            title: self.title.clone(),
            subtitle: self.subtitle.clone(),
            tags: self.tags.clone(),
            mime_type: self.mime_type.clone(),
            size_bytes: self.size_bytes,
            created_at_unix: self.created_at_unix,
            updated_at_unix: self.updated_at_unix,
            source_delete_pending: self.source_delete_pending,
            revision_tag: self.revision_tag(),
        }
    }

    fn matches_query(&self, tokens: &[&str], kind_filter: Option<ItemKind>) -> bool {
        if let Some(k) = kind_filter
            && self.kind != k
        {
            return false;
        }
        if tokens.is_empty() {
            return true;
        }
        let title_l = self.title.to_lowercase();
        let sub_l = self.subtitle.to_lowercase();
        let body_l = self.search_body.to_lowercase();
        tokens.iter().all(|tok| {
            title_l.contains(tok)
                || sub_l.contains(tok)
                || body_l.contains(tok)
                || self.tags.iter().any(|t| t.to_lowercase().contains(tok))
        })
    }
}

/// In-RAM unlocked compartment catalog (`ZeroizeOnDrop`).
#[derive(Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultCatalog {
    items: Vec<VaultItemMeta>,
}

fn build_dek_aad(vault_id: &[u8; 32], item_id: &[u8; 16]) -> [u8; 65] {
    let mut aad = [0u8; 65];
    aad[..17].copy_from_slice(b"stronghold.dek.v1");
    aad[17..49].copy_from_slice(vault_id);
    aad[49..65].copy_from_slice(item_id);
    aad
}

impl VaultCatalog {
    #[must_use]
    pub const fn new() -> Self {
        Self { items: Vec::new() }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Returns the complete set of `.blk` IDs owned by this compartment (`index_block_id` + all item chunks).
    #[must_use]
    pub fn live_block_set(&self, index_block_id: [u8; 16]) -> BTreeSet<[u8; 16]> {
        let mut set = BTreeSet::new();
        set.insert(index_block_id);
        for item in &self.items {
            for &blk in &item.chunk_blocks {
                set.insert(blk);
            }
        }
        set
    }

    /// Loads and decrypts a `VaultCatalog` from its headerless `4096 B`-paged index block.
    ///
    /// # Errors
    /// Returns [`StoreError`] if missing, oversized (`> 32 MiB`), tampered, or decrypted with the wrong `VMK`.
    pub fn load_from_disk(
        store_dir: &Path,
        vault_id: &[u8; 32],
        index_block_id: &[u8; 16],
        vmk: &Key32,
    ) -> Result<Self, StoreError> {
        let idx_key = derive_subkey(vmk, vault_id, "catalog.index")?;
        let f = File::open(block_path(store_dir, index_block_id)).map_err(|_| StoreError::Io)?;
        let file_len = f.metadata().map_err(|_| StoreError::Io)?.len();
        if file_len > (MAX_ENCODED_CATALOG_BYTES as u64) {
            return Err(StoreError::CatalogCapacityExceeded);
        }
        if file_len == 0 || !file_len.is_multiple_of(PAGE_BYTES as u64) {
            return Err(StoreError::CorruptFormat("catalog_block_size_bounds"));
        }
        let cap = usize::try_from(file_len)
            .map_err(|_| StoreError::CorruptFormat("catalog_block_size_bounds"))?;
        let mut raw = Vec::with_capacity(cap);
        f.take((MAX_ENCODED_CATALOG_BYTES as u64) + 1)
            .read_to_end(&mut raw)
            .map_err(|_| StoreError::Io)?;
        if raw.len() > MAX_ENCODED_CATALOG_BYTES {
            return Err(StoreError::CatalogCapacityExceeded);
        }
        if raw.is_empty() || !raw.len().is_multiple_of(PAGE_BYTES) {
            return Err(StoreError::CorruptFormat("catalog_block_size_bounds"));
        }
        let json_bytes = decode_pages(&idx_key, vault_id, index_block_id, &raw)?;
        serde_json::from_slice(&json_bytes)
            .map_err(|_| StoreError::CorruptFormat("catalog_json_decode"))
    }

    /// Returns `true` if `item_id` exists in this catalog with exact `expected_blocks` and `expected_size_bytes`.
    #[must_use]
    pub fn item_matches_blocks_and_size(
        &self,
        item_id: &[u8; 16],
        expected_blocks: &[[u8; 16]],
        expected_size_bytes: u64,
    ) -> bool {
        self.items.iter().any(|it| {
            &it.id_bytes == item_id
                && it.size_bytes == expected_size_bytes
                && it.chunk_blocks.as_slice() == expected_blocks
        })
    }

    /// Persists the `VaultCatalog` to its headerless `4096 B`-paged index block (`0` `-wal`/`-shm`).
    ///
    /// Refuses, before touching disk, to write an index block larger than the `32 MiB`
    /// (`MAX_ENCODED_CATALOG_BYTES`) bound that [`VaultCatalog::load_from_disk`] enforces, so a save
    /// can never produce a catalog that the next unlock rejects. Every caller rolls its in-RAM
    /// mutation back on error, and the previous on-disk index stays intact.
    ///
    /// # Errors
    /// Returns [`StoreError::CatalogCapacityExceeded`] if the encoded catalog would exceed `32 MiB`,
    /// or another [`StoreError`] on serialization, encryption, or I/O failure.
    pub fn save_to_disk(
        &self,
        store_dir: &Path,
        vault_id: &[u8; 32],
        index_block_id: &[u8; 16],
        vmk: &Key32,
        rng: &mut dyn Csprng,
    ) -> Result<(), StoreError> {
        self.save_to_disk_durable(store_dir, vault_id, index_block_id, vmk, rng)
            .map(|_| ())
    }

    /// Persists the `VaultCatalog` to disk like [`Self::save_to_disk`] and reports whether the
    /// post-rename parent-directory `sync_all()` succeeded (`Ok(true)`) or failed (`Ok(false)`).
    ///
    /// # Errors
    /// Returns [`StoreError::CatalogCapacityExceeded`] if the encoded catalog would exceed `32 MiB`,
    /// [`StoreError::Crypto`] if an existing index block does not authenticate under `vmk`, or
    /// another [`StoreError`] on serialization, encryption, or I/O failure.
    pub fn save_to_disk_durable(
        &self,
        store_dir: &Path,
        vault_id: &[u8; 32],
        index_block_id: &[u8; 16],
        vmk: &Key32,
        rng: &mut dyn Csprng,
    ) -> Result<bool, StoreError> {
        let idx_key = derive_subkey(vmk, vault_id, "catalog.index")?;
        let target = block_path(store_dir, index_block_id);
        if target.is_file() {
            let len = fs::metadata(&target).map_err(|_| StoreError::Io)?.len();
            if len >= (PAGE_BYTES as u64) && len.is_multiple_of(PAGE_BYTES as u64) {
                let total_pages = u32::try_from(len / (PAGE_BYTES as u64))
                    .map_err(|_| StoreError::CatalogCapacityExceeded)?;
                let mut f = File::open(&target).map_err(|_| StoreError::Io)?;
                let mut page0 = [0u8; PAGE_BYTES];
                f.read_exact(&mut page0).map_err(|_| StoreError::Io)?;
                verify_first_page_only(&idx_key, vault_id, index_block_id, &page0, total_pages)?;
            }
        }
        let json_bytes = Zeroizing::new(
            serde_json::to_vec(self)
                .map_err(|_| StoreError::CorruptFormat("catalog_json_encode"))?,
        );
        if encoded_catalog_len(json_bytes.len()) > MAX_ENCODED_CATALOG_BYTES {
            return Err(StoreError::CatalogCapacityExceeded);
        }
        let paged = encode_pages(&idx_key, vault_id, index_block_id, &json_bytes, rng)?;
        write_synced_durable(&target, &paged)
    }

    /// Queries items sorted newest-first, applying optional multi-token full-text search and kind filter.
    #[must_use]
    pub fn search(&self, query: &str, kind_filter: Option<ItemKind>) -> Vec<ItemSummary> {
        let lowered = query.trim().to_lowercase();
        let tokens: Vec<&str> = lowered.split_whitespace().collect();
        let mut results: Vec<ItemSummary> = self
            .items
            .iter()
            .filter(|it| it.matches_query(&tokens, kind_filter))
            .map(VaultItemMeta::to_summary)
            .collect();
        results.sort_by_key(|a| std::cmp::Reverse(a.updated_at_unix));
        results
    }

    /// Returns the deterministic 64-char hex `revision_tag` of `item_id` if present.
    #[must_use]
    pub fn item_revision_tag(&self, item_id: &[u8; 16]) -> Option<String> {
        self.items
            .iter()
            .find(|it| &it.id_bytes == item_id)
            .map(VaultItemMeta::revision_tag)
    }

    /// Updates `source_delete_pending` and `updated_at_unix` for `item_id` and persists atomically.
    ///
    /// # Errors
    /// Returns [`StoreError::ItemNotFound`] if `item_id` is absent or [`StoreError`] on save failure.
    #[allow(clippy::too_many_arguments)]
    pub fn set_source_delete_pending(
        &mut self,
        store_dir: &Path,
        vault_id: &[u8; 32],
        index_block_id: &[u8; 16],
        vmk: &Key32,
        item_id: &[u8; 16],
        pending: bool,
        now_unix: u64,
        rng: &mut dyn Csprng,
    ) -> Result<ItemSummary, StoreError> {
        let pos = self
            .items
            .iter()
            .position(|it| &it.id_bytes == item_id)
            .ok_or(StoreError::ItemNotFound)?;
        let prev_pending = self.items[pos].source_delete_pending;
        let prev_updated = self.items[pos].updated_at_unix;
        self.items[pos].source_delete_pending = pending;
        self.items[pos].updated_at_unix = now_unix.max(prev_updated);
        let summary = self.items[pos].to_summary();
        if let Err(err) = self.save_to_disk(store_dir, vault_id, index_block_id, vmk, rng) {
            self.items[pos].source_delete_pending = prev_pending;
            self.items[pos].updated_at_unix = prev_updated;
            return Err(err);
        }
        Ok(summary)
    }

    /// Encrypts `payload` into `64 KiB` (`4096 B`-paged) `.blk` chunks under a fresh random `DEK`
    /// and inserts or updates the catalog entry.
    ///
    /// # Errors
    /// Returns [`StoreError`] if `payload.len() > 64 MiB` or encryption/disk I/O fails.
    #[allow(clippy::too_many_arguments)]
    pub fn put_item(
        &mut self,
        store_dir: &Path,
        vault_id: &[u8; 32],
        index_block_id: &[u8; 16],
        vmk: &Key32,
        existing_id: Option<[u8; 16]>,
        kind: ItemKind,
        title: String,
        subtitle: String,
        tags: Vec<String>,
        mime_type: String,
        payload: &[u8],
        now_unix: u64,
        rng: &mut dyn Csprng,
    ) -> Result<ItemSummary, StoreError> {
        self.put_item_with_source_delete_pending(
            store_dir,
            vault_id,
            index_block_id,
            vmk,
            existing_id,
            kind,
            title,
            subtitle,
            tags,
            mime_type,
            payload,
            false,
            now_unix,
            rng,
        )
    }

    /// Variant of [`Self::put_item`] recording initial `source_delete_pending` state.
    ///
    /// # Errors
    /// Returns [`StoreError`] if `payload.len() > 64 MiB` or encryption/disk I/O fails.
    #[allow(clippy::too_many_arguments)]
    pub fn put_item_with_source_delete_pending(
        &mut self,
        store_dir: &Path,
        vault_id: &[u8; 32],
        index_block_id: &[u8; 16],
        vmk: &Key32,
        existing_id: Option<[u8; 16]>,
        kind: ItemKind,
        title: String,
        subtitle: String,
        tags: Vec<String>,
        mime_type: String,
        payload: &[u8],
        source_delete_pending: bool,
        now_unix: u64,
        rng: &mut dyn Csprng,
    ) -> Result<ItemSummary, StoreError> {
        self.put_item_with_source_delete_pending_durable(
            store_dir,
            vault_id,
            index_block_id,
            vmk,
            existing_id,
            kind,
            title,
            subtitle,
            tags,
            mime_type,
            payload,
            source_delete_pending,
            now_unix,
            rng,
        )
        .map(|(summary, _)| summary)
    }

    /// Variant of [`Self::put_item_with_source_delete_pending`] also reporting whether the catalog
    /// commit's post-rename parent-directory `sync_all()` succeeded (`catalog_durable`).
    ///
    /// # Errors
    /// Returns [`StoreError`] if `payload.len() > 64 MiB` or encryption/disk I/O fails.
    #[allow(clippy::too_many_arguments)]
    pub fn put_item_with_source_delete_pending_durable(
        &mut self,
        store_dir: &Path,
        vault_id: &[u8; 32],
        index_block_id: &[u8; 16],
        vmk: &Key32,
        existing_id: Option<[u8; 16]>,
        kind: ItemKind,
        title: String,
        subtitle: String,
        tags: Vec<String>,
        mime_type: String,
        payload: &[u8],
        source_delete_pending: bool,
        now_unix: u64,
        rng: &mut dyn Csprng,
    ) -> Result<(ItemSummary, bool), StoreError> {
        let payload_len = payload.len() as u64;
        if payload_len > MAX_ITEM_PAYLOAD_BYTES {
            return Err(StoreError::PayloadTooLarge);
        }
        if payload_len > MAX_IN_RAM_GET_BYTES {
            return Err(StoreError::RequiresStreamingAccess);
        }

        let item_id = if let Some(id) = existing_id {
            id
        } else {
            let mut fresh = [0u8; 16];
            rng.fill_bytes(&mut fresh)?;
            fresh
        };

        // Mint fresh 256-bit per-item DEK and wrap under VMK
        let mut dek_raw = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *dek_raw)?;
        if *dek_raw == [0u8; 32] {
            dek_raw[0] = 0x7F;
        }
        let dek = Key32::from_bytes(*dek_raw);
        let dek_wrap_key = derive_subkey(vmk, vault_id, "item.dek_wrap")?;
        let dek_aad = build_dek_aad(vault_id, &item_id);
        let wrapped_dek = seal_aead(&dek_wrap_key, dek.as_bytes(), &dek_aad, rng)?;

        // Write 64 KiB payload slices into headerless 4096 B-paged .blk files
        let slices: Vec<&[u8]> = if payload.is_empty() {
            vec![&[][..]]
        } else {
            payload.chunks(CHUNK_PLAIN_MAX).collect()
        };
        let mut chunk_blocks = Vec::with_capacity(slices.len());
        for slice in slices {
            let mut blk_id = [0u8; 16];
            rng.fill_bytes(&mut blk_id)?;
            let paged = encode_pages(&dek, vault_id, &blk_id, slice, rng)?;
            write_synced(&block_path(store_dir, &blk_id), &paged)?;
            chunk_blocks.push(blk_id);
        }

        let search_body = match kind {
            ItemKind::Note | ItemKind::Credential => String::from_utf8_lossy(payload)
                .chars()
                .take(16_384)
                .collect(),
            ItemKind::Photo | ItemKind::Document => String::new(),
        };

        let mut created_at_unix = now_unix;
        let replaced_entry = self
            .items
            .iter()
            .position(|it| it.id_bytes == item_id)
            .map(|pos| (pos, self.items.remove(pos)));
        if let Some((_, ref old)) = replaced_entry {
            created_at_unix = old.created_at_unix;
        }

        let meta = VaultItemMeta {
            id_bytes: item_id,
            kind,
            title,
            subtitle,
            tags,
            mime_type,
            size_bytes: payload.len() as u64,
            created_at_unix,
            updated_at_unix: now_unix,
            wrapped_dek,
            chunk_blocks: chunk_blocks.clone(),
            search_body,
            source_delete_pending,
        };
        let summary = meta.to_summary();
        self.items.push(meta);

        // Persist the updated catalog BEFORE shredding/unlinking the replaced item's old .blk chunks
        // so an interrupted save can never leave the on-disk catalog pointing to deleted chunks.
        let catalog_durable =
            match self.save_to_disk_durable(store_dir, vault_id, index_block_id, vmk, rng) {
                Ok(durable) => durable,
                Err(err) => {
                    let _ = self.items.pop();
                    if let Some((pos, old)) = replaced_entry {
                        self.items.insert(pos, old);
                    }
                    for new_blk in &chunk_blocks {
                        let _ = shred_and_unlink(&block_path(store_dir, new_blk), rng);
                    }
                    return Err(err);
                }
            };

        if let Some((_, old)) = replaced_entry {
            for old_blk in &old.chunk_blocks {
                let _ = shred_and_unlink(&block_path(store_dir, old_blk), rng);
            }
        }
        Ok((summary, catalog_durable))
    }

    /// Stream-reassembles and decrypts an item's payload strictly into volatile `Zeroizing<Vec<u8>>` RAM (`0` temp files).
    ///
    /// # Errors
    /// Returns [`StoreError`] if `item_id` is absent or any chunk fails authentication.
    pub fn read_item_payload(
        &self,
        store_dir: &Path,
        vault_id: &[u8; 32],
        vmk: &Key32,
        item_id: &[u8; 16],
    ) -> Result<(ItemSummary, Zeroizing<Vec<u8>>), StoreError> {
        let meta = self
            .items
            .iter()
            .find(|it| &it.id_bytes == item_id)
            .ok_or(StoreError::ItemNotFound)?;
        if meta.size_bytes > MAX_IN_RAM_GET_BYTES {
            return Err(StoreError::RequiresStreamingAccess);
        }

        let dek_wrap_key = derive_subkey(vmk, vault_id, "item.dek_wrap")?;
        let dek_aad = build_dek_aad(vault_id, item_id);
        let dek_plain = open_aead(&dek_wrap_key, &meta.wrapped_dek, &dek_aad)?;
        let dek_arr: [u8; 32] = dek_plain
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::CorruptFormat("dek_length"))?;
        let dek = Key32::from_bytes(dek_arr);

        let cap = usize::try_from(meta.size_bytes).unwrap_or(0);
        let mut assembled = Zeroizing::new(Vec::with_capacity(cap));
        for blk_id in &meta.chunk_blocks {
            let chunk_plain = read_bounded_payload_block(store_dir, vault_id, blk_id, &dek)?;
            let next_len = (assembled.len() as u64)
                .checked_add(chunk_plain.len() as u64)
                .ok_or(StoreError::CorruptFormat("assembled_size_overflow"))?;
            if next_len > meta.size_bytes || next_len > MAX_IN_RAM_GET_BYTES {
                return Err(StoreError::CorruptFormat("item_size_mismatch"));
            }
            assembled.extend_from_slice(&chunk_plain);
        }
        if (assembled.len() as u64) != meta.size_bytes {
            return Err(StoreError::CorruptFormat("item_size_mismatch"));
        }
        Ok((meta.to_summary(), assembled))
    }

    /// Cryptographically shreds an item's payload blocks from flash and removes it from the catalog.
    ///
    /// Returns `Ok(true)` if all payload chunk `.blk` files were shredded cleanly after the catalog
    /// commit landed on disk, or `Ok(false)` if catalog deletion committed cleanly on disk while one
    /// or more chunk files encountered a post-commit shred error.
    ///
    /// # Errors
    /// Returns [`StoreError`] if `item_id` is absent or saving the updated catalog fails.
    pub fn delete_item(
        &mut self,
        store_dir: &Path,
        vault_id: &[u8; 32],
        index_block_id: &[u8; 16],
        vmk: &Key32,
        item_id: &[u8; 16],
        rng: &mut dyn Csprng,
    ) -> Result<bool, StoreError> {
        let pos = self
            .items
            .iter()
            .position(|it| &it.id_bytes == item_id)
            .ok_or(StoreError::ItemNotFound)?;
        let removed = self.items.remove(pos);
        // Commit the catalog update to disk BEFORE shredding/unlinking the removed item's chunks.
        if let Err(err) = self.save_to_disk(store_dir, vault_id, index_block_id, vmk, rng) {
            self.items.insert(pos, removed);
            return Err(err);
        }
        let shred_res = shred_block_ids(store_dir, &removed.chunk_blocks, rng);
        Ok(shred_res.is_ok())
    }

    /// Encrypts up to `STREAM_CHUNK_PLAIN_MAX` (`4 MiB`) of plaintext into a single headerless
    /// `4096 B`-paged `.blk` file on disk using `dek` and returns the minted 16-byte `blk_id`.
    ///
    /// # Errors
    /// Returns [`StoreError`] if `plain_chunk.len() > STREAM_CHUNK_PLAIN_MAX` or crypto/I/O fails.
    pub fn write_encrypted_stream_block(
        store_dir: &Path,
        vault_id: &[u8; 32],
        dek: &Key32,
        plain_chunk: &[u8],
        rng: &mut dyn Csprng,
    ) -> Result<[u8; 16], StoreError> {
        if (plain_chunk.len() as u64) > MAX_ITEM_PAYLOAD_BYTES {
            return Err(StoreError::PayloadTooLarge);
        }
        if plain_chunk.len() > STREAM_CHUNK_PLAIN_MAX {
            return Err(StoreError::CorruptFormat("stream_chunk_exceeds_4mib"));
        }
        let mut blk_id = [0u8; 16];
        rng.fill_bytes(&mut blk_id)?;
        while block_path(store_dir, &blk_id).exists() {
            rng.fill_bytes(&mut blk_id)?;
        }
        let paged = encode_pages(dek, vault_id, &blk_id, plain_chunk, rng)?;
        write_synced(&block_path(store_dir, &blk_id), &paged)?;
        Ok(blk_id)
    }

    /// Commits a pre-encrypted streamed item (up to `2 GiB`) into the catalog in `O(1)` metadata time,
    /// wrapping `dek` under `vmk` and atomically saving the catalog index block before shredding any
    /// replaced item's previous `.blk` chunks.
    ///
    /// # Errors
    /// Returns [`StoreError`] if `total_bytes > MAX_ITEM_PAYLOAD_BYTES` or catalog save fails.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_prewritten_item(
        &mut self,
        store_dir: &Path,
        vault_id: &[u8; 32],
        index_block_id: &[u8; 16],
        vmk: &Key32,
        existing_id: Option<[u8; 16]>,
        kind: ItemKind,
        title: String,
        subtitle: String,
        tags: Vec<String>,
        mime_type: String,
        dek: &Key32,
        chunk_blocks: Vec<[u8; 16]>,
        total_bytes: u64,
        search_body: String,
        now_unix: u64,
        rng: &mut dyn Csprng,
    ) -> Result<ItemSummary, StoreError> {
        self.commit_prewritten_item_with_source_delete_pending(
            store_dir,
            vault_id,
            index_block_id,
            vmk,
            existing_id,
            kind,
            title,
            subtitle,
            tags,
            mime_type,
            dek,
            chunk_blocks,
            total_bytes,
            search_body,
            false,
            now_unix,
            rng,
        )
    }

    /// Variant of [`Self::commit_prewritten_item`] recording initial `source_delete_pending` state.
    ///
    /// # Errors
    /// Returns [`StoreError`] if `total_bytes > MAX_ITEM_PAYLOAD_BYTES` or catalog save fails.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_prewritten_item_with_source_delete_pending(
        &mut self,
        store_dir: &Path,
        vault_id: &[u8; 32],
        index_block_id: &[u8; 16],
        vmk: &Key32,
        existing_id: Option<[u8; 16]>,
        kind: ItemKind,
        title: String,
        subtitle: String,
        tags: Vec<String>,
        mime_type: String,
        dek: &Key32,
        chunk_blocks: Vec<[u8; 16]>,
        total_bytes: u64,
        search_body: String,
        source_delete_pending: bool,
        now_unix: u64,
        rng: &mut dyn Csprng,
    ) -> Result<ItemSummary, StoreError> {
        self.commit_prewritten_item_with_source_delete_pending_durable(
            store_dir,
            vault_id,
            index_block_id,
            vmk,
            existing_id,
            kind,
            title,
            subtitle,
            tags,
            mime_type,
            dek,
            chunk_blocks,
            total_bytes,
            search_body,
            source_delete_pending,
            now_unix,
            rng,
        )
        .map(|(summary, _)| summary)
    }

    /// Variant of [`Self::commit_prewritten_item_with_source_delete_pending`] also reporting whether
    /// the catalog commit's post-rename parent-directory `sync_all()` succeeded (`catalog_durable`).
    ///
    /// # Errors
    /// Returns [`StoreError`] if `total_bytes > MAX_ITEM_PAYLOAD_BYTES` or catalog save fails.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_prewritten_item_with_source_delete_pending_durable(
        &mut self,
        store_dir: &Path,
        vault_id: &[u8; 32],
        index_block_id: &[u8; 16],
        vmk: &Key32,
        existing_id: Option<[u8; 16]>,
        kind: ItemKind,
        title: String,
        subtitle: String,
        tags: Vec<String>,
        mime_type: String,
        dek: &Key32,
        mut chunk_blocks: Vec<[u8; 16]>,
        total_bytes: u64,
        search_body: String,
        source_delete_pending: bool,
        now_unix: u64,
        rng: &mut dyn Csprng,
    ) -> Result<(ItemSummary, bool), StoreError> {
        if total_bytes > MAX_ITEM_PAYLOAD_BYTES {
            return Err(StoreError::PayloadTooLarge);
        }
        let minted_empty_blk = if chunk_blocks.is_empty() {
            if total_bytes != 0 {
                return Err(StoreError::CorruptFormat("missing_chunk_blocks"));
            }
            let empty_id = Self::write_encrypted_stream_block(store_dir, vault_id, dek, &[], rng)?;
            chunk_blocks.push(empty_id);
            Some(empty_id)
        } else {
            None
        };

        let item_id = if let Some(id) = existing_id {
            id
        } else {
            let mut fresh = [0u8; 16];
            rng.fill_bytes(&mut fresh)?;
            fresh
        };

        let dek_wrap_key = derive_subkey(vmk, vault_id, "item.dek_wrap")?;
        let dek_aad = build_dek_aad(vault_id, &item_id);
        let wrapped_dek = seal_aead(&dek_wrap_key, dek.as_bytes(), &dek_aad, rng)?;

        let bounded_search_body: String = match kind {
            ItemKind::Note | ItemKind::Credential => search_body.chars().take(16_384).collect(),
            ItemKind::Photo | ItemKind::Document => String::new(),
        };

        let mut created_at_unix = now_unix;
        let replaced_entry = self
            .items
            .iter()
            .position(|it| it.id_bytes == item_id)
            .map(|pos| (pos, self.items.remove(pos)));
        if let Some((_, ref old)) = replaced_entry {
            created_at_unix = old.created_at_unix;
        }

        let meta = VaultItemMeta {
            id_bytes: item_id,
            kind,
            title,
            subtitle,
            tags,
            mime_type,
            size_bytes: total_bytes,
            created_at_unix,
            updated_at_unix: now_unix,
            wrapped_dek,
            chunk_blocks: chunk_blocks.clone(),
            search_body: bounded_search_body,
            source_delete_pending,
        };
        let summary = meta.to_summary();
        self.items.push(meta);

        let catalog_durable =
            match self.save_to_disk_durable(store_dir, vault_id, index_block_id, vmk, rng) {
                Ok(durable) => durable,
                Err(err) => {
                    let _ = self.items.pop();
                    if let Some((pos, old)) = replaced_entry {
                        self.items.insert(pos, old);
                    }
                    if let Some(empty_id) = minted_empty_blk {
                        let _ = shred_and_unlink(&block_path(store_dir, &empty_id), rng);
                    }
                    return Err(err);
                }
            };

        if let Some((_, old)) = replaced_entry {
            for old_blk in &old.chunk_blocks {
                if !chunk_blocks.contains(old_blk) {
                    let _ = shred_and_unlink(&block_path(store_dir, old_blk), rng);
                }
            }
        }
        Ok((summary, catalog_durable))
    }

    /// Returns `(ItemSummary, chunk_count)` without reading or decrypting any payload `.blk` files.
    ///
    /// # Errors
    /// Returns [`StoreError::ItemNotFound`] if `item_id` is absent.
    pub fn get_item_summary_and_chunk_count(
        &self,
        item_id: &[u8; 16],
    ) -> Result<(ItemSummary, usize), StoreError> {
        let meta = self
            .items
            .iter()
            .find(|it| &it.id_bytes == item_id)
            .ok_or(StoreError::ItemNotFound)?;
        Ok((meta.to_summary(), meta.chunk_blocks.len()))
    }

    /// Unwraps an item's 256-bit `DEK` and returns `(ItemSummary, Key32, Vec<block_id>)` for
    /// out-of-lock streaming integrity verification.
    ///
    /// # Errors
    /// Returns [`StoreError`] if `item_id` is absent or `wrapped_dek` fails authentication.
    pub fn unwrap_item_stream_plan(
        &self,
        vault_id: &[u8; 32],
        vmk: &Key32,
        item_id: &[u8; 16],
    ) -> Result<(ItemSummary, Key32, Vec<[u8; 16]>), StoreError> {
        let meta = self
            .items
            .iter()
            .find(|it| &it.id_bytes == item_id)
            .ok_or(StoreError::ItemNotFound)?;
        let dek_wrap_key = derive_subkey(vmk, vault_id, "item.dek_wrap")?;
        let dek_aad = build_dek_aad(vault_id, item_id);
        let dek_plain = open_aead(&dek_wrap_key, &meta.wrapped_dek, &dek_aad)?;
        let dek_arr: [u8; 32] = dek_plain
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::CorruptFormat("dek_length"))?;
        Ok((
            meta.to_summary(),
            Key32::from_bytes(dek_arr),
            meta.chunk_blocks.clone(),
        ))
    }

    /// Reads, authenticates, and decrypts a single `.blk` chunk (`<= 4 MiB`) of `item_id` into
    /// volatile `Zeroizing<Vec<u8>>` RAM (`0` temp files, constant RAM across `2 GiB` items).
    ///
    /// # Errors
    /// Returns [`StoreError::ItemNotFound`], [`StoreError::ChunkOutOfRange`], or AEAD/I/O errors.
    pub fn read_item_chunk(
        &self,
        store_dir: &Path,
        vault_id: &[u8; 32],
        vmk: &Key32,
        item_id: &[u8; 16],
        chunk_index: usize,
    ) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let meta = self
            .items
            .iter()
            .find(|it| &it.id_bytes == item_id)
            .ok_or(StoreError::ItemNotFound)?;
        let blk_id = meta
            .chunk_blocks
            .get(chunk_index)
            .ok_or(StoreError::ChunkOutOfRange)?;

        let dek_wrap_key = derive_subkey(vmk, vault_id, "item.dek_wrap")?;
        let dek_aad = build_dek_aad(vault_id, item_id);
        let dek_plain = open_aead(&dek_wrap_key, &meta.wrapped_dek, &dek_aad)?;
        let dek_arr: [u8; 32] = dek_plain
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::CorruptFormat("dek_length"))?;
        let dek = Key32::from_bytes(dek_arr);

        read_bounded_payload_block(store_dir, vault_id, blk_id, &dek)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::list_block_ids;
    use std::fs;
    use stronghold_crypto::DeterministicCsprng;

    #[test]
    fn write_synced_atomic_overwrite_leaves_zero_temp_files() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_write_synced_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let target = tmp.join("atomic_block.blk");
        write_synced(&target, &[0x11; 4096]).unwrap();
        assert_eq!(fs::read(&target).unwrap(), vec![0x11; 4096]);

        write_synced(&target, &[0x22; 4096]).unwrap();
        assert_eq!(fs::read(&target).unwrap(), vec![0x22; 4096]);

        // Verify zero leftover `.tmp.*` sibling files exist in directory
        for entry in fs::read_dir(&tmp).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains(".tmp."),
                "unexpected leftover temp file: {name}"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    /// Synthetic 16 KiB-search-body note whose JSON width is constant (every id byte has 3 digits),
    /// so the largest catalog that fits the `32 MiB` bound can be computed instead of searched for.
    fn synthetic_note(n: usize) -> VaultItemMeta {
        let mut id = [100u8; 16];
        id[0] += (n % 100) as u8;
        id[1] += ((n / 100) % 100) as u8;
        id[2] += ((n / 10_000) % 100) as u8;
        VaultItemMeta {
            id_bytes: id,
            kind: ItemKind::Note,
            title: format!("synthetic note {n:06}"),
            subtitle: String::new(),
            tags: Vec::new(),
            mime_type: "text/plain".to_owned(),
            size_bytes: 16_384,
            created_at_unix: 1_700_000_000,
            updated_at_unix: 1_700_000_000,
            wrapped_dek: vec![0xA5; 72],
            chunk_blocks: Vec::new(),
            search_body: "a".repeat(16_384),
            source_delete_pending: false,
        }
    }

    /// Largest JSON length that still encodes to `<= MAX_ENCODED_CATALOG_BYTES` on disk.
    const MAX_CATALOG_JSON_BYTES: usize = (MAX_ENCODED_CATALOG_BYTES / PAGE_BYTES) * PAGE_DATA_CAP;

    /// Returns a catalog holding the largest number of [`synthetic_note`] items that fits the bound.
    fn catalog_at_capacity() -> VaultCatalog {
        let json_len = |count: usize| {
            let mut probe = VaultCatalog::new();
            probe.items.extend((0..count).map(synthetic_note));
            serde_json::to_vec(&probe).unwrap().len()
        };
        let per_item = json_len(3) - json_len(2);
        let base = json_len(2) - 2 * per_item;
        let max_items = (MAX_CATALOG_JSON_BYTES - base) / per_item;
        assert!(
            max_items > 1_000,
            "bound should allow thousands of long notes"
        );

        let mut cat = VaultCatalog::new();
        cat.items.extend((0..max_items).map(synthetic_note));
        let full_len = serde_json::to_vec(&cat).unwrap().len();
        assert!(full_len <= MAX_CATALOG_JSON_BYTES && full_len + per_item > MAX_CATALOG_JSON_BYTES);
        cat
    }

    #[test]
    fn save_refuses_catalog_past_the_load_bound_and_rolls_back() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_catalog_cap_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x73; 32]);
        let vid = [0x46; 32];
        let idx_blk = [0x91; 16];
        let vmk = Key32::from_bytes([0xD5; 32]);
        let idx_key = derive_subkey(&vmk, &vid, "catalog.index").unwrap();

        // `encoded_catalog_len` is exactly what `encode_pages` writes, and the save bound equals the
        // `load_from_disk` bound: MAX_CATALOG_JSON_BYTES fits, one byte more does not.
        for len in [
            0usize,
            1,
            PAGE_DATA_CAP,
            PAGE_DATA_CAP + 1,
            3 * PAGE_DATA_CAP,
        ] {
            let paged = encode_pages(&idx_key, &vid, &idx_blk, &vec![0x41; len], &mut rng).unwrap();
            assert_eq!(paged.len(), encoded_catalog_len(len));
        }
        assert_eq!(
            encoded_catalog_len(MAX_CATALOG_JSON_BYTES),
            MAX_ENCODED_CATALOG_BYTES
        );
        assert!(encoded_catalog_len(MAX_CATALOG_JSON_BYTES + 1) > MAX_ENCODED_CATALOG_BYTES);

        // A small catalog is on disk; then the in-RAM catalog grows to capacity.
        let mut small = VaultCatalog::new();
        small.items.push(synthetic_note(999_999));
        small
            .save_to_disk(&tmp, &vid, &idx_blk, &vmk, &mut rng)
            .unwrap();
        drop(small);
        let on_disk = fs::read(block_path(&tmp, &idx_blk)).unwrap();
        let mut cat = catalog_at_capacity();
        let max_items = cat.len();

        // One more item would encode past the bound: refused before any write, index untouched.
        cat.items.push(synthetic_note(max_items));
        assert!(matches!(
            cat.save_to_disk(&tmp, &vid, &idx_blk, &vmk, &mut rng),
            Err(StoreError::CatalogCapacityExceeded)
        ));
        let _ = cat.items.pop();
        assert_eq!(fs::read(block_path(&tmp, &idx_blk)).unwrap(), on_disk);

        // A real mutation at capacity fails cleanly: RAM catalog rolled back, the freshly written
        // payload chunk shredded, and the on-disk index byte-identical (the vault still unlocks).
        let blocks_before = list_block_ids(&tmp).unwrap();
        let put = cat.put_item(
            &tmp,
            &vid,
            &idx_blk,
            &vmk,
            None,
            ItemKind::Note,
            "one note too many".to_owned(),
            String::new(),
            Vec::new(),
            "text/plain".to_owned(),
            "b".repeat(16_384).as_bytes(),
            1_700_000_100,
            &mut rng,
        );
        assert!(matches!(put, Err(StoreError::CatalogCapacityExceeded)));
        assert_eq!(cat.len(), max_items);
        assert_eq!(list_block_ids(&tmp).unwrap(), blocks_before);
        assert_eq!(fs::read(block_path(&tmp, &idx_blk)).unwrap(), on_disk);
        assert_eq!(
            VaultCatalog::load_from_disk(&tmp, &vid, &idx_blk, &vmk)
                .unwrap()
                .len(),
            1
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "three 32 MiB AEAD passes; exercised by the --release suite"
    )]
    fn largest_saveable_catalog_loads_and_stays_usable() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_catalog_cap_roundtrip_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x74; 32]);
        let vid = [0x47; 32];
        let idx_blk = [0x92; 16];
        let vmk = Key32::from_bytes([0xD6; 32]);

        let mut cat = catalog_at_capacity();
        let max_items = cat.len();
        cat.save_to_disk(&tmp, &vid, &idx_blk, &vmk, &mut rng)
            .unwrap();
        let disk_len = fs::metadata(block_path(&tmp, &idx_blk)).unwrap().len();
        // Within one synthetic note (< 8 pages) of the bound, and never past it.
        assert!(disk_len <= MAX_ENCODED_CATALOG_BYTES as u64);
        assert!(disk_len + (8 * PAGE_BYTES) as u64 > MAX_ENCODED_CATALOG_BYTES as u64);
        assert_eq!(
            VaultCatalog::load_from_disk(&tmp, &vid, &idx_blk, &vmk)
                .unwrap()
                .len(),
            max_items
        );

        // Deleting makes room again, so a full vault stays usable.
        let victim = cat.items[0].id_bytes;
        cat.delete_item(&tmp, &vid, &idx_blk, &vmk, &victim, &mut rng)
            .unwrap();
        cat.put_item(
            &tmp,
            &vid,
            &idx_blk,
            &vmk,
            None,
            ItemKind::Note,
            "fits after delete".to_owned(),
            String::new(),
            Vec::new(),
            "text/plain".to_owned(),
            b"short body",
            1_700_000_200,
            &mut rng,
        )
        .unwrap();
        assert_eq!(cat.len(), max_items);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn catalog_put_item_safe_replacement_and_multi_chunk_64kib_crud() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_catalog_replace_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x61; 32]);
        let vid = [0x45; 32];
        let idx_blk = [0x90; 16];
        let vmk = Key32::from_bytes([0xD4; 32]);

        let mut cat = VaultCatalog::new();
        assert!(cat.is_empty());

        // Insert a 140 KiB multi-chunk document (3 x 64 KiB chunks)
        let initial_payload = vec![0x5A; 140_000];
        let sum1 = cat
            .put_item(
                &tmp,
                &vid,
                &idx_blk,
                &vmk,
                None,
                ItemKind::Document,
                "Field Report v1.pdf".to_owned(),
                "Draft 1".to_owned(),
                vec!["legal".to_owned(), "audit".to_owned()],
                "application/pdf".to_owned(),
                &initial_payload,
                1_700_001_000,
                &mut rng,
            )
            .unwrap();
        assert_eq!(cat.len(), 1);
        let item_id = crate::hex_decode_16(&sum1.id).unwrap();
        let blocks_v1 = cat.live_block_set(idx_blk);
        assert_eq!(blocks_v1.len(), 1 + 3); // 1 index block + 3 payload chunks

        // Replace item in place with a 10 KiB updated payload (1 chunk)
        let updated_payload = b"Updated investigation memo with searchable keyword alpha-bravo";
        let sum2 = cat
            .put_item(
                &tmp,
                &vid,
                &idx_blk,
                &vmk,
                Some(item_id),
                ItemKind::Note,
                "Field Report v2.md".to_owned(),
                "Final".to_owned(),
                vec!["legal".to_owned()],
                "text/markdown".to_owned(),
                updated_payload,
                1_700_002_000,
                &mut rng,
            )
            .unwrap();
        assert_eq!(sum2.id, sum1.id);
        assert_eq!(sum2.created_at_unix, 1_700_001_000);
        assert_eq!(sum2.updated_at_unix, 1_700_002_000);

        // Reload catalog from disk and verify old 3 chunks were shredded & unlinked cleanly
        let reloaded = VaultCatalog::load_from_disk(&tmp, &vid, &idx_blk, &vmk).unwrap();
        assert_eq!(reloaded.len(), 1);
        let blocks_on_disk: BTreeSet<[u8; 16]> =
            list_block_ids(&tmp).unwrap().into_iter().collect();
        assert_eq!(blocks_on_disk, reloaded.live_block_set(idx_blk));
        assert_eq!(blocks_on_disk.len(), 1 + 1);

        let (_, read_back) = reloaded
            .read_item_payload(&tmp, &vid, &vmk, &item_id)
            .unwrap();
        assert_eq!(read_back.as_slice(), updated_payload);
        assert_eq!(
            reloaded.search("alpha-bravo", Some(ItemKind::Note)).len(),
            1
        );
        assert!(
            reloaded
                .search("alpha-bravo", Some(ItemKind::Photo))
                .is_empty()
        );

        // Delete item -> saves catalog first, then unlinks payload chunk
        let mut reloaded_mut = reloaded;
        reloaded_mut
            .delete_item(&tmp, &vid, &idx_blk, &vmk, &item_id, &mut rng)
            .unwrap();
        let after_del = VaultCatalog::load_from_disk(&tmp, &vid, &idx_blk, &vmk).unwrap();
        assert!(after_del.is_empty());
        assert_eq!(list_block_ids(&tmp).unwrap(), vec![idx_blk]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn catalog_4mib_streaming_blocks_commit_chunk_reads_and_64mib_vs_2gib_guards() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_catalog_stream_4mib_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x77; 32]);
        let vid = [0x31; 32];
        let idx_blk = [0x92; 16];
        let vmk = Key32::from_bytes([0xE5; 32]);
        let dek = Key32::from_bytes([0xC7; 32]);

        let mut cat = VaultCatalog::new();

        // Write 2 x 4 MiB + 1 x 512 KiB streamed encrypted blocks (8.5 MiB total)
        let chunk0 = vec![0xA1; STREAM_CHUNK_PLAIN_MAX];
        let chunk1 = vec![0xB2; STREAM_CHUNK_PLAIN_MAX];
        let chunk2 = vec![0xC3; 512 * 1024];

        let b0 = VaultCatalog::write_encrypted_stream_block(&tmp, &vid, &dek, &chunk0, &mut rng)
            .unwrap();
        // 4 MiB / 4054 B = 1,035 pages * 4096 B = 4,239,360 B on disk
        assert_eq!(
            fs::metadata(block_path(&tmp, &b0)).unwrap().len(),
            1_035 * (crate::PAGE_BYTES as u64)
        );
        let b1 = VaultCatalog::write_encrypted_stream_block(&tmp, &vid, &dek, &chunk1, &mut rng)
            .unwrap();
        let b2 = VaultCatalog::write_encrypted_stream_block(&tmp, &vid, &dek, &chunk2, &mut rng)
            .unwrap();

        // Reject > 4 MiB single block write
        let oversized_chunk = vec![0u8; STREAM_CHUNK_PLAIN_MAX + 1];
        assert!(
            VaultCatalog::write_encrypted_stream_block(
                &tmp,
                &vid,
                &dek,
                &oversized_chunk,
                &mut rng
            )
            .is_err()
        );

        let total_bytes = (chunk0.len() + chunk1.len() + chunk2.len()) as u64;
        let summary = cat
            .commit_prewritten_item(
                &tmp,
                &vid,
                &idx_blk,
                &vmk,
                None,
                ItemKind::Document,
                "Evidence Dump.mkv".to_owned(),
                "4 MiB Streamed".to_owned(),
                vec!["video".to_owned()],
                "video/x-matroska".to_owned(),
                &dek,
                vec![b0, b1, b2],
                total_bytes,
                String::new(),
                1_700_100_000,
                &mut rng,
            )
            .unwrap();
        let item_id = crate::hex_decode_16(&summary.id).unwrap();

        let (meta_sum, chunk_count) = cat.get_item_summary_and_chunk_count(&item_id).unwrap();
        assert_eq!(meta_sum.size_bytes, total_bytes);
        assert_eq!(chunk_count, 3);

        let c0_read = cat.read_item_chunk(&tmp, &vid, &vmk, &item_id, 0).unwrap();
        let c1_read = cat.read_item_chunk(&tmp, &vid, &vmk, &item_id, 1).unwrap();
        let c2_read = cat.read_item_chunk(&tmp, &vid, &vmk, &item_id, 2).unwrap();
        assert_eq!(c0_read.as_slice(), chunk0.as_slice());
        assert_eq!(c1_read.as_slice(), chunk1.as_slice());
        assert_eq!(c2_read.as_slice(), chunk2.as_slice());
        assert!(matches!(
            cat.read_item_chunk(&tmp, &vid, &vmk, &item_id, 3),
            Err(StoreError::ChunkOutOfRange)
        ));

        // Verify metadata ceiling guards: > 64 MiB (up to 2 GiB) commits cleanly via streaming,
        // while single-buffer read_item_payload rejects > 64 MiB with RequiresStreamingAccess,
        // and > 2 GiB is rejected with PayloadTooLarge!
        let large_size_1_5_gib: u64 = 1536 * 1024 * 1024;
        let large_blk =
            VaultCatalog::write_encrypted_stream_block(&tmp, &vid, &dek, &[0x55; 4096], &mut rng)
                .unwrap();
        let large_sum = cat
            .commit_prewritten_item(
                &tmp,
                &vid,
                &idx_blk,
                &vmk,
                None,
                ItemKind::Document,
                "DiskImage.iso".to_owned(),
                "1.5 GiB".to_owned(),
                vec![],
                "application/octet-stream".to_owned(),
                &dek,
                vec![large_blk],
                large_size_1_5_gib,
                String::new(),
                1_700_100_050,
                &mut rng,
            )
            .unwrap();
        let large_id = crate::hex_decode_16(&large_sum.id).unwrap();
        assert!(matches!(
            cat.read_item_payload(&tmp, &vid, &vmk, &large_id),
            Err(StoreError::RequiresStreamingAccess)
        ));
        assert_eq!(
            cat.read_item_chunk(&tmp, &vid, &vmk, &large_id, 0)
                .unwrap()
                .as_slice(),
            &[0x55; 4096]
        );

        assert!(matches!(
            cat.commit_prewritten_item(
                &tmp,
                &vid,
                &idx_blk,
                &vmk,
                None,
                ItemKind::Document,
                "TooHuge.bin".to_owned(),
                String::new(),
                vec![],
                "application/octet-stream".to_owned(),
                &dek,
                vec![large_blk],
                MAX_ITEM_PAYLOAD_BYTES + 1,
                String::new(),
                1_700_100_060,
                &mut rng,
            ),
            Err(StoreError::PayloadTooLarge)
        ));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bounded_payload_reader_size_mismatch_and_stale_temp_file_sweeper() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_bounded_and_sweep_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x49; 32]);
        let vid = [0x22; 32];
        let idx_blk = [0x81; 16];
        let vmk = Key32::from_bytes([0xD1; 32]);
        let dek = Key32::from_bytes([0xB4; 32]);

        // 1. Oversized (> 1,035 * 4096 B) .blk file is rejected before allocating Vec
        let bad_blk_id = [0xAA; 16];
        let bad_path = block_path(&tmp, &bad_blk_id);
        {
            let f = File::create(&bad_path).unwrap();
            f.set_len((MAX_ENCODED_PAYLOAD_BLOCK_BYTES + PAGE_BYTES) as u64)
                .unwrap();
        }
        assert!(matches!(
            read_bounded_payload_block(&tmp, &vid, &bad_blk_id, &dek),
            Err(StoreError::CorruptFormat("payload_block_size_bounds"))
        ));
        let _ = fs::remove_file(&bad_path);

        // 2. Mismatched meta.size_bytes vs actual decrypted payload is rejected by read_item_payload
        let mut cat = VaultCatalog::new();
        let real_blk =
            VaultCatalog::write_encrypted_stream_block(&tmp, &vid, &dek, b"hello", &mut rng)
                .unwrap();
        let mismatch_sum = cat
            .commit_prewritten_item(
                &tmp,
                &vid,
                &idx_blk,
                &vmk,
                None,
                ItemKind::Note,
                "Mismatch".to_owned(),
                String::new(),
                vec![],
                "text/plain".to_owned(),
                &dek,
                vec![real_blk],
                999, // Lies about size_bytes (actual is 5 B)
                String::new(),
                1_700_300_000,
                &mut rng,
            )
            .unwrap();
        let mismatch_id = crate::hex_decode_16(&mismatch_sum.id).unwrap();
        assert!(matches!(
            cat.read_item_payload(&tmp, &vid, &vmk, &mismatch_id),
            Err(StoreError::CorruptFormat("item_size_mismatch"))
        ));

        // 3. Stale <name>.tmp.<16hex> files from interrupted write_synced are swept
        let stale1 = tmp.join("manifest.bin.tmp.0123456789abcdef");
        let stale2 = tmp.join("deadbeef00112233445566778899aabb.blk.tmp.fedcba9876543210");
        let keep_non_tmp = tmp.join("manifest.bin");
        fs::write(&stale1, [0x42; 128]).unwrap();
        fs::write(&stale2, [0x99; 4096]).unwrap();
        fs::write(&keep_non_tmp, [0x11; 4096]).unwrap();

        let swept = crate::sweep_stale_temp_files(&tmp, &mut rng).unwrap();
        assert_eq!(swept, 2);
        assert!(!stale1.exists() && !stale2.exists());
        assert!(keep_non_tmp.exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn catalog_save_refuses_to_overwrite_existing_index_with_wrong_vmk() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_catalog_wrong_vmk_guard_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x63; 32]);
        let vid = [0x51; 32];
        let idx_blk = [0xA4; 16];
        let vmk_good = Key32::from_bytes([0x19; 32]);
        let vmk_wrong = Key32::from_bytes([0x91; 32]);

        let mut cat = VaultCatalog::new();
        let (note_a, durable_a) = cat
            .put_item_with_source_delete_pending_durable(
                &tmp,
                &vid,
                &idx_blk,
                &vmk_good,
                None,
                ItemKind::Note,
                "ProtectedAnchor".to_owned(),
                "page0-auth".to_owned(),
                vec!["b1".to_owned()],
                "text/plain".to_owned(),
                &vec![b'x'; 8_192],
                false,
                1_700_400_000,
                &mut rng,
            )
            .unwrap();
        assert!(durable_a);
        let idx_path = block_path(&tmp, &idx_blk);
        let disk_before = fs::read(&idx_path).unwrap();
        assert!(disk_before.len() >= 2 * PAGE_BYTES);

        // Wrong VMK (e.g. simulated torn key) MUST be rejected before touching the existing index `.blk`.
        let rogue = VaultCatalog::new();
        assert!(matches!(
            rogue.save_to_disk(&tmp, &vid, &idx_blk, &vmk_wrong, &mut rng),
            Err(StoreError::Crypto(_))
        ));
        assert!(matches!(
            rogue.save_to_disk_durable(&tmp, &vid, &idx_blk, &vmk_wrong, &mut rng),
            Err(StoreError::Crypto(_))
        ));
        assert!(matches!(
            cat.put_item(
                &tmp,
                &vid,
                &idx_blk,
                &vmk_wrong,
                None,
                ItemKind::Note,
                "MustReject".to_owned(),
                String::new(),
                vec![],
                "text/plain".to_owned(),
                b"never committed",
                1_700_400_010,
                &mut rng,
            ),
            Err(StoreError::Crypto(_))
        ));
        assert_eq!(fs::read(&idx_path).unwrap(), disk_before);

        // Reload under genuine VMK succeeds with original item intact.
        let mut loaded = VaultCatalog::load_from_disk(&tmp, &vid, &idx_blk, &vmk_good).unwrap();
        assert_eq!(loaded.len(), 1);
        let note_id = crate::hex_decode_16(&note_a.id).unwrap();
        let (_, payload) = loaded
            .read_item_payload(&tmp, &vid, &vmk_good, &note_id)
            .unwrap();
        assert_eq!(payload.len(), 8_192);

        // Also verify batch `delete_item` returns `Ok(false)` (never `Err`) if a chunk shred fails
        // AFTER the catalog deletion has already committed on disk.
        let chunk_to_sabotage = loaded.items[0].chunk_blocks[0];
        let sab_path = block_path(&tmp, &chunk_to_sabotage);
        fs::remove_file(&sab_path).unwrap();
        fs::create_dir_all(sab_path.join("non_empty")).unwrap();
        let clean_shred = loaded
            .delete_item(&tmp, &vid, &idx_blk, &vmk_good, &note_id, &mut rng)
            .unwrap();
        assert!(!clean_shred);
        assert!(
            VaultCatalog::load_from_disk(&tmp, &vid, &idx_blk, &vmk_good)
                .unwrap()
                .is_empty()
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn source_delete_pending_false_omitted_in_serialized_catalog_json() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_catalog_compact_sdp_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x64; 32]);
        let vid = [0x52; 32];
        let idx_blk = [0xA5; 16];
        let vmk = Key32::from_bytes([0x2A; 32]);

        let mut cat = VaultCatalog::new();
        let false_item = cat
            .put_item_with_source_delete_pending(
                &tmp,
                &vid,
                &idx_blk,
                &vmk,
                None,
                ItemKind::Note,
                "DefaultCopyItem".to_owned(),
                String::new(),
                vec![],
                "text/plain".to_owned(),
                b"zero extra catalog bytes when flag is false",
                false,
                1_700_500_000,
                &mut rng,
            )
            .unwrap();
        assert!(!false_item.source_delete_pending);

        let json_false_only = serde_json::to_string(&cat).unwrap();
        assert!(
            !json_false_only.contains("\"source_delete_pending\""),
            "source_delete_pending=false must be omitted from serialized VaultCatalog JSON: {json_false_only}"
        );

        let true_item = cat
            .put_item_with_source_delete_pending(
                &tmp,
                &vid,
                &idx_blk,
                &vmk,
                None,
                ItemKind::Document,
                "PendingMoveItem.bin".to_owned(),
                String::new(),
                vec![],
                "application/octet-stream".to_owned(),
                b"pending source URI deletion",
                true,
                1_700_500_001,
                &mut rng,
            )
            .unwrap();
        assert!(true_item.source_delete_pending);

        let json_mixed = serde_json::to_string(&cat).unwrap();
        assert_eq!(
            json_mixed.matches("\"source_delete_pending\":true").count(),
            1
        );
        assert!(!json_mixed.contains("\"source_delete_pending\":false"));

        let reloaded = VaultCatalog::load_from_disk(&tmp, &vid, &idx_blk, &vmk).unwrap();
        let summaries = reloaded.search("", None);
        assert_eq!(summaries.len(), 2);
        let s_false = summaries.iter().find(|s| s.id == false_item.id).unwrap();
        let s_true = summaries.iter().find(|s| s.id == true_item.id).unwrap();
        assert!(!s_false.source_delete_pending);
        assert_eq!(s_false.revision_tag, false_item.revision_tag);
        assert!(s_true.source_delete_pending);
        assert_eq!(s_true.revision_tag, true_item.revision_tag);

        let _ = fs::remove_dir_all(&tmp);
    }
}
