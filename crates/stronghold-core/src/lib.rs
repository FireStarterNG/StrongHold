//! `stronghold-core`: Counter-forensic vault engine, Chameleon Dual-Slot
//! Duress Automaton ("Any Biometric = Silent Duress" + Duress PIN), RAM EXIF scrubber,
//! Post-Quantum Quick-Drop sweeper, and `.shvault` PQ dead-drop archive support.

pub mod base64;
#[cfg(test)]
mod duress_regressions;
pub mod exif;
pub mod key_arena;
pub mod shvault;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use stronghold_crypto::{
    Argon2Params, CryptoError, Csprng, Key32, OsCsprng, PqKemKeypair, PqKemPublicKey,
    PqSigningKeypair, derive_subkey,
};
use stronghold_store::{
    CHUNK_PLAIN_MAX, CompartmentRole, ItemKind, ItemSummary, MAX_IN_RAM_GET_BYTES,
    MAX_ITEM_PAYLOAD_BYTES, ManifestHeader, OpenedQuickDrop, PAGE_BYTES, QuickDropChunkedV2,
    QuickDropPayload, STREAM_CHUNK_PLAIN_MAX, SlotPayload, StoreError, VaultCatalog, block_path,
    decode_pages, encode_pages, hex_decode_16, hex_encode_16, list_block_ids,
    read_bounded_payload_block, seal_quick_drop_block, seal_quick_drop_chunked_v2,
    shred_and_unlink, shred_block_ids, shred_complement_blocks, sweep_stale_temp_files,
    try_open_quick_drop_block, verify_first_page_only, write_synced,
};

pub use base64::{b64_decode, b64_encode};
pub use exif::strip_image_metadata_in_ram;
pub use key_arena::{
    ArenaProtectedKey32, AtomicFallbackKeyArena, KEY_ARENA_BYTES, KEY_ARENA_SLOT_BYTES,
    KEY_ARENA_SLOTS, KeyArenaProvider, active_key_arena, begin_key_arena_wipe, end_key_arena_wipe,
    register_key_arena_provider, wipe_active_key_arena, wipe_fallback_key_arena_signal_safe,
};
pub use shvault::{
    ExportedItemRecord, ShVaultArchive, create_shvault_archive, open_shvault_archive,
};

use subtle::ConstantTimeEq as _;

const MANIFEST_FILENAME: &str = "manifest.bin";
const LEGACY_DURESS_PENDING_FILENAME: &str = "duress.pending";
const MAX_CONCURRENT_STREAMS: usize = 4;
const SEARCH_PREFIX_CAP_BYTES: usize = 16_384;
const META_PREVIEW_CAP_BYTES: usize = 32_768;
const MAX_DURESS_MARKER_BYTES: usize = 4 * 1024 * 1024;

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

fn next_session_id() -> u64 {
    NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed)
}

/// Core vault errors (zero PII or key material in error messages).
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("vault not initialized")]
    NotInitialized,
    #[error("vault already initialized")]
    AlreadyInitialized,
    #[error("vault is locked")]
    VaultLocked,
    #[error("authentication failed")]
    Unauthorized,
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("storage error: {0}")]
    Store(#[from] StoreError),
}

/// Silicon enclave key action requested from the native iOS (Secure Enclave) or Android (StrongBox/TEE) shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum HardwareDirective {
    /// No silicon key mutation needed.
    None,
    /// Duress triggered: delete `alias_index` (`0` = `k0`, `1` = `k1`) from silicon immediately
    /// and mint a fresh chaff-wrapping key under that alias so hardware slot counts stay uniform
    /// and pre-duress NAND snapshots become permanently undecryptable.
    RotateAliasToChaff {
        alias_index: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        op_id: Option<String>,
    },
}

/// Public UI state snapshot (intentionally never reveals whether an unlocked vault is Primary or Decoy!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultStatus {
    pub initialized: bool,
    pub unlocked: bool,
    /// True during Phase 1 of the two-phase silicon-first duress protocol (or interrupted-duress
    /// startup recovery) until native silicon key rotation is confirmed via `confirm_duress_shred`.
    #[serde(default)]
    pub duress_pending: bool,
    pub item_count: usize,
    pub quick_drop_available: bool,
    /// True when the active `16 KiB` OS `KeyArena` pages are locked in RAM via `libc::mlock`.
    #[serde(default)]
    pub key_arena_mlocked: bool,
    /// Hex-encoded `BLAKE3` fingerprint of the active compartment's `ML-KEM-768 + X25519` public key (when unlocked).
    pub pq_kem_fingerprint_hex: Option<String>,
    /// Base64-encoded `1,216 B` `ML-KEM-768 + X25519` public key for receiving `.shvault` dead-drops (when unlocked).
    pub pq_kem_public_key_b64: Option<String>,
}

mod b64_bytes {
    use serde::{Deserialize as _, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = Zeroizing::new(crate::b64_encode(bytes));
        serializer.serialize_str(&encoded)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = Zeroizing::new(String::deserialize(deserializer)?);
        crate::b64_decode(&s).map_err(serde::de::Error::custom)
    }
}

mod b64_block_ids {
    use serde::{Deserialize as _, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(blocks: &[[u8; 16]], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut flat = Zeroizing::new(Vec::with_capacity(blocks.len() * 16));
        for blk in blocks {
            flat.extend_from_slice(blk);
        }
        let encoded = Zeroizing::new(crate::b64_encode(&flat));
        serializer.serialize_str(&encoded)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<[u8; 16]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = Zeroizing::new(String::deserialize(deserializer)?);
        let flat = Zeroizing::new(crate::b64_decode(&s).map_err(serde::de::Error::custom)?);
        let (chunks, rem) = flat.as_chunks::<16>();
        if !rem.is_empty() {
            return Err(serde::de::Error::custom("block_ids_not_16b_aligned"));
        }
        Ok(chunks.to_vec())
    }
}

const DURESS_MARKER_V2: u8 = 2;
const DURESS_MARKER_V3: u8 = 3;

/// Self-authenticating `1`-page (`4096 B`) header at page `0` (`[0..4096]`) of a `v3` pending duress
/// marker `.blk`, sealed under `derive_subkey(marker_key, vault_id, "duress.marker.hdr.v3")` so cold
/// boot probes page `0` in `O(1)` across the full `4 MiB` marker range and fails closed on any tail truncation.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct DuressMarkerHeaderV3 {
    version: u8,
    op_id: [u8; 16],
    primary_slot_index: u8,
    primary_alias_index: u8,
    decoy_index_block_id: [u8; 16],
    body_pages: u32,
}

/// Disguised hardware-keyed `4096 B`-paged `.blk` crash-recovery record (`version = 3` body, or legacy
/// `version = 2`) persisted to `store/<random_32_hex>.blk` in Phase 1 (indistinguishable from chaff offline).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct DuressPendingRecord {
    version: u8,
    op_id: [u8; 16],
    primary_slot_index: u8,
    primary_alias_index: u8,
    decoy_index_block_id: [u8; 16],
    #[serde(with = "b64_block_ids")]
    decoy_live_blocks: Vec<[u8; 16]>,
    #[serde(with = "b64_bytes")]
    decoy_qdrop_pk_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    repair_decoy_index_paged: Vec<u8>,
}

/// Cold-boot recovered pending duress record held until native silicon deletion is confirmed via
/// `confirm_duress_shred` (strict silicon-first ordering, zero secret keys in RAM).
#[derive(Zeroize, ZeroizeOnDrop)]
struct ColdBootDuressRecovery {
    marker_block_id: [u8; 16],
    record: DuressPendingRecord,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColdBootMarkerOutcome {
    None,
    Recoverable { alias_index: u8, op_id: [u8; 16] },
    CorruptFenced,
}

impl ColdBootMarkerOutcome {
    const fn is_pending(self) -> bool {
        !matches!(self, Self::None)
    }
}

enum DuressMarkerReadOutcome {
    NotMarker,
    Recovered(DuressPendingRecord),
    CorruptAuthenticated,
}

/// Unwrapped Decoy credentials held in volatile Rust RAM between Phase 1 (silicon deletion directive)
/// and Phase 2 (`confirm_duress_shred`) without opening `UnlockedSession` prematurely.
#[derive(Zeroize, ZeroizeOnDrop)]
struct PendingDuressState {
    op_id: [u8; 16],
    marker_block_id: [u8; 16],
    marker_key: ArenaProtectedKey32,
    decoy_vmk: ArenaProtectedKey32,
    primary_slot_to_shred: usize,
    primary_alias_to_rotate: u8,
    vault_id: [u8; 32],
    #[zeroize(skip)]
    kdf_params: Argon2Params,
    payload: SlotPayload,
    record_for_recovery: DuressPendingRecord,
}

/// Active unlocked compartment session held strictly in volatile Rust RAM (`ZeroizeOnDrop`).
#[derive(Zeroize, ZeroizeOnDrop)]
struct UnlockedSession {
    #[zeroize(skip)]
    session_id: u64,
    #[zeroize(skip)]
    role: CompartmentRole,
    hw_alias_index: u8,
    vault_id: [u8; 32],
    index_block_id: [u8; 16],
    vmk: ArenaProtectedKey32,
    catalog: VaultCatalog,
    pq_kem: PqKemKeypair,
    pq_sig: PqSigningKeypair,
    #[zeroize(skip)]
    kdf_params: Argon2Params,
}

/// Target compartment mode for an active chunked upload stream.
#[derive(Zeroize, ZeroizeOnDrop)]
enum UploadStreamMode {
    UnlockedVault {
        existing_id: Option<[u8; 16]>,
        #[zeroize(skip)]
        owner_session_id: u64,
        source_delete_pending: bool,
    },
    LockedQuickDrop {
        #[zeroize(skip)]
        recipient_pk: PqKemPublicKey,
    },
}

/// Active constant-RAM (`<= 4 MiB` buffer) upload stream (`ZeroizeOnDrop`).
#[derive(Zeroize, ZeroizeOnDrop)]
struct ActiveUploadStream {
    mode: UploadStreamMode,
    #[zeroize(skip)]
    store_dir: PathBuf,
    vault_id: [u8; 32],
    #[zeroize(skip)]
    kind: ItemKind,
    title: String,
    subtitle: String,
    tags: Vec<String>,
    mime_type: String,
    created_at_unix: u64,
    dek: ArenaProtectedKey32,
    written_blocks: Vec<[u8; 16]>,
    total_bytes: u64,
    pending_buf: Vec<u8>,
    photo_buf: Vec<u8>,
    search_prefix: Vec<u8>,
    #[zeroize(skip)]
    stream_hasher: blake3::Hasher,
}

/// Out-of-lock streaming integrity verification plan (`ZeroizeOnDrop`), allowing `2 GiB` (`512`-chunk)
/// `XChaCha20-Poly1305` + `BLAKE3` verification without holding the global engine mutex.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PreparedItemVerification {
    #[zeroize(skip)]
    pub owner_session_id: u64,
    #[zeroize(skip)]
    store_dir: PathBuf,
    vault_id: [u8; 32],
    #[zeroize(skip)]
    pub summary: ItemSummary,
    dek: Key32,
    chunk_blocks: Vec<[u8; 16]>,
}

impl PreparedItemVerification {
    #[must_use]
    pub fn chunk_count(&self) -> usize {
        self.chunk_blocks.len()
    }
}

/// Streams through every `.blk` segment in `plan`, checking `should_abort()` before each `4 MiB` chunk,
/// authenticating all `4096 B` `XChaCha20-Poly1305` pages, verifying total byte length against
/// `plan.summary.size_bytes`, and returning the 64-character lowercase hex `BLAKE3-256` digest.
///
/// # Errors
/// Returns [`CoreError`] if aborted mid-stream (`zeroized_during_verify`), tampered, or truncated.
pub fn verify_prepared_item_blake3(
    plan: &PreparedItemVerification,
    should_abort: impl Fn() -> bool,
) -> Result<String, CoreError> {
    let mut hasher = blake3::Hasher::new();
    let mut verified_bytes: u64 = 0;
    for blk_id in &plan.chunk_blocks {
        if should_abort() {
            return Err(CoreError::InvalidInput("zeroized_during_verify"));
        }
        let plain = read_bounded_payload_block(&plan.store_dir, &plan.vault_id, blk_id, &plan.dek)?;
        hasher.update(&plain);
        verified_bytes = verified_bytes
            .checked_add(plain.len() as u64)
            .ok_or(CoreError::Store(StoreError::CorruptFormat(
                "verified_size_overflow",
            )))?;
    }
    if should_abort() {
        return Err(CoreError::InvalidInput("zeroized_during_verify"));
    }
    if verified_bytes != plan.summary.size_bytes {
        return Err(CoreError::Store(StoreError::CorruptFormat(
            "verified_size_mismatch",
        )));
    }
    let digest = hasher.finalize();
    Ok(hex_encode_32(digest.as_bytes()))
}

fn extract_and_zeroize_stream(mut stream: ActiveUploadStream) -> (PathBuf, Vec<[u8; 16]>) {
    let store_dir = std::mem::take(&mut stream.store_dir);
    let written_blocks = std::mem::take(&mut stream.written_blocks);
    stream.stream_hasher.reset();
    stream.zeroize();
    drop(stream);
    (store_dir, written_blocks)
}

fn abort_and_shred_stream(stream: ActiveUploadStream) {
    let (store_dir, written_blocks) = extract_and_zeroize_stream(stream);
    if !written_blocks.is_empty() {
        let mut rng = OsCsprng;
        let _ = shred_block_ids(&store_dir, &written_blocks, &mut rng);
    }
}

fn abort_and_shred_all_streams(active: BTreeMap<[u8; 16], ActiveUploadStream>) {
    if active.is_empty() {
        return;
    }
    let mut batches: Vec<(PathBuf, Vec<[u8; 16]>)> = Vec::with_capacity(active.len());
    for (_, stream) in active {
        let (dir, blocks) = extract_and_zeroize_stream(stream);
        if !blocks.is_empty() {
            if let Some((_, existing)) = batches.iter_mut().find(|(d, _)| *d == dir) {
                existing.extend_from_slice(&blocks);
            } else {
                batches.push((dir, blocks));
            }
        }
    }
    let mut rng = OsCsprng;
    for (dir, blocks) in batches {
        let _ = shred_block_ids(&dir, &blocks, &mut rng);
    }
}

fn decode_utf8_prefix_clean(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(e) if e.error_len().is_none() => {
            String::from_utf8_lossy(&bytes[..e.valid_up_to()]).into_owned()
        }
        Err(_) => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Parameters for provisioning a new StrongHold vault.
pub struct ProvisionRequest<'a> {
    pub primary_passphrase: &'a [u8],
    pub duress_passphrase: Option<&'a [u8]>,
    pub arm_biometric_duress_trap: bool,
    pub seed_sample_decoy_items: bool,
    /// Two 32-byte hardware-wrapped secrets (`k0` and `k1`) provisioned in Secure Enclave / StrongBox.
    pub hw_secrets: [[u8; 32]; 2],
    /// Optional biometric-gated hardware secret for `BiometricPrompt` / `LAContext` honey-trap unwrap.
    pub bio_duress_hw_secret: Option<[u8; 32]>,
    pub kdf_params: Argon2Params,
}

/// Main StrongHold vault engine managing `<storage_root>/store/`.
pub struct StrongHoldEngine {
    storage_root: Option<PathBuf>,
    session: Option<UnlockedSession>,
    pending_duress: Option<PendingDuressState>,
    pending_duress_recovery: Option<ColdBootDuressRecovery>,
    pending_corrupt_duress_marker: Option<[u8; 16]>,
    active_streams: BTreeMap<[u8; 16], ActiveUploadStream>,
    unlock_ticket: u64,
}

impl Default for StrongHoldEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_765_000_000, |d| d.as_secs())
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    let mut hi = [0u8; 16];
    let mut lo = [0u8; 16];
    hi.copy_from_slice(&bytes[..16]);
    lo.copy_from_slice(&bytes[16..]);
    s.push_str(&hex_encode_16(&hi));
    s.push_str(&hex_encode_16(&lo));
    s
}

impl StrongHoldEngine {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            storage_root: None,
            session: None,
            pending_duress: None,
            pending_duress_recovery: None,
            pending_corrupt_duress_marker: None,
            active_streams: BTreeMap::new(),
            unlock_ticket: 0,
        }
    }

    const fn bump_unlock_ticket(&mut self) -> u64 {
        self.unlock_ticket = self.unlock_ticket.wrapping_add(1);
        self.unlock_ticket
    }

    /// Returns the monotonic `session_id` of the currently unlocked session, or `None` if locked.
    #[must_use]
    pub fn current_session_id(&self) -> Option<u64> {
        self.session.as_ref().map(|s| s.session_id)
    }

    /// Sets or updates the app-sandbox directory (`noBackupFilesDir` on Android, `Application Support` on iOS).
    pub fn set_storage_root(&mut self, root: PathBuf) {
        if self.storage_root.as_ref() != Some(&root) {
            self.lock_and_zeroize();
            if let Some(mut rec) = self.pending_duress_recovery.take() {
                rec.zeroize();
            }
            self.pending_corrupt_duress_marker = None;
            self.storage_root = Some(root);
        }
    }

    /// Configures `<storage_root>` and checks for any disguised pending duress marker `.blk`
    /// (backward-compatible wrapper around [`Self::init_storage_with_hw`]).
    ///
    /// # Errors
    /// Returns [`CoreError`] on storage I/O or cryptographic failure.
    pub fn init_storage(
        &mut self,
        root: PathBuf,
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        self.init_storage_with_hw(root, [None, None])
    }

    /// Configures `<storage_root>` using hardware-unwrapped `(k0, k1)` enclave secrets to detect
    /// any disguised `4096 B` pending duress marker `.blk` on cold boot while strictly preserving
    /// silicon-first destruction ordering (never shredding `manifest.bin` or `.blk` files before
    /// native `confirm_duress_shred` confirms silicon key rotation!).
    ///
    /// # Errors
    /// Returns [`CoreError`] on storage I/O or cryptographic failure.
    pub fn init_storage_with_hw(
        &mut self,
        root: PathBuf,
        hw_secrets: [Option<[u8; 32]>; 2],
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        let mut rng = OsCsprng;
        self.init_storage_with_hw_and_rng(root, hw_secrets, &mut rng)
    }

    /// Testable RNG-injected storage initialization wrapper.
    ///
    /// # Errors
    /// Returns [`CoreError`] on storage I/O or cryptographic failure.
    pub fn init_storage_with_rng(
        &mut self,
        root: PathBuf,
        rng: &mut dyn Csprng,
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        self.init_storage_with_hw_and_rng(root, [None, None], rng)
    }

    /// Testable RNG-injected hardware-keyed storage initialization and cold-boot duress detection.
    ///
    /// # Errors
    /// Returns [`CoreError`] on storage I/O or cryptographic failure.
    pub fn init_storage_with_hw_and_rng(
        &mut self,
        root: PathBuf,
        mut hw_secrets: [Option<[u8; 32]>; 2],
        rng: &mut dyn Csprng,
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        let _ = self.bump_unlock_ticket();
        self.set_storage_root(root);
        let detect_res = self.detect_cold_boot_duress_marker(&hw_secrets, rng);
        for slot in &mut hw_secrets {
            if let Some(arr) = slot.as_mut() {
                arr.zeroize();
            }
            *slot = None;
        }
        let directive = match detect_res? {
            ColdBootMarkerOutcome::Recoverable { alias_index, op_id } => {
                HardwareDirective::RotateAliasToChaff {
                    alias_index,
                    op_id: Some(hex_encode_16(&op_id)),
                }
            }
            ColdBootMarkerOutcome::CorruptFenced | ColdBootMarkerOutcome::None => {
                HardwareDirective::None
            }
        };
        Ok((self.status()?, directive))
    }

    fn store_dir(&self) -> Result<PathBuf, CoreError> {
        let root = self
            .storage_root
            .as_ref()
            .ok_or(CoreError::InvalidInput("storage_root_not_configured"))?;
        Ok(root.join("store"))
    }

    fn manifest_path(&self) -> Result<PathBuf, CoreError> {
        Ok(self.store_dir()?.join(MANIFEST_FILENAME))
    }

    fn legacy_duress_pending_path(&self) -> Result<PathBuf, CoreError> {
        Ok(self.store_dir()?.join(LEGACY_DURESS_PENDING_FILENAME))
    }

    fn has_duress_pending(&self) -> bool {
        self.pending_duress.is_some()
            || self.pending_duress_recovery.is_some()
            || self.pending_corrupt_duress_marker.is_some()
    }

    /// Synchronously zeroizes and drops all unlocked session keys, pending unwrapped duress
    /// credentials, catalog strings, PQ keypairs, and active upload stream keys/buffers in RAM
    /// first (`< 10 ms` when idle), then batch-shreds any uncommitted upload `.blk` chunks with a
    /// single directory `fsync` (`~110 ms` across a `512`-chunk `2 GiB` in-flight stream).
    ///
    /// If an uncommitted live `pending_duress` state was staged in Phase 1, its secret `SlotPayload`
    /// is zeroized while retaining the non-secret `ColdBootDuressRecovery` fence so Primary unlock
    /// and Quick-Drop remain blocked until `confirm_duress_shred` completes.
    pub fn lock_and_zeroize(&mut self) {
        let _ = self.bump_unlock_ticket();
        if let Some(mut sess) = self.session.take() {
            sess.zeroize();
        }
        if let Some(mut pending) = self.pending_duress.take() {
            if self.pending_duress_recovery.is_none() {
                self.pending_duress_recovery = Some(ColdBootDuressRecovery {
                    marker_block_id: pending.marker_block_id,
                    record: pending.record_for_recovery.clone(),
                });
            }
            pending.zeroize();
        }
        let active = std::mem::take(&mut self.active_streams);
        abort_and_shred_all_streams(active);
    }

    /// Returns current UI status (`0` compartment-role leakage).
    pub fn status(&self) -> Result<VaultStatus, CoreError> {
        let mpath = self.manifest_path()?;
        let initialized = mpath.is_file();
        let duress_pending = self.has_duress_pending();
        let quick_drop_available = if initialized && !duress_pending {
            fs::read(&mpath)
                .ok()
                .and_then(|b| ManifestHeader::from_bytes(&b).ok())
                .and_then(|h| h.quick_drop_public_key().ok())
                .is_some()
        } else {
            false
        };

        if let Some(sess) = &self.session {
            let pk = sess.pq_kem.public_key();
            let pk_b64 = pk.to_bytes().ok().map(|b| b64_encode(&b));
            let fp_hex = Some(hex_encode_32(&pk.fingerprint()));
            Ok(VaultStatus {
                initialized,
                unlocked: true,
                duress_pending,
                item_count: sess.catalog.len(),
                quick_drop_available,
                key_arena_mlocked: false,
                pq_kem_fingerprint_hex: fp_hex,
                pq_kem_public_key_b64: pk_b64,
            })
        } else {
            Ok(VaultStatus {
                initialized,
                unlocked: false,
                duress_pending,
                item_count: 0,
                quick_drop_available,
                key_arena_mlocked: false,
                pq_kem_fingerprint_hex: None,
                pq_kem_public_key_b64: None,
            })
        }
    }

    /// Scans `store/` on cold boot for any hardware-keyed `4096 B` pending duress marker `.blk`
    /// (and cleans up any legacy `store/duress.pending` file from pre-`v0.2.1` builds) WITHOUT
    /// shredding `manifest.bin` or complement `.blk` files prior to silicon confirmation.
    fn detect_cold_boot_duress_marker(
        &mut self,
        hw_secrets: &[Option<[u8; 32]>; 2],
        rng: &mut dyn Csprng,
    ) -> Result<ColdBootMarkerOutcome, CoreError> {
        if let Some(existing) = &self.pending_duress_recovery {
            return Ok(ColdBootMarkerOutcome::Recoverable {
                alias_index: existing.record.primary_alias_index,
                op_id: existing.record.op_id,
            });
        }
        if self.pending_corrupt_duress_marker.is_some() {
            return Ok(ColdBootMarkerOutcome::CorruptFenced);
        }

        let store_dir = self.store_dir()?;
        let mpath = self.manifest_path()?;
        let legacy_path = self.legacy_duress_pending_path()?;

        // Check and shred any legacy `store/duress.pending` if upgrading from an older build.
        if legacy_path.is_file() {
            let _ = shred_and_unlink(&legacy_path, rng);
        }

        if !mpath.is_file() || !store_dir.is_dir() {
            return Ok(ColdBootMarkerOutcome::None);
        }

        let _ = sweep_stale_temp_files(&store_dir, rng);

        let raw_hdr = fs::read(&mpath).map_err(|_| StoreError::Io)?;
        let Ok(hdr) = ManifestHeader::from_bytes(&raw_hdr) else {
            return Ok(ColdBootMarkerOutcome::None);
        };
        let vid = hdr.vault_instance_id();

        let mut candidate_keys: Vec<Key32> = Vec::with_capacity(3);
        for hw in hw_secrets.iter().flatten() {
            candidate_keys.push(derive_duress_hw_marker_key(hw, &vid)?);
        }
        #[cfg(test)]
        if candidate_keys.is_empty() {
            candidate_keys.push(derive_test_fallback_marker_key(&vid)?);
        }
        if candidate_keys.is_empty() {
            return Ok(ColdBootMarkerOutcome::None);
        }

        let mut corrupt_authenticated_blk: Option<[u8; 16]> = None;
        for blk_id in list_block_ids(&store_dir)? {
            match try_read_duress_marker_block_with_key(&store_dir, &vid, &blk_id, &candidate_keys)
            {
                (DuressMarkerReadOutcome::NotMarker, _) => {}
                (DuressMarkerReadOutcome::Recovered(mut rec), matched_key_idx) => {
                    if rec.version == DURESS_MARKER_V2 {
                        rec.version = DURESS_MARKER_V3;
                        if let Some(key_idx) = matched_key_idx
                            && let Some(mk) = candidate_keys.get(key_idx)
                        {
                            let _ =
                                write_duress_marker_block(&store_dir, &vid, &blk_id, mk, &rec, rng);
                        }
                    }
                    let alias_index = rec.primary_alias_index;
                    let op_id = rec.op_id;
                    self.pending_corrupt_duress_marker = None;
                    self.pending_duress_recovery = Some(ColdBootDuressRecovery {
                        marker_block_id: blk_id,
                        record: rec,
                    });
                    return Ok(ColdBootMarkerOutcome::Recoverable { alias_index, op_id });
                }
                (DuressMarkerReadOutcome::CorruptAuthenticated, _) => {
                    if corrupt_authenticated_blk.is_none() {
                        corrupt_authenticated_blk = Some(blk_id);
                    }
                }
            }
        }
        if let Some(blk_id) = corrupt_authenticated_blk {
            self.pending_corrupt_duress_marker = Some(blk_id);
            return Ok(ColdBootMarkerOutcome::CorruptFenced);
        }
        Ok(ColdBootMarkerOutcome::None)
    }

    /// Provisions a new Chameleon Dual-Slot vault (`manifest.bin` + uniform `.blk` pool + chaff blocks)
    /// and leaves the Primary Vault unlocked.
    ///
    /// # Errors
    /// Returns [`CoreError`] if already initialized, passphrases collide, or crypto/I/O fails.
    pub fn provision_vault(&mut self, req: ProvisionRequest<'_>) -> Result<VaultStatus, CoreError> {
        let mut rng = OsCsprng;
        self.provision_vault_with_rng(req, &mut rng)
    }

    /// Testable RNG-injected vault provisioning entrypoint.
    ///
    /// # Errors
    /// Returns [`CoreError`] if already initialized, passphrases collide, or crypto/I/O fails.
    pub fn provision_vault_with_rng(
        &mut self,
        req: ProvisionRequest<'_>,
        rng: &mut dyn Csprng,
    ) -> Result<VaultStatus, CoreError> {
        let store_dir = self.store_dir()?;
        let mpath = self.manifest_path()?;
        if mpath.exists() {
            return Err(CoreError::AlreadyInitialized);
        }
        if req.primary_passphrase.len() < 4 {
            return Err(CoreError::InvalidInput("primary_passphrase_too_short"));
        }
        if let Some(dp) = req.duress_passphrase {
            if dp.is_empty() {
                return Err(CoreError::InvalidInput("duress_passphrase_empty"));
            }
            if dp == req.primary_passphrase {
                return Err(CoreError::InvalidInput(
                    "duress_passphrase_must_differ_from_primary",
                ));
            }
        }
        if req.arm_biometric_duress_trap && req.bio_duress_hw_secret.is_none() {
            return Err(CoreError::InvalidInput(
                "biometric_trap_requires_bio_secret",
            ));
        }

        fs::create_dir_all(&store_dir).map_err(|_| StoreError::Io)?;

        // Randomize slot ordering (0 or 1) and hardware alias assignment (k0 or k1)!
        let mut rand_bits = [0u8; 2];
        rng.fill_bytes(&mut rand_bits)?;
        let primary_slot_idx = usize::from(rand_bits[0] & 1);
        let primary_hw_idx = rand_bits[1] & 1;
        let decoy_hw_idx = 1 - primary_hw_idx;

        let mut primary_vmk_bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *primary_vmk_bytes)?;
        if *primary_vmk_bytes == [0u8; 32] {
            primary_vmk_bytes[0] = 0x91;
        }
        let mut primary_idx_blk = [0u8; 16];
        rng.fill_bytes(&mut primary_idx_blk)?;
        let mut primary_kem_seed = Zeroizing::new([0u8; 64]);
        let mut primary_sig_seed = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut *primary_kem_seed)?;
        rng.fill_bytes(&mut *primary_sig_seed)?;

        let primary_kem = PqKemKeypair::from_seed(&primary_kem_seed);
        let primary_sig = PqSigningKeypair::from_seed(&primary_sig_seed);

        let primary_payload = SlotPayload {
            role: CompartmentRole::Primary,
            hw_alias_index: primary_hw_idx,
            biometric_trap_armed: req.arm_biometric_duress_trap,
            vmk: *primary_vmk_bytes,
            index_block_id: primary_idx_blk,
            pq_kem_seed: *primary_kem_seed,
            pq_sig_seed: *primary_sig_seed,
        };

        let enable_decoy = req.duress_passphrase.is_some() || req.arm_biometric_duress_trap;
        let mut decoy_slot_holder: Option<(SlotPayload, Key32, [u8; 16])> = None;

        if enable_decoy {
            let mut decoy_vmk_bytes = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut *decoy_vmk_bytes)?;
            if *decoy_vmk_bytes == [0u8; 32] {
                decoy_vmk_bytes[0] = 0x62;
            }
            let mut decoy_idx_blk = [0u8; 16];
            rng.fill_bytes(&mut decoy_idx_blk)?;
            if decoy_idx_blk == primary_idx_blk {
                decoy_idx_blk[0] ^= 0xFF;
            }
            let mut decoy_kem_seed = Zeroizing::new([0u8; 64]);
            let mut decoy_sig_seed = Zeroizing::new([0u8; 64]);
            rng.fill_bytes(&mut *decoy_kem_seed)?;
            rng.fill_bytes(&mut *decoy_sig_seed)?;

            let dp = SlotPayload {
                role: CompartmentRole::Decoy,
                hw_alias_index: decoy_hw_idx,
                biometric_trap_armed: req.arm_biometric_duress_trap,
                vmk: *decoy_vmk_bytes,
                index_block_id: decoy_idx_blk,
                pq_kem_seed: *decoy_kem_seed,
                pq_sig_seed: *decoy_sig_seed,
            };
            decoy_slot_holder = Some((dp, Key32::from_bytes(*decoy_vmk_bytes), decoy_idx_blk));
        }

        let bio_ref = req.bio_duress_hw_secret.as_ref();
        let decoy_cfg = decoy_slot_holder.as_ref().map(|(dp, _, _)| {
            (
                dp,
                &req.hw_secrets[usize::from(decoy_hw_idx)],
                req.duress_passphrase,
                if req.arm_biometric_duress_trap {
                    bio_ref
                } else {
                    None
                },
            )
        });

        let hdr = ManifestHeader::initialize_chameleon(
            req.kdf_params,
            primary_slot_idx,
            &primary_payload,
            &req.hw_secrets[usize::from(primary_hw_idx)],
            req.primary_passphrase,
            primary_kem.public_key(),
            decoy_cfg,
            rng,
        )?;
        let vid = hdr.vault_instance_id();

        let primary_vmk = Key32::from_bytes(*primary_vmk_bytes);
        let primary_catalog = VaultCatalog::new();
        primary_catalog.save_to_disk(&store_dir, &vid, &primary_idx_blk, &primary_vmk, rng)?;

        if let Some((_, decoy_vmk, decoy_idx_blk)) = &decoy_slot_holder {
            let mut decoy_catalog = VaultCatalog::new();
            if req.seed_sample_decoy_items {
                seed_plausible_decoy_items(
                    &mut decoy_catalog,
                    &store_dir,
                    &vid,
                    decoy_idx_blk,
                    decoy_vmk,
                    rng,
                )?;
            } else {
                decoy_catalog.save_to_disk(&store_dir, &vid, decoy_idx_blk, decoy_vmk, rng)?;
            }
        }

        // Write 2 uniform 4096 B CSPRNG chaff .blk files so block counts are non-trivial even on empty vaults
        write_chaff_blocks(&store_dir, 2, rng)?;
        write_synced(&mpath, hdr.as_bytes())?;

        let protected_primary_vmk = ArenaProtectedKey32::from_key32(&primary_vmk)?;
        let _ = self.bump_unlock_ticket();
        self.session = Some(UnlockedSession {
            session_id: next_session_id(),
            role: CompartmentRole::Primary,
            hw_alias_index: primary_hw_idx,
            vault_id: vid,
            index_block_id: primary_idx_blk,
            vmk: protected_primary_vmk,
            catalog: primary_catalog,
            pq_kem: primary_kem,
            pq_sig: primary_sig,
            kdf_params: req.kdf_params,
        });

        self.status()
    }

    /// Unlocks the vault with a passphrase (either opening Primary + sweeping pending PQ Quick-Drops,
    /// OR matching the Duress passphrase, staging Phase 1 silicon-first destruction, and opening Decoy in Phase 2).
    ///
    /// # Errors
    /// Returns [`CoreError::Unauthorized`] if neither slot authenticates or duress is pending.
    pub fn unlock_with_passphrase(
        &mut self,
        passphrase: &[u8],
        hw_secrets: [Option<[u8; 32]>; 2],
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        let mut rng = OsCsprng;
        self.unlock_with_passphrase_and_rng(passphrase, hw_secrets, &mut rng)
    }

    /// Passphrase unlock with an abort predicate forwarded into Quick-Drop sweeps.
    ///
    /// # Errors
    /// Returns [`CoreError`] on wrong credentials or storage error.
    pub fn unlock_with_passphrase_cancellable(
        &mut self,
        passphrase: &[u8],
        hw_secrets: [Option<[u8; 32]>; 2],
        should_abort: &dyn Fn() -> bool,
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        let mut rng = OsCsprng;
        self.unlock_with_passphrase_with_rng_and_abort(
            passphrase,
            hw_secrets,
            should_abort,
            &mut rng,
        )
    }

    /// Testable RNG-injected passphrase unlock.
    ///
    /// # Errors
    /// Returns [`CoreError`] on wrong credentials or storage error.
    pub fn unlock_with_passphrase_and_rng(
        &mut self,
        passphrase: &[u8],
        hw_secrets: [Option<[u8; 32]>; 2],
        rng: &mut dyn Csprng,
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        self.unlock_with_passphrase_with_rng_and_abort(passphrase, hw_secrets, &|| false, rng)
    }

    fn unlock_with_passphrase_with_rng_and_abort(
        &mut self,
        passphrase: &[u8],
        mut hw_secrets: [Option<[u8; 32]>; 2],
        should_abort: &dyn Fn() -> bool,
        rng: &mut dyn Csprng,
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        self.lock_and_zeroize();
        let _ = self.bump_unlock_ticket();
        let mpath = self.manifest_path()?;
        if !mpath.is_file() {
            zeroize_hw_pair(&mut hw_secrets);
            return Err(CoreError::NotInitialized);
        }
        let had_pending_duress = self
            .detect_cold_boot_duress_marker(&hw_secrets, rng)?
            .is_pending()
            || self.has_duress_pending();
        let raw = match fs::read(&mpath) {
            Ok(b) => b,
            Err(_) => {
                zeroize_hw_pair(&mut hw_secrets);
                return Err(CoreError::Store(StoreError::Io));
            }
        };
        let hdr = match ManifestHeader::from_bytes(&raw) {
            Ok(h) => h,
            Err(e) => {
                zeroize_hw_pair(&mut hw_secrets);
                return Err(CoreError::Store(e));
            }
        };
        let unwrapped = match hdr.try_unlock_with_passphrase(&hw_secrets, passphrase) {
            Ok(u) => u,
            Err(_) => {
                zeroize_hw_pair(&mut hw_secrets);
                return Err(CoreError::Unauthorized);
            }
        };
        if had_pending_duress && unwrapped.payload.role == CompartmentRole::Primary {
            zeroize_hw_pair(&mut hw_secrets);
            return Err(CoreError::Unauthorized);
        }

        let res = self.finish_unlock(
            &hdr,
            unwrapped.slot_index,
            unwrapped.payload,
            &hw_secrets,
            None,
            should_abort,
            rng,
        );
        zeroize_hw_pair(&mut hw_secrets);
        res
    }

    /// Prepares an out-of-lock `Argon2id` passphrase check so `zeroize_global_engine()` never
    /// blocks behind an in-flight KDF stretch.
    ///
    /// # Errors
    /// Returns [`CoreError`] if storage is unconfigured or uninitialized.
    pub fn prepare_passphrase_unlock(
        &mut self,
    ) -> Result<(PathBuf, ManifestHeader, bool, u64), CoreError> {
        self.prepare_passphrase_unlock_with_hw(&[None, None])
    }

    /// Hardware-aware variant of [`Self::prepare_passphrase_unlock`] checking for any disguised
    /// hardware-keyed pending duress marker `.blk` before out-of-lock KDF evaluation and issuing
    /// a monotonic `unlock_ticket`.
    ///
    /// # Errors
    /// Returns [`CoreError`] if storage is unconfigured or uninitialized.
    pub fn prepare_passphrase_unlock_with_hw(
        &mut self,
        hw_secrets: &[Option<[u8; 32]>; 2],
    ) -> Result<(PathBuf, ManifestHeader, bool, u64), CoreError> {
        let mut rng = OsCsprng;
        self.lock_and_zeroize();
        let root = self
            .storage_root
            .clone()
            .ok_or(CoreError::InvalidInput("storage_root_not_configured"))?;
        let mpath = self.manifest_path()?;
        if !mpath.is_file() {
            return Err(CoreError::NotInitialized);
        }
        let had_interrupted_duress = self
            .detect_cold_boot_duress_marker(hw_secrets, &mut rng)?
            .is_pending()
            || self.has_duress_pending();
        let raw = fs::read(&mpath).map_err(|_| StoreError::Io)?;
        let hdr = ManifestHeader::from_bytes(&raw)?;
        let ticket = self.bump_unlock_ticket();
        Ok((root, hdr, had_interrupted_duress, ticket))
    }

    /// Installs an unwrapped passphrase compartment only if `expected_ticket`, storage root, and
    /// vault ID still match, checking all preconditions before calling [`Self::lock_and_zeroize`]
    /// so a slower KDF worker can never clobber a newer session.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the ticket is stale, storage changed, interrupted duress forbids
    /// Primary, or I/O fails.
    pub fn complete_passphrase_unlock(
        &mut self,
        expected_root: &Path,
        expected_vault_id: &[u8; 32],
        had_interrupted_duress: bool,
        expected_ticket: u64,
        hw_secrets: &[Option<[u8; 32]>; 2],
        unwrapped: stronghold_store::UnwrappedCompartment,
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        self.complete_passphrase_unlock_cancellable(
            expected_root,
            expected_vault_id,
            had_interrupted_duress,
            expected_ticket,
            hw_secrets,
            unwrapped,
            &|| false,
        )
    }

    /// Cancellable variant of [`Self::complete_passphrase_unlock`] checking `should_abort`
    /// between Quick-Drop envelopes and `4 MiB` `ChunkedV2` chunks during sweep.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the ticket is stale, storage changed, interrupted duress forbids
    /// Primary, or I/O fails.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_passphrase_unlock_cancellable(
        &mut self,
        expected_root: &Path,
        expected_vault_id: &[u8; 32],
        had_interrupted_duress: bool,
        expected_ticket: u64,
        hw_secrets: &[Option<[u8; 32]>; 2],
        unwrapped: stronghold_store::UnwrappedCompartment,
        should_abort: &dyn Fn() -> bool,
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        if self.unlock_ticket != expected_ticket {
            return Err(CoreError::Unauthorized);
        }
        if self.storage_root.as_deref() != Some(expected_root) {
            return Err(CoreError::Unauthorized);
        }
        let mpath = self.manifest_path()?;
        let raw = fs::read(&mpath).map_err(|_| StoreError::Io)?;
        let hdr = ManifestHeader::from_bytes(&raw)?;
        if &hdr.vault_instance_id() != expected_vault_id {
            return Err(CoreError::Unauthorized);
        }
        let mut rng = OsCsprng;
        let pending_now = had_interrupted_duress
            || self.has_duress_pending()
            || self
                .detect_cold_boot_duress_marker(hw_secrets, &mut rng)?
                .is_pending();
        if pending_now && unwrapped.payload.role == CompartmentRole::Primary {
            return Err(CoreError::Unauthorized);
        }
        self.lock_and_zeroize();
        self.finish_unlock(
            &hdr,
            unwrapped.slot_index,
            unwrapped.payload,
            hw_secrets,
            None,
            should_abort,
            &mut rng,
        )
    }

    /// Executes the **"Any Biometric = Silent Duress"** Honey-Trap!
    ///
    /// Invoked immediately after the OS `BiometricPrompt` / `LAContext` succeeds with *any* enrolled
    /// fingerprint or Face ID (backward-compatible wrapper around [`Self::trigger_biometric_duress_with_hw`]).
    ///
    /// # Errors
    /// Returns [`CoreError::Unauthorized`] if Biometric Duress was not armed.
    pub fn trigger_biometric_duress(
        &mut self,
        bio_hw_secrets: [Option<[u8; 32]>; 2],
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        let mut rng = OsCsprng;
        self.trigger_biometric_duress_with_rng(bio_hw_secrets, &mut rng)
    }

    /// Executes Phase 1 of the **"Any Biometric = Silent Duress"** Honey-Trap using both the
    /// biometric hardware secret and `(k0, k1)` enclave slot secrets so the `4096 B` crash-recovery
    /// `.blk` marker is encrypted under Decoy's surviving hardware-wrapped slot secret.
    ///
    /// # Errors
    /// Returns [`CoreError::Unauthorized`] if Biometric Duress was not armed.
    pub fn trigger_biometric_duress_with_hw(
        &mut self,
        bio_hw_secret: [u8; 32],
        hw_secrets: [Option<[u8; 32]>; 2],
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        let mut rng = OsCsprng;
        self.trigger_biometric_duress_with_hw_and_rng(bio_hw_secret, hw_secrets, &mut rng)
    }

    /// Testable RNG-injected biometric duress trigger (backward-compatible wrapper).
    ///
    /// # Errors
    /// Returns [`CoreError`] if Biometric Duress is unarmed or storage fails.
    pub fn trigger_biometric_duress_with_rng(
        &mut self,
        mut bio_hw_secrets: [Option<[u8; 32]>; 2],
        rng: &mut dyn Csprng,
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        let first_bio = bio_hw_secrets[0].or(bio_hw_secrets[1]);
        let res =
            self.trigger_biometric_duress_inner(&bio_hw_secrets, &[None, None], first_bio, rng);
        zeroize_hw_pair(&mut bio_hw_secrets);
        res
    }

    /// Testable RNG-injected hardware-keyed biometric duress trigger.
    ///
    /// # Errors
    /// Returns [`CoreError`] if Biometric Duress is unarmed or storage fails.
    pub fn trigger_biometric_duress_with_hw_and_rng(
        &mut self,
        mut bio_hw_secret: [u8; 32],
        mut hw_secrets: [Option<[u8; 32]>; 2],
        rng: &mut dyn Csprng,
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        let mut bio_pair = [Some(bio_hw_secret), None];
        let res =
            self.trigger_biometric_duress_inner(&bio_pair, &hw_secrets, Some(bio_hw_secret), rng);
        bio_hw_secret.zeroize();
        zeroize_hw_pair(&mut bio_pair);
        zeroize_hw_pair(&mut hw_secrets);
        res
    }

    fn trigger_biometric_duress_inner(
        &mut self,
        bio_hw_secrets: &[Option<[u8; 32]>; 2],
        hw_secrets: &[Option<[u8; 32]>; 2],
        fallback_bio_hw: Option<[u8; 32]>,
        rng: &mut dyn Csprng,
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        self.lock_and_zeroize();
        let _ = self.bump_unlock_ticket();
        let mpath = self.manifest_path()?;
        if !mpath.is_file() {
            return Err(CoreError::NotInitialized);
        }
        let _ = self.detect_cold_boot_duress_marker(hw_secrets, rng)?;
        let raw = fs::read(&mpath).map_err(|_| StoreError::Io)?;
        let hdr = ManifestHeader::from_bytes(&raw)?;
        let unwrapped = hdr
            .try_unlock_biometric_duress(bio_hw_secrets)
            .map_err(|_| CoreError::Unauthorized)?;

        self.finish_unlock(
            &hdr,
            unwrapped.slot_index,
            unwrapped.payload,
            hw_secrets,
            fallback_bio_hw,
            &|| false,
            rng,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn finish_unlock(
        &mut self,
        hdr: &ManifestHeader,
        unlocked_slot_index: usize,
        payload: SlotPayload,
        hw_secrets: &[Option<[u8; 32]>; 2],
        fallback_bio_hw: Option<[u8; 32]>,
        should_abort: &dyn Fn() -> bool,
        rng: &mut dyn Csprng,
    ) -> Result<(VaultStatus, HardwareDirective), CoreError> {
        let store_dir = self.store_dir()?;
        let vid = hdr.vault_instance_id();
        let kdf_params = hdr.argon2_params()?;

        match payload.role {
            CompartmentRole::Primary => {
                if self.has_duress_pending() {
                    return Err(CoreError::Unauthorized);
                }
                let _ = sweep_stale_temp_files(&store_dir, rng);
                let vmk = Key32::from_bytes(payload.vmk);
                let pq_kem = PqKemKeypair::from_seed(&payload.pq_kem_seed);
                let pq_sig = PqSigningKeypair::from_seed(&payload.pq_sig_seed);
                let mut catalog =
                    VaultCatalog::load_from_disk(&store_dir, &vid, &payload.index_block_id, &vmk)?;

                sweep_quick_drops_into_catalog(
                    &store_dir,
                    &vid,
                    &payload.index_block_id,
                    &vmk,
                    &pq_kem,
                    &mut catalog,
                    None,
                    &mut |_| true,
                    should_abort,
                    rng,
                );

                let protected_vmk = ArenaProtectedKey32::from_key32(&vmk)?;
                self.session = Some(UnlockedSession {
                    session_id: next_session_id(),
                    role: CompartmentRole::Primary,
                    hw_alias_index: payload.hw_alias_index,
                    vault_id: vid,
                    index_block_id: payload.index_block_id,
                    vmk: protected_vmk,
                    catalog,
                    pq_kem,
                    pq_sig,
                    kdf_params,
                });

                Ok((self.status()?, HardwareDirective::None))
            }
            CompartmentRole::Decoy => {
                // TWO-PHASE SILICON-FIRST DURESS PROTOCOL — PHASE 1:
                // 1. On a FIRST duress (`!is_already_post_duress`), load Decoy catalog with never-abort
                //    `VaultCatalog::new()` fallback (and pre-encrypted `4096 B` `repair_decoy_index_paged`
                //    in the pending marker) so coercion duress NEVER fails; on an ALREADY-POST-DURESS
                //    vault (`manifest.bin` already holds Decoy's Quick-Drop public key), fail closed on
                //    EVERY `VaultCatalog::load_from_disk` error so Decoy's catalog and payload blocks are
                //    never silently overwritten or shredded on corruption, bitflip, I/O, or capacity faults.
                let mut payload = payload;
                let vmk = Key32::from_bytes(payload.vmk);
                let decoy_pq_kem = PqKemKeypair::from_seed(&payload.pq_kem_seed);
                let is_already_post_duress = hdr
                    .quick_drop_public_key()
                    .is_ok_and(|pk| &pk == decoy_pq_kem.public_key());
                let (decoy_catalog, repair_decoy_index_paged) = match VaultCatalog::load_from_disk(
                    &store_dir,
                    &vid,
                    &payload.index_block_id,
                    &vmk,
                ) {
                    Ok(cat) => (cat, Vec::new()),
                    Err(err) if is_already_post_duress => {
                        payload.vmk.zeroize();
                        return Err(CoreError::Store(err));
                    }
                    Err(_) => {
                        let empty_cat = VaultCatalog::new();
                        let idx_key = derive_subkey(&vmk, &vid, "catalog.index")?;
                        let empty_json = Zeroizing::new(
                            serde_json::to_vec(&empty_cat)
                                .map_err(|_| StoreError::CorruptFormat("catalog_json_encode"))?,
                        );
                        let paged = encode_pages(
                            &idx_key,
                            &vid,
                            &payload.index_block_id,
                            &empty_json,
                            rng,
                        )?;
                        (empty_cat, paged)
                    }
                };
                let decoy_catalog_blocks = decoy_catalog.live_block_set(payload.index_block_id);
                let decoy_qdrop_pk_bytes = decoy_pq_kem.public_key().to_bytes()?.to_vec();

                // On a post-duress vault the manifest already advertises Decoy's Quick-Drop key, so
                // drops sealed while locked are addressed to Decoy but stay outside its catalog until
                // Phase 2 sweeps them. Pin them in the crash marker, otherwise an interrupted unlock
                // (process death or `lock_and_zeroize` before Phase 2) lets the recovery path shred
                // drops the user has never seen. Skipped on a first duress, where the manifest still
                // carries Primary's key and no block can be addressed to Decoy.
                let pending_drop_blocks = if is_already_post_duress {
                    pending_quick_drop_block_ids(
                        &store_dir,
                        &vid,
                        &decoy_pq_kem,
                        &decoy_catalog_blocks,
                    )
                } else {
                    BTreeSet::new()
                };
                let decoy_live_blocks: Vec<[u8; 16]> = decoy_catalog_blocks
                    .union(&pending_drop_blocks)
                    .copied()
                    .collect();

                let primary_slot_to_shred = 1usize.saturating_sub(unlocked_slot_index);
                let primary_slot_u8 = u8::try_from(primary_slot_to_shred)
                    .map_err(|_| CoreError::InvalidInput("duress_slot_index"))?;
                let primary_alias_to_rotate = 1u8.saturating_sub(payload.hw_alias_index);

                let mut op_id = [0u8; 16];
                rng.fill_bytes(&mut op_id)?;
                if op_id == [0u8; 16] {
                    op_id[0] = 0xD2;
                }

                // If replacing an earlier cold-boot recovery marker, unlink the previous marker after
                // writing the fresh hardware-keyed `<random_32_hex>.blk` marker.
                let previous_marker = self.pending_duress_recovery.take().map(|mut r| {
                    let id = r.marker_block_id;
                    r.zeroize();
                    id
                });
                let previous_corrupt_marker = self.pending_corrupt_duress_marker.take();

                let mut marker_block_id = [0u8; 16];
                rng.fill_bytes(&mut marker_block_id)?;
                while marker_block_id == payload.index_block_id
                    || block_path(&store_dir, &marker_block_id).exists()
                {
                    rng.fill_bytes(&mut marker_block_id)?;
                }

                let marker_key = resolve_duress_marker_write_key(
                    hw_secrets,
                    payload.hw_alias_index,
                    fallback_bio_hw,
                    &vid,
                )?;

                let mut marker = DuressPendingRecord {
                    version: DURESS_MARKER_V3,
                    op_id,
                    primary_slot_index: primary_slot_u8,
                    primary_alias_index: primary_alias_to_rotate,
                    decoy_index_block_id: payload.index_block_id,
                    decoy_live_blocks,
                    decoy_qdrop_pk_bytes,
                    repair_decoy_index_paged,
                };
                let mut marker_written = write_duress_marker_block(
                    &store_dir,
                    &vid,
                    &marker_block_id,
                    &marker_key,
                    &marker,
                    rng,
                );
                if marker_written.is_err() && !pending_drop_blocks.is_empty() {
                    // Pending drops must never make Phase 1 fail (4 MiB marker bound): fall back
                    // to the catalog-only keep list, which is what Phase 1 wrote before.
                    marker.decoy_live_blocks = decoy_catalog_blocks.iter().copied().collect();
                    marker_written = write_duress_marker_block(
                        &store_dir,
                        &vid,
                        &marker_block_id,
                        &marker_key,
                        &marker,
                        rng,
                    );
                }
                marker_written?;
                if let Some(prev_id) = previous_marker
                    && prev_id != marker_block_id
                {
                    let _ = shred_and_unlink(&block_path(&store_dir, &prev_id), rng);
                }
                if let Some(corrupt_id) = previous_corrupt_marker
                    && corrupt_id != marker_block_id
                    && Some(corrupt_id) != previous_marker
                {
                    let _ = shred_and_unlink(&block_path(&store_dir, &corrupt_id), rng);
                }

                let protected_marker_key = ArenaProtectedKey32::from_key32(&marker_key)?;
                let protected_decoy_vmk = ArenaProtectedKey32::from_key32(&vmk)?;
                payload.vmk.zeroize();

                let op_id_hex = hex_encode_16(&op_id);
                self.pending_duress = Some(PendingDuressState {
                    op_id,
                    marker_block_id,
                    marker_key: protected_marker_key,
                    decoy_vmk: protected_decoy_vmk,
                    primary_slot_to_shred,
                    primary_alias_to_rotate,
                    vault_id: vid,
                    kdf_params,
                    payload,
                    record_for_recovery: marker,
                });

                Ok((
                    self.status()?,
                    HardwareDirective::RotateAliasToChaff {
                        alias_index: primary_alias_to_rotate,
                        op_id: Some(op_id_hex),
                    },
                ))
            }
        }
    }

    /// Executes Phase 2 of the two-phase silicon-first duress protocol immediately after the
    /// native mobile shell confirms StrongBox/TEE or Secure Enclave silicon key destruction.
    ///
    /// Atomically shreds the Primary slot & installs Decoy's `ML-KEM-768 + X25519` public key as
    /// the active Quick-Drop key in `manifest.bin`, sweeps any post-duress Decoy Quick-Drops,
    /// shreds all complement `.blk` files (`∉ LiveBlocks(Decoy)`), sweeps stale `*.tmp.*` files,
    /// re-seeds 2 fresh CSPRNG chaff `.blk` files, unlinks the disguised marker `.blk`, and opens
    /// `UnlockedSession(Decoy)` (or clears cold-boot recovery while keeping the vault locked).
    ///
    /// # Errors
    /// Returns [`CoreError`] if no duress operation is pending, `op_id` mismatches, or I/O fails.
    pub fn confirm_duress_shred(&mut self, op_id: Option<&str>) -> Result<VaultStatus, CoreError> {
        let mut rng = OsCsprng;
        self.confirm_duress_shred_with_rng(op_id, &mut rng)
    }

    /// Cancellable Phase 2 duress confirmation entrypoint checking `should_abort` during Quick-Drop sweeps.
    ///
    /// # Errors
    /// Returns [`CoreError`] if no duress operation is pending, `op_id` mismatches, or I/O fails.
    pub fn confirm_duress_shred_cancellable(
        &mut self,
        op_id: Option<&str>,
        should_abort: &dyn Fn() -> bool,
    ) -> Result<VaultStatus, CoreError> {
        let mut rng = OsCsprng;
        self.confirm_duress_shred_with_rng_and_abort(op_id, should_abort, &mut rng)
    }

    /// Testable RNG-injected Phase 2 duress confirmation entrypoint.
    ///
    /// # Errors
    /// Returns [`CoreError`] if no duress operation is pending, `op_id` is missing/mismatched, or I/O fails.
    pub fn confirm_duress_shred_with_rng(
        &mut self,
        op_id: Option<&str>,
        rng: &mut dyn Csprng,
    ) -> Result<VaultStatus, CoreError> {
        self.confirm_duress_shred_with_rng_and_abort(op_id, &|| false, rng)
    }

    /// Testable RNG-injected & abort-aware Phase 2 duress confirmation entrypoint.
    ///
    /// # Errors
    /// Returns [`CoreError`] if no duress operation is pending, `op_id` is missing/mismatched, or I/O fails.
    #[allow(clippy::too_many_lines)]
    pub fn confirm_duress_shred_with_rng_and_abort(
        &mut self,
        op_id: Option<&str>,
        should_abort: &dyn Fn() -> bool,
        rng: &mut dyn Csprng,
    ) -> Result<VaultStatus, CoreError> {
        let expected_op_id = if let Some(pending) = &self.pending_duress {
            pending.op_id
        } else if let Some(rec) = &self.pending_duress_recovery {
            rec.record.op_id
        } else if self.pending_corrupt_duress_marker.is_some() {
            return Err(CoreError::Unauthorized);
        } else {
            return Err(CoreError::InvalidInput("no_duress_pending"));
        };

        let raw_op_id = op_id
            .filter(|s| !s.is_empty())
            .ok_or(CoreError::InvalidInput("duress_op_id_required"))?;
        let provided_op_id =
            hex_decode_16(raw_op_id).ok_or(CoreError::InvalidInput("duress_op_id_mismatch"))?;
        if provided_op_id != expected_op_id {
            return Err(CoreError::InvalidInput("duress_op_id_mismatch"));
        }

        let _ = self.bump_unlock_ticket();
        let store_dir = self.store_dir()?;
        let mpath = self.manifest_path()?;

        // Zeroize all active upload stream keys/buffers in RAM first, then batch-shred chunks.
        let active = std::mem::take(&mut self.active_streams);
        abort_and_shred_all_streams(active);

        if let Some(pending) = self.pending_duress.as_mut() {
            if !mpath.is_file() {
                return Err(CoreError::NotInitialized);
            }
            let raw = fs::read(&mpath).map_err(|_| StoreError::Io)?;
            let mut hdr = ManifestHeader::from_bytes(&raw)?;

            let vmk = pending.decoy_vmk.unmask_or_err()?;
            let pq_kem = PqKemKeypair::from_seed(&pending.payload.pq_kem_seed);
            let pq_sig = PqSigningKeypair::from_seed(&pending.payload.pq_sig_seed);
            let is_already_post_duress = hdr
                .quick_drop_public_key()
                .is_ok_and(|pk| &pk == pq_kem.public_key());

            // On a first duress (`!is_already_post_duress`), synthesize and persist a fresh empty
            // Decoy catalog if Decoy's index block was damaged so coercion duress NEVER aborts.
            // On an already-post-duress vault, propagate EVERY load error fail-closed without
            // overwriting Decoy's catalog or shredding Decoy blocks!
            let (mut catalog, need_repair_save) = match VaultCatalog::load_from_disk(
                &store_dir,
                &pending.vault_id,
                &pending.payload.index_block_id,
                &vmk,
            ) {
                Ok(cat) => (cat, false),
                Err(err) if is_already_post_duress => {
                    return Err(CoreError::Store(err));
                }
                Err(_) => (VaultCatalog::new(), true),
            };
            if need_repair_save {
                let _ = fs::remove_file(block_path(&store_dir, &pending.payload.index_block_id));
                catalog.save_to_disk(
                    &store_dir,
                    &pending.vault_id,
                    &pending.payload.index_block_id,
                    &vmk,
                    rng,
                )?;
                pending
                    .record_for_recovery
                    .repair_decoy_index_paged
                    .zeroize();
                pending.record_for_recovery.repair_decoy_index_paged.clear();
            }

            // Sweep any pending Quick-Drop blocks encrypted to Decoy's ML-KEM-768+X25519 key,
            // re-sealing the crash marker whenever Decoy's live block set grows.
            sweep_quick_drops_and_reseal_marker_cancellable(
                &store_dir,
                pending,
                &vmk,
                &pq_kem,
                &mut catalog,
                should_abort,
                rng,
            );

            // 1. Replace manifest.bin via temp + fsync + rename, shredding Primary slot & installing Decoy's PQ Quick-Drop key
            hdr.shred_slot_and_set_qdrop_pk(
                pending.primary_slot_to_shred,
                pq_kem.public_key(),
                rng,
            )?;
            write_synced(&mpath, hdr.as_bytes())?;

            // 2. Shred all complement .blk files while keeping marker_block_id durable until the final unlink,
            //    and preserving any authenticated Decoy Quick-Drop envelopes/chunks that could not be committed
            //    to `catalog` during the sweep (due to CatalogCapacityExceeded, transient I/O, or abort).
            let marker_block_id = pending.marker_block_id;
            let mut decoy_keep = catalog.live_block_set(pending.payload.index_block_id);
            decoy_keep.insert(marker_block_id);
            let unadopted_decoy_drops =
                pending_quick_drop_block_ids(&store_dir, &pending.vault_id, &pq_kem, &decoy_keep);
            decoy_keep.extend(unadopted_decoy_drops);
            let _ = shred_complement_blocks(&store_dir, &decoy_keep, rng)?;

            // 3. Re-seed 2 fresh CSPRNG chaff .blk files, then shred & unlink the crash marker LAST
            write_chaff_blocks(&store_dir, 2, rng)?;
            shred_and_unlink(&block_path(&store_dir, &marker_block_id), rng)?;

            let hw_alias_index = pending.payload.hw_alias_index;
            let vault_id = pending.vault_id;
            let index_block_id = pending.payload.index_block_id;
            let kdf_params = pending.kdf_params;

            let session_vmk = ArenaProtectedKey32::from_key32(&vmk)?;
            if let Some(mut taken) = self.pending_duress.take() {
                taken.zeroize();
            }
            if let Some(mut stale_rec) = self.pending_duress_recovery.take() {
                stale_rec.zeroize();
            }
            self.pending_corrupt_duress_marker = None;

            // 4. Open UnlockedSession(Decoy)
            self.session = Some(UnlockedSession {
                session_id: next_session_id(),
                role: CompartmentRole::Decoy,
                hw_alias_index,
                vault_id,
                index_block_id,
                vmk: session_vmk,
                catalog,
                pq_kem,
                pq_sig,
                kdf_params,
            });

            return self.status();
        }

        if let Some(recovery) = self.pending_duress_recovery.as_ref() {
            if !mpath.is_file() {
                return Err(CoreError::NotInitialized);
            }
            let raw = fs::read(&mpath).map_err(|_| StoreError::Io)?;
            let mut hdr = ManifestHeader::from_bytes(&raw)?;

            if !recovery.record.repair_decoy_index_paged.is_empty() {
                write_synced(
                    &block_path(&store_dir, &recovery.record.decoy_index_block_id),
                    &recovery.record.repair_decoy_index_paged,
                )?;
            }

            let primary_slot = usize::from(recovery.record.primary_slot_index);
            if let Ok(decoy_pk) = PqKemPublicKey::from_bytes(&recovery.record.decoy_qdrop_pk_bytes)
            {
                hdr.shred_slot_and_set_qdrop_pk(primary_slot, &decoy_pk, rng)?;
            } else {
                hdr.shred_slot_and_qdrop(primary_slot, rng)?;
            }
            write_synced(&mpath, hdr.as_bytes())?;

            let marker_block_id = recovery.marker_block_id;
            let mut keep: BTreeSet<[u8; 16]> =
                recovery.record.decoy_live_blocks.iter().copied().collect();
            keep.insert(recovery.record.decoy_index_block_id);
            keep.insert(marker_block_id);
            let _ = shred_complement_blocks(&store_dir, &keep, rng)?;
            write_chaff_blocks(&store_dir, 2, rng)?;
            shred_and_unlink(&block_path(&store_dir, &marker_block_id), rng)?;

            if let Some(mut taken) = self.pending_duress_recovery.take() {
                taken.zeroize();
            }
            return self.status();
        }

        Err(CoreError::InvalidInput("no_duress_pending"))
    }

    /// Seals an item into the vault **while Locked** using only the masked `ML-KEM-768 + X25519` public key!
    /// Automatically strips `EXIF`/GPS/XMP metadata in RAM if `kind == ItemKind::Photo`.
    ///
    /// # Errors
    /// Returns [`CoreError`] if uninitialized, duress is pending, or I/O fails.
    pub fn quick_drop_locked(
        &self,
        kind: ItemKind,
        title: String,
        subtitle: String,
        tags: Vec<String>,
        mime_type: String,
        raw_data: &[u8],
    ) -> Result<(), CoreError> {
        let mut rng = OsCsprng;
        let mpath = self.manifest_path()?;
        if !mpath.is_file() {
            return Err(CoreError::NotInitialized);
        }
        if self.has_duress_pending() {
            return Err(CoreError::Unauthorized);
        }
        let raw_hdr = fs::read(&mpath).map_err(|_| StoreError::Io)?;
        let hdr = ManifestHeader::from_bytes(&raw_hdr)?;
        let vid = hdr.vault_instance_id();
        let qdrop_pk = hdr.quick_drop_public_key()?;

        let sanitized = if kind == ItemKind::Photo {
            strip_image_metadata_in_ram(raw_data)
        } else {
            raw_data.to_vec()
        };

        let qd = QuickDropPayload {
            kind,
            title,
            subtitle,
            tags,
            mime_type,
            created_at_unix: unix_now(),
            data: sanitized,
        };
        let _ = seal_quick_drop_block(&self.store_dir()?, &vid, &qdrop_pk, &qd, &mut rng)?;
        Ok(())
    }

    /// Searches items in the currently unlocked vault (`0` disk temp files).
    ///
    /// # Errors
    /// Returns [`CoreError::VaultLocked`] if locked.
    pub fn list_items(
        &self,
        query: &str,
        kind_filter: Option<ItemKind>,
    ) -> Result<Vec<ItemSummary>, CoreError> {
        let sess = self.session.as_ref().ok_or(CoreError::VaultLocked)?;
        Ok(sess.catalog.search(query, kind_filter))
    }

    /// Creates or updates a vault item in the active unlocked compartment (auto-stripping EXIF on photos).
    ///
    /// # Errors
    /// Returns [`CoreError`] if locked, ID is malformed, or encryption/I/O fails.
    #[allow(clippy::too_many_arguments)]
    pub fn put_item(
        &mut self,
        existing_id_hex: Option<&str>,
        kind: ItemKind,
        title: String,
        subtitle: String,
        tags: Vec<String>,
        mime_type: String,
        raw_payload: &[u8],
    ) -> Result<ItemSummary, CoreError> {
        self.put_item_with_options(
            existing_id_hex,
            kind,
            title,
            subtitle,
            tags,
            mime_type,
            raw_payload,
            false,
        )
    }

    /// Creates or updates a vault item in the active unlocked compartment with explicit
    /// `source_delete_pending` state.
    ///
    /// # Errors
    /// Returns [`CoreError`] if locked, ID is malformed, or encryption/I/O fails.
    #[allow(clippy::too_many_arguments)]
    pub fn put_item_with_options(
        &mut self,
        existing_id_hex: Option<&str>,
        kind: ItemKind,
        title: String,
        subtitle: String,
        tags: Vec<String>,
        mime_type: String,
        raw_payload: &[u8],
        source_delete_pending: bool,
    ) -> Result<ItemSummary, CoreError> {
        self.put_item_with_options_durable(
            existing_id_hex,
            kind,
            title,
            subtitle,
            tags,
            mime_type,
            raw_payload,
            source_delete_pending,
        )
        .map(|(summary, _)| summary)
    }

    /// Variant of [`Self::put_item_with_options`] also returning whether the catalog commit's
    /// post-rename parent-directory `sync_all()` succeeded (`catalog_durable`).
    ///
    /// # Errors
    /// Returns [`CoreError`] if locked, ID is malformed, or encryption/I/O fails.
    #[allow(clippy::too_many_arguments)]
    pub fn put_item_with_options_durable(
        &mut self,
        existing_id_hex: Option<&str>,
        kind: ItemKind,
        title: String,
        subtitle: String,
        tags: Vec<String>,
        mime_type: String,
        raw_payload: &[u8],
        source_delete_pending: bool,
    ) -> Result<(ItemSummary, bool), CoreError> {
        let store_dir = self.store_dir()?;
        let sess = self.session.as_mut().ok_or(CoreError::VaultLocked)?;
        let vmk = sess.vmk.unmask_or_err()?;
        let existing_id = match existing_id_hex {
            Some(s) if !s.is_empty() => {
                Some(hex_decode_16(s).ok_or(CoreError::InvalidInput("item_id_hex"))?)
            }
            _ => None,
        };

        let cleaned = Zeroizing::new(if kind == ItemKind::Photo {
            strip_image_metadata_in_ram(raw_payload)
        } else {
            raw_payload.to_vec()
        });

        let mut rng = OsCsprng;
        let (summary, catalog_durable) = sess.catalog.put_item_with_source_delete_pending_durable(
            &store_dir,
            &sess.vault_id,
            &sess.index_block_id,
            &vmk,
            existing_id,
            kind,
            title,
            subtitle,
            tags,
            mime_type,
            &cleaned,
            source_delete_pending,
            unix_now(),
            &mut rng,
        )?;
        Ok((summary, catalog_durable))
    }

    /// Updates `source_delete_pending` on an existing item in the active unlocked compartment.
    ///
    /// # Errors
    /// Returns [`CoreError`] if locked, `item_id_hex` is malformed, item is missing, or save fails.
    pub fn set_source_delete_pending(
        &mut self,
        item_id_hex: &str,
        pending: bool,
    ) -> Result<ItemSummary, CoreError> {
        let store_dir = self.store_dir()?;
        let sess = self.session.as_mut().ok_or(CoreError::VaultLocked)?;
        let vmk = sess.vmk.unmask_or_err()?;
        let id = hex_decode_16(item_id_hex).ok_or(CoreError::InvalidInput("item_id_hex"))?;
        let mut rng = OsCsprng;
        Ok(sess.catalog.set_source_delete_pending(
            &store_dir,
            &sess.vault_id,
            &sess.index_block_id,
            &vmk,
            &id,
            pending,
            unix_now(),
            &mut rng,
        )?)
    }

    /// Reads and decrypts an item's payload strictly into RAM (`Zeroizing<Vec<u8>>`).
    ///
    /// # Errors
    /// Returns [`CoreError`] if locked or item is missing.
    pub fn get_item_payload(
        &self,
        item_id_hex: &str,
    ) -> Result<(ItemSummary, Zeroizing<Vec<u8>>), CoreError> {
        let store_dir = self.store_dir()?;
        let sess = self.session.as_ref().ok_or(CoreError::VaultLocked)?;
        let vmk = sess.vmk.unmask_or_err()?;
        let id = hex_decode_16(item_id_hex).ok_or(CoreError::InvalidInput("item_id_hex"))?;
        Ok(sess
            .catalog
            .read_item_payload(&store_dir, &sess.vault_id, &vmk, &id)?)
    }

    /// Cryptographically shreds and deletes an item from the active compartment, returning
    /// `Ok(true)` if all payload chunk blocks shredded cleanly after catalog deletion committed.
    ///
    /// # Errors
    /// Returns [`CoreError`] if locked, item is missing, or catalog persistence fails.
    pub fn delete_item(&mut self, item_id_hex: &str) -> Result<bool, CoreError> {
        let store_dir = self.store_dir()?;
        let sess = self.session.as_mut().ok_or(CoreError::VaultLocked)?;
        let vmk = sess.vmk.unmask_or_err()?;
        let id = hex_decode_16(item_id_hex).ok_or(CoreError::InvalidInput("item_id_hex"))?;
        let mut rng = OsCsprng;
        Ok(sess.catalog.delete_item(
            &store_dir,
            &sess.vault_id,
            &sess.index_block_id,
            &vmk,
            &id,
            &mut rng,
        )?)
    }

    /// Atomically deletes and shreds `item_id_hex` ONLY if its deterministic `revision_tag` still
    /// matches `expected_revision_tag`, protecting Move Out against concurrent modifications.
    ///
    /// Returns `Ok(true)` if all payload chunk blocks shredded cleanly after catalog deletion committed.
    ///
    /// # Errors
    /// Returns `CoreError::InvalidInput("item_not_found")` if absent or
    /// `CoreError::InvalidInput("item_revision_changed")` if `revision_tag` changed.
    pub fn delete_item_if_unchanged(
        &mut self,
        item_id_hex: &str,
        expected_revision_tag: &str,
    ) -> Result<bool, CoreError> {
        let store_dir = self.store_dir()?;
        let sess = self.session.as_mut().ok_or(CoreError::VaultLocked)?;
        let vmk = sess.vmk.unmask_or_err()?;
        let id = hex_decode_16(item_id_hex).ok_or(CoreError::InvalidInput("item_id_hex"))?;
        let Some(actual_tag) = sess.catalog.item_revision_tag(&id) else {
            return Err(CoreError::InvalidInput("item_not_found"));
        };
        let tags_match = bool::from(
            actual_tag
                .as_bytes()
                .ct_eq(expected_revision_tag.as_bytes()),
        );
        if !tags_match {
            return Err(CoreError::InvalidInput("item_revision_changed"));
        }
        let mut rng = OsCsprng;
        Ok(sess.catalog.delete_item(
            &store_dir,
            &sess.vault_id,
            &sess.index_block_id,
            &vmk,
            &id,
            &mut rng,
        )?)
    }

    /// Begins a constant-RAM (`4 MiB`-chunked, up to `2 GiB`) encrypted upload stream into the
    /// active unlocked vault compartment (`0` temp files on flash).
    ///
    /// # Errors
    /// Returns [`CoreError`] if locked, `>= 4` streams are active, or `existing_id_hex` is malformed.
    pub fn stream_put_begin(
        &mut self,
        existing_id_hex: Option<&str>,
        kind: ItemKind,
        title: String,
        subtitle: String,
        tags: Vec<String>,
        mime_type: String,
    ) -> Result<String, CoreError> {
        self.stream_put_begin_with_options(
            existing_id_hex,
            kind,
            title,
            subtitle,
            tags,
            mime_type,
            false,
        )
    }

    /// Variant of [`Self::stream_put_begin`] recording `source_delete_pending` on commit.
    ///
    /// # Errors
    /// Returns [`CoreError`] if locked, `>= 4` streams are active, or `existing_id_hex` is malformed.
    #[allow(clippy::too_many_arguments)]
    pub fn stream_put_begin_with_options(
        &mut self,
        existing_id_hex: Option<&str>,
        kind: ItemKind,
        title: String,
        subtitle: String,
        tags: Vec<String>,
        mime_type: String,
        source_delete_pending: bool,
    ) -> Result<String, CoreError> {
        let store_dir = self.store_dir()?;
        let sess = self.session.as_ref().ok_or(CoreError::VaultLocked)?;
        let _ = sess.vmk.unmask_or_err()?;
        if self.active_streams.len() >= MAX_CONCURRENT_STREAMS {
            return Err(CoreError::InvalidInput("too_many_active_streams"));
        }
        let existing_id = match existing_id_hex {
            Some(s) if !s.is_empty() => {
                Some(hex_decode_16(s).ok_or(CoreError::InvalidInput("item_id_hex"))?)
            }
            _ => None,
        };

        let mut rng = OsCsprng;
        let mut raw_dek = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *raw_dek)?;
        if *raw_dek == [0u8; 32] {
            raw_dek[0] = 0x7F;
        }
        let protected_dek = ArenaProtectedKey32::new(*raw_dek)?;
        let mut stream_id = [0u8; 16];
        rng.fill_bytes(&mut stream_id)?;
        while self.active_streams.contains_key(&stream_id) {
            rng.fill_bytes(&mut stream_id)?;
        }

        let vault_id = sess.vault_id;
        let owner_session_id = sess.session_id;
        fs::create_dir_all(&store_dir).map_err(|_| StoreError::Io)?;
        self.active_streams.insert(
            stream_id,
            ActiveUploadStream {
                mode: UploadStreamMode::UnlockedVault {
                    existing_id,
                    owner_session_id,
                    source_delete_pending,
                },
                store_dir,
                vault_id,
                kind,
                title,
                subtitle,
                tags,
                mime_type,
                created_at_unix: unix_now(),
                dek: protected_dek,
                written_blocks: Vec::new(),
                total_bytes: 0,
                pending_buf: Vec::new(),
                photo_buf: Vec::new(),
                search_prefix: Vec::new(),
                stream_hasher: blake3::Hasher::new(),
            },
        );
        Ok(hex_encode_16(&stream_id))
    }

    /// Begins a constant-RAM (`4 MiB`-chunked, up to `2 GiB`) Zero-Unlock Post-Quantum Quick-Drop
    /// upload stream while the vault is Locked (`ML-KEM-768 + X25519`).
    ///
    /// # Errors
    /// Returns [`CoreError`] if uninitialized, duress is pending, Quick-Drop key was wiped, or `>= 4` streams exist.
    pub fn quick_drop_stream_begin(
        &mut self,
        kind: ItemKind,
        title: String,
        subtitle: String,
        tags: Vec<String>,
        mime_type: String,
    ) -> Result<String, CoreError> {
        let store_dir = self.store_dir()?;
        let mpath = self.manifest_path()?;
        if !mpath.is_file() {
            return Err(CoreError::NotInitialized);
        }
        if self.has_duress_pending() {
            return Err(CoreError::Unauthorized);
        }
        let mut rng = OsCsprng;
        if self.active_streams.len() >= MAX_CONCURRENT_STREAMS {
            return Err(CoreError::InvalidInput("too_many_active_streams"));
        }

        let raw_hdr = fs::read(&mpath).map_err(|_| StoreError::Io)?;
        let hdr = ManifestHeader::from_bytes(&raw_hdr)?;
        let vault_id = hdr.vault_instance_id();
        let recipient_pk = hdr.quick_drop_public_key()?;

        let mut raw_dek = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *raw_dek)?;
        if *raw_dek == [0u8; 32] {
            raw_dek[0] = 0x7F;
        }
        let protected_dek = ArenaProtectedKey32::new(*raw_dek)?;
        let mut stream_id = [0u8; 16];
        rng.fill_bytes(&mut stream_id)?;
        while self.active_streams.contains_key(&stream_id) {
            rng.fill_bytes(&mut stream_id)?;
        }

        fs::create_dir_all(&store_dir).map_err(|_| StoreError::Io)?;
        self.active_streams.insert(
            stream_id,
            ActiveUploadStream {
                mode: UploadStreamMode::LockedQuickDrop { recipient_pk },
                store_dir,
                vault_id,
                kind,
                title,
                subtitle,
                tags,
                mime_type,
                created_at_unix: unix_now(),
                dek: protected_dek,
                written_blocks: Vec::new(),
                total_bytes: 0,
                pending_buf: Vec::new(),
                photo_buf: Vec::new(),
                search_prefix: Vec::new(),
                stream_hasher: blake3::Hasher::new(),
            },
        );
        Ok(hex_encode_16(&stream_id))
    }

    /// Appends up to `STREAM_CHUNK_PLAIN_MAX` (`4 MiB`) of binary bytes into an active upload stream,
    /// flushing exact `4 MiB` encrypted `.blk` segments to flash as the internal buffer fills and
    /// returning cumulative `total_bytes` accepted so far.
    ///
    /// # Errors
    /// Returns [`CoreError`] (and aborts/shreds any partial stream blocks on limit/lock/I/O errors).
    pub fn stream_write_chunk(
        &mut self,
        stream_id_hex: &str,
        data: &[u8],
    ) -> Result<u64, CoreError> {
        if data.len() > STREAM_CHUNK_PLAIN_MAX {
            return Err(CoreError::InvalidInput("chunk_exceeds_4mib_stream_max"));
        }
        let sid = hex_decode_16(stream_id_hex).ok_or(CoreError::InvalidInput("stream_id_hex"))?;
        let mut stream = self
            .active_streams
            .remove(&sid)
            .ok_or(CoreError::InvalidInput("unknown_stream_id"))?;

        if let UploadStreamMode::UnlockedVault {
            owner_session_id, ..
        } = &stream.mode
        {
            let matches_owner = self
                .session
                .as_ref()
                .is_some_and(|sess| sess.session_id == *owner_session_id);
            if !matches_owner {
                abort_and_shred_stream(stream);
                return Err(CoreError::VaultLocked);
            }
        }

        let Ok(dek) = stream.dek.unmask_or_err() else {
            abort_and_shred_stream(stream);
            return Err(CoreError::VaultLocked);
        };

        let Some(new_total) = stream.total_bytes.checked_add(data.len() as u64) else {
            abort_and_shred_stream(stream);
            return Err(CoreError::Store(StoreError::PayloadTooLarge));
        };
        if new_total > MAX_ITEM_PAYLOAD_BYTES {
            abort_and_shred_stream(stream);
            return Err(CoreError::Store(StoreError::PayloadTooLarge));
        }

        if stream.kind == ItemKind::Photo {
            if new_total > MAX_IN_RAM_GET_BYTES {
                abort_and_shred_stream(stream);
                return Err(CoreError::InvalidInput(
                    "photo_exceeds_64mib_exif_limit_import_as_document",
                ));
            }
            stream.photo_buf.extend_from_slice(data);
            stream.total_bytes = new_total;
            self.active_streams.insert(sid, stream);
            return Ok(new_total);
        }

        if matches!(stream.kind, ItemKind::Note | ItemKind::Credential)
            && stream.search_prefix.len() < SEARCH_PREFIX_CAP_BYTES
        {
            let take = (SEARCH_PREFIX_CAP_BYTES - stream.search_prefix.len()).min(data.len());
            stream.search_prefix.extend_from_slice(&data[..take]);
        }

        stream.stream_hasher.update(data);
        stream.pending_buf.extend_from_slice(data);
        let mut rng = OsCsprng;

        while stream.pending_buf.len() >= STREAM_CHUNK_PLAIN_MAX {
            let blk_res = VaultCatalog::write_encrypted_stream_block(
                &stream.store_dir,
                &stream.vault_id,
                &dek,
                &stream.pending_buf[..STREAM_CHUNK_PLAIN_MAX],
                &mut rng,
            );
            match blk_res {
                Ok(blk_id) => {
                    stream.written_blocks.push(blk_id);
                    let rem = stream.pending_buf.len() - STREAM_CHUNK_PLAIN_MAX;
                    stream.pending_buf.copy_within(STREAM_CHUNK_PLAIN_MAX.., 0);
                    stream.pending_buf[rem..].zeroize();
                    stream.pending_buf.truncate(rem);
                }
                Err(err) => {
                    abort_and_shred_stream(stream);
                    return Err(CoreError::Store(err));
                }
            }
        }

        stream.total_bytes = new_total;
        self.active_streams.insert(sid, stream);
        Ok(new_total)
    }

    /// Flushes the final partial `.blk` segment (or runs automatic RAM EXIF/GPS/XMP stripping for
    /// `Photo` streams) and commits the item to the unlocked `VaultCatalog` (`Ok(Some(ItemSummary))`)
    /// or seals a `QuickDropChunkedV2` header while Locked (`Ok(None)`).
    ///
    /// # Errors
    /// Returns [`CoreError`] (shredding all uncommitted `.blk` chunks on failure).
    pub fn stream_finish(&mut self, stream_id_hex: &str) -> Result<Option<ItemSummary>, CoreError> {
        self.stream_finish_with_digest(stream_id_hex)
            .map(|(item, _)| item)
    }

    /// Variant of [`Self::stream_finish`] also returning the 64-character lowercase hex `BLAKE3-256`
    /// digest computed across all plaintext bytes committed to the stream (post-EXIF-strip for photos).
    ///
    /// # Errors
    /// Returns [`CoreError`] (shredding all uncommitted `.blk` chunks on failure).
    pub fn stream_finish_with_digest(
        &mut self,
        stream_id_hex: &str,
    ) -> Result<(Option<ItemSummary>, String), CoreError> {
        self.stream_finish_with_digest_and_durability(stream_id_hex)
            .map(|(item, digest, _)| (item, digest))
    }

    /// Variant of [`Self::stream_finish_with_digest`] also reporting `Some(catalog_durable)` for
    /// unlocked vault commits (or `None` for locked Quick-Drop commits).
    ///
    /// # Errors
    /// Returns [`CoreError`] (shredding all uncommitted `.blk` chunks on failure).
    #[allow(clippy::too_many_lines)]
    pub fn stream_finish_with_digest_and_durability(
        &mut self,
        stream_id_hex: &str,
    ) -> Result<(Option<ItemSummary>, String, Option<bool>), CoreError> {
        let sid = hex_decode_16(stream_id_hex).ok_or(CoreError::InvalidInput("stream_id_hex"))?;
        let mut stream = self
            .active_streams
            .remove(&sid)
            .ok_or(CoreError::InvalidInput("unknown_stream_id"))?;

        if let UploadStreamMode::UnlockedVault {
            owner_session_id, ..
        } = &stream.mode
        {
            let matches_owner = self
                .session
                .as_ref()
                .is_some_and(|sess| sess.session_id == *owner_session_id);
            if !matches_owner {
                abort_and_shred_stream(stream);
                return Err(CoreError::VaultLocked);
            }
        }

        let Ok(dek) = stream.dek.unmask_or_err() else {
            abort_and_shred_stream(stream);
            return Err(CoreError::VaultLocked);
        };
        let mut rng = OsCsprng;

        let (final_size, search_body) = if stream.kind == ItemKind::Photo {
            let stripped = Zeroizing::new(strip_image_metadata_in_ram(&stream.photo_buf));
            stream.photo_buf.zeroize();
            stream.photo_buf.clear();
            stream.stream_hasher.update(&stripped);
            let sz = stripped.len() as u64;
            let slices: Vec<&[u8]> = if stripped.is_empty() {
                vec![&[][..]]
            } else {
                stripped.chunks(STREAM_CHUNK_PLAIN_MAX).collect()
            };
            for slice in slices {
                match VaultCatalog::write_encrypted_stream_block(
                    &stream.store_dir,
                    &stream.vault_id,
                    &dek,
                    slice,
                    &mut rng,
                ) {
                    Ok(blk_id) => stream.written_blocks.push(blk_id),
                    Err(err) => {
                        abort_and_shred_stream(stream);
                        return Err(CoreError::Store(err));
                    }
                }
            }
            (sz, String::new())
        } else {
            if !stream.pending_buf.is_empty()
                || (stream.total_bytes == 0 && stream.written_blocks.is_empty())
            {
                match VaultCatalog::write_encrypted_stream_block(
                    &stream.store_dir,
                    &stream.vault_id,
                    &dek,
                    &stream.pending_buf,
                    &mut rng,
                ) {
                    Ok(blk_id) => {
                        stream.written_blocks.push(blk_id);
                        stream.pending_buf.zeroize();
                        stream.pending_buf.clear();
                    }
                    Err(err) => {
                        abort_and_shred_stream(stream);
                        return Err(CoreError::Store(err));
                    }
                }
            }
            let sb = if matches!(stream.kind, ItemKind::Note | ItemKind::Credential) {
                decode_utf8_prefix_clean(&stream.search_prefix)
            } else {
                String::new()
            };
            (stream.total_bytes, sb)
        };

        let stream_digest = stream.stream_hasher.finalize();
        let stream_blake3_hex = hex_encode_32(stream_digest.as_bytes());
        stream.stream_hasher.reset();

        match &stream.mode {
            UploadStreamMode::UnlockedVault {
                existing_id,
                owner_session_id,
                source_delete_pending,
            } => {
                let Some(sess) = self.session.as_mut() else {
                    abort_and_shred_stream(stream);
                    return Err(CoreError::VaultLocked);
                };
                if sess.session_id != *owner_session_id || sess.vault_id != stream.vault_id {
                    abort_and_shred_stream(stream);
                    return Err(CoreError::VaultLocked);
                }
                let Ok(vmk) = sess.vmk.unmask_or_err() else {
                    abort_and_shred_stream(stream);
                    return Err(CoreError::VaultLocked);
                };
                match sess
                    .catalog
                    .commit_prewritten_item_with_source_delete_pending_durable(
                        &stream.store_dir,
                        &sess.vault_id,
                        &sess.index_block_id,
                        &vmk,
                        *existing_id,
                        stream.kind,
                        stream.title.clone(),
                        stream.subtitle.clone(),
                        stream.tags.clone(),
                        stream.mime_type.clone(),
                        &dek,
                        stream.written_blocks.clone(),
                        final_size,
                        search_body,
                        *source_delete_pending,
                        stream.created_at_unix,
                        &mut rng,
                    ) {
                    Ok((summary, catalog_durable)) => {
                        stream.zeroize();
                        Ok((Some(summary), stream_blake3_hex, Some(catalog_durable)))
                    }
                    Err(err) => {
                        abort_and_shred_stream(stream);
                        Err(CoreError::Store(err))
                    }
                }
            }
            UploadStreamMode::LockedQuickDrop { recipient_pk } => {
                if self.has_duress_pending() {
                    abort_and_shred_stream(stream);
                    return Err(CoreError::Unauthorized);
                }
                let header = QuickDropChunkedV2 {
                    version: 2,
                    kind: stream.kind,
                    title: stream.title.clone(),
                    subtitle: stream.subtitle.clone(),
                    tags: stream.tags.clone(),
                    mime_type: stream.mime_type.clone(),
                    created_at_unix: stream.created_at_unix,
                    size_bytes: final_size,
                    raw_dek: *dek.as_bytes(),
                    chunk_blocks: stream.written_blocks.clone(),
                    search_body,
                };
                match seal_quick_drop_chunked_v2(
                    &stream.store_dir,
                    &stream.vault_id,
                    recipient_pk,
                    &header,
                    &mut rng,
                ) {
                    Ok(_) => {
                        stream.zeroize();
                        Ok((None, stream_blake3_hex, None))
                    }
                    Err(err) => {
                        abort_and_shred_stream(stream);
                        Err(CoreError::Store(err))
                    }
                }
            }
        }
    }

    /// Aborts an active upload stream (if present), shredding and unlinking all uncommitted `.blk`
    /// chunks and zeroizing stream buffers.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidInput`] if `stream_id_hex` is not 32-char hex.
    pub fn stream_abort(&mut self, stream_id_hex: &str) -> Result<(), CoreError> {
        let sid = hex_decode_16(stream_id_hex).ok_or(CoreError::InvalidInput("stream_id_hex"))?;
        if let Some(stream) = self.active_streams.remove(&sid) {
            abort_and_shred_stream(stream);
        }
        Ok(())
    }

    /// Returns `(ItemSummary, chunk_count, first_chunk_prefix_up_to_32768_bytes)` so large items
    /// (`48 MiB ..= 2 GiB`) can be inspected in constant RAM without allocating the full payload.
    ///
    /// # Errors
    /// Returns [`CoreError`] if locked, `item_id_hex` is malformed, or chunk `0` fails AEAD auth.
    pub fn get_item_meta(
        &self,
        item_id_hex: &str,
    ) -> Result<(ItemSummary, usize, Zeroizing<Vec<u8>>), CoreError> {
        let store_dir = self.store_dir()?;
        let sess = self.session.as_ref().ok_or(CoreError::VaultLocked)?;
        let vmk = sess.vmk.unmask_or_err()?;
        let id = hex_decode_16(item_id_hex).ok_or(CoreError::InvalidInput("item_id_hex"))?;
        let (summary, chunk_count) = sess.catalog.get_item_summary_and_chunk_count(&id)?;
        let preview = if chunk_count == 0 || summary.size_bytes == 0 {
            Zeroizing::new(Vec::new())
        } else {
            let chunk0 = sess
                .catalog
                .read_item_chunk(&store_dir, &sess.vault_id, &vmk, &id, 0)?;
            let take = chunk0.len().min(META_PREVIEW_CAP_BYTES);
            Zeroizing::new(chunk0[..take].to_vec())
        };
        Ok((summary, chunk_count, preview))
    }

    /// Reads, authenticates, and decrypts a single `.blk` chunk (`<= 4 MiB`) of `item_id_hex`
    /// into volatile `Zeroizing<Vec<u8>>` RAM.
    ///
    /// # Errors
    /// Returns [`CoreError`] if locked, item is missing, `chunk_index` is out of range, or AEAD fails.
    pub fn read_item_chunk(
        &self,
        item_id_hex: &str,
        chunk_index: usize,
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let store_dir = self.store_dir()?;
        let sess = self.session.as_ref().ok_or(CoreError::VaultLocked)?;
        let vmk = sess.vmk.unmask_or_err()?;
        let id = hex_decode_16(item_id_hex).ok_or(CoreError::InvalidInput("item_id_hex"))?;
        Ok(sess
            .catalog
            .read_item_chunk(&store_dir, &sess.vault_id, &vmk, &id, chunk_index)?)
    }

    /// Verifies that the session owning `plan` is still active and that the target item still
    /// exists in the in-RAM catalog with identical `chunk_blocks` and `size_bytes`.
    #[must_use]
    pub fn item_matches_verification_plan(&self, plan: &PreparedItemVerification) -> bool {
        let Some(sess) = &self.session else {
            return false;
        };
        if sess.session_id != plan.owner_session_id || sess.vault_id != plan.vault_id {
            return false;
        }
        let Some(id) = hex_decode_16(&plan.summary.id) else {
            return false;
        };
        sess.catalog
            .item_matches_blocks_and_size(&id, &plan.chunk_blocks, plan.summary.size_bytes)
    }

    /// Unwraps an item's `DEK` and chunk block list under a brief engine lock so full `2 GiB`
    /// `XChaCha20-Poly1305` + `BLAKE3` verification can execute outside the global mutex.
    ///
    /// # Errors
    /// Returns [`CoreError`] if locked, item is missing, or `DEK` unwrap fails.
    pub fn prepare_item_verification(
        &self,
        item_id_hex: &str,
    ) -> Result<PreparedItemVerification, CoreError> {
        let store_dir = self.store_dir()?;
        let sess = self.session.as_ref().ok_or(CoreError::VaultLocked)?;
        let vmk = sess.vmk.unmask_or_err()?;
        let id = hex_decode_16(item_id_hex).ok_or(CoreError::InvalidInput("item_id_hex"))?;
        let (summary, dek, chunk_blocks) =
            sess.catalog
                .unwrap_item_stream_plan(&sess.vault_id, &vmk, &id)?;
        Ok(PreparedItemVerification {
            owner_session_id: sess.session_id,
            store_dir,
            vault_id: sess.vault_id,
            summary,
            dek,
            chunk_blocks,
        })
    }

    /// Exports all items (or one item) from the active unlocked compartment as a Post-Quantum `.shvault` archive
    /// encrypted under `ML-KEM-768 + X25519` (and/or `export_passphrase`) and signed with `ML-DSA-65 + Ed25519`.
    ///
    /// # Errors
    /// Returns [`CoreError`] if locked, any target item exceeds the `64 MiB` in-RAM `.shvault` limit, or crypto fails.
    pub fn export_pq_shvault(
        &self,
        single_item_id_hex: Option<&str>,
        recipient_pq_pubkey_b64: Option<&str>,
        export_passphrase: Option<&[u8]>,
    ) -> Result<Vec<u8>, CoreError> {
        let store_dir = self.store_dir()?;
        let sess = self.session.as_ref().ok_or(CoreError::VaultLocked)?;
        let vmk = sess.vmk.unmask_or_err()?;

        let summaries = if let Some(id_hex) = single_item_id_hex.filter(|s| !s.is_empty()) {
            let id = hex_decode_16(id_hex).ok_or(CoreError::InvalidInput("item_id_hex"))?;
            let (sum, _) = sess.catalog.get_item_summary_and_chunk_count(&id)?;
            vec![sum]
        } else {
            sess.catalog.search("", None)
        };

        if summaries
            .iter()
            .any(|s| s.size_bytes > MAX_IN_RAM_GET_BYTES)
        {
            return Err(CoreError::InvalidInput(
                "item_exceeds_64mib_shvault_ram_limit_use_stream_export",
            ));
        }

        let mut records = Vec::with_capacity(summaries.len());
        for sum in summaries {
            let id = hex_decode_16(&sum.id).ok_or(CoreError::InvalidInput("item_id_hex"))?;
            let (_, bytes) =
                sess.catalog
                    .read_item_payload(&store_dir, &sess.vault_id, &vmk, &id)?;
            records.push(ExportedItemRecord {
                kind: sum.kind,
                title: sum.title,
                subtitle: sum.subtitle,
                tags: sum.tags,
                mime_type: sum.mime_type,
                created_at_unix: sum.created_at_unix,
                data: bytes.to_vec(),
            });
        }

        let parsed_recipient: Option<PqKemPublicKey> =
            if let Some(b64) = recipient_pq_pubkey_b64.filter(|s| !s.trim().is_empty()) {
                let raw = b64_decode(b64)?;
                Some(PqKemPublicKey::from_bytes(&raw)?)
            } else if export_passphrase.is_none_or(<[u8]>::is_empty) {
                // Default to self-encapsulation under this vault's own ML-KEM-768 + X25519 public key
                Some(sess.pq_kem.public_key().clone())
            } else {
                None
            };

        let mut rng = OsCsprng;
        create_shvault_archive(
            &records,
            &sess.pq_sig,
            parsed_recipient.as_ref(),
            export_passphrase,
            sess.kdf_params,
            &mut rng,
        )
    }

    /// Verifies and imports a Post-Quantum `.shvault` archive into the active unlocked compartment.
    ///
    /// # Errors
    /// Returns [`CoreError`] if locked, signature fails, or neither PQ key nor passphrase decrypts the bundle.
    pub fn import_pq_shvault(
        &mut self,
        archive_bytes: &[u8],
        export_passphrase: Option<&[u8]>,
    ) -> Result<usize, CoreError> {
        let records = {
            let sess = self.session.as_ref().ok_or(CoreError::VaultLocked)?;
            open_shvault_archive(archive_bytes, Some(&sess.pq_kem), export_passphrase)?
        };
        let count = records.len();
        for rec in records {
            let _ = self.put_item(
                None,
                rec.kind,
                rec.title.clone(),
                rec.subtitle.clone(),
                rec.tags.clone(),
                rec.mime_type.clone(),
                &rec.data,
            )?;
        }
        Ok(count)
    }
}

fn zeroize_hw_pair(pair: &mut [Option<[u8; 32]>; 2]) {
    for slot in pair.iter_mut() {
        if let Some(arr) = slot.as_mut() {
            arr.zeroize();
        }
        *slot = None;
    }
}

/// Returns `true` if page `0` of `<block_id>.blk` authenticates under `key` for its on-disk page
/// count. Reads `4096 B`; never allocates or decrypts the rest of the block.
fn block_first_page_authenticates(
    store_dir: &Path,
    vault_id: &[u8; 32],
    block_id: &[u8; 16],
    key: &Key32,
) -> bool {
    let Ok(mut f) = File::open(block_path(store_dir, block_id)) else {
        return false;
    };
    let Ok(file_len) = f.metadata().map(|m| m.len()) else {
        return false;
    };
    if file_len < (PAGE_BYTES as u64) || !file_len.is_multiple_of(PAGE_BYTES as u64) {
        return false;
    }
    let Ok(total_pages) = u32::try_from(file_len / (PAGE_BYTES as u64)) else {
        return false;
    };
    let mut first_page = [0u8; PAGE_BYTES];
    if f.read_exact(&mut first_page).is_err() {
        return false;
    }
    verify_first_page_only(key, vault_id, block_id, &first_page, total_pages).is_ok()
}

/// Collects the `.blk` IDs of Quick-Drops addressed to `pq_kem` that are not in `live` yet: every
/// envelope that decapsulates and authenticates, plus each `ChunkedV2` payload chunk it lists whose
/// first page authenticates under the envelope `DEK`.
///
/// Phase 1 of a post-duress Decoy unlock adds these to the crash marker's keep list. A chunk is
/// only claimed with proof of the envelope `DEK`, so a planted envelope cannot pin foreign blocks,
/// and a malformed chunk list (wrong count or `> 2 GiB`) pins the envelope alone. Cost is one
/// `8 KiB` probe per unindexed block plus one `4096 B` page per listed chunk.
fn pending_quick_drop_block_ids(
    store_dir: &Path,
    vault_id: &[u8; 32],
    pq_kem: &PqKemKeypair,
    live: &BTreeSet<[u8; 16]>,
) -> BTreeSet<[u8; 16]> {
    let mut pending = BTreeSet::new();
    let Ok(all_blks) = list_block_ids(store_dir) else {
        return pending;
    };
    for blk_id in all_blks {
        if live.contains(&blk_id) {
            continue;
        }
        let Ok(opened) = try_open_quick_drop_block(store_dir, vault_id, &blk_id, pq_kem) else {
            continue;
        };
        pending.insert(blk_id);
        let OpenedQuickDrop::ChunkedV2(qd) = opened else {
            continue;
        };
        let expected_chunks = if qd.size_bytes == 0 {
            1
        } else {
            qd.size_bytes.div_ceil(STREAM_CHUNK_PLAIN_MAX as u64)
        };
        if qd.size_bytes > MAX_ITEM_PAYLOAD_BYTES
            || (qd.chunk_blocks.len() as u64) != expected_chunks
        {
            continue;
        }
        let qd_dek = Key32::from_bytes(qd.raw_dek);
        for cid in &qd.chunk_blocks {
            if cid != &blk_id
                && !live.contains(cid)
                && block_first_page_authenticates(store_dir, vault_id, cid, &qd_dek)
            {
                pending.insert(*cid);
            }
        }
    }
    pending
}

#[cfg(test)]
fn sweep_quick_drops_and_reseal_marker(
    store_dir: &Path,
    pending: &mut PendingDuressState,
    vmk: &Key32,
    pq_kem: &PqKemKeypair,
    catalog: &mut VaultCatalog,
    rng: &mut dyn Csprng,
) {
    sweep_quick_drops_and_reseal_marker_cancellable(
        store_dir,
        pending,
        vmk,
        pq_kem,
        catalog,
        &|| false,
        rng,
    );
}

fn sweep_quick_drops_and_reseal_marker_cancellable(
    store_dir: &Path,
    pending: &mut PendingDuressState,
    vmk: &Key32,
    pq_kem: &PqKemKeypair,
    catalog: &mut VaultCatalog,
    should_abort: &dyn Fn() -> bool,
    rng: &mut dyn Csprng,
) {
    let index_block_id = pending.payload.index_block_id;
    let vault_id = pending.vault_id;
    let marker_block_id = pending.marker_block_id;
    let Ok(marker_key) = pending.marker_key.unmask_or_err() else {
        return;
    };
    let mut current_blocks: BTreeSet<[u8; 16]> = pending
        .record_for_recovery
        .decoy_live_blocks
        .iter()
        .copied()
        .collect();
    current_blocks.insert(index_block_id);

    let record_ref = &mut pending.record_for_recovery;
    let mut keep_guard = |needed_blocks: &BTreeSet<[u8; 16]>| -> bool {
        if needed_blocks.is_subset(&current_blocks) {
            return true;
        }
        let mut merged = current_blocks.clone();
        merged.extend(needed_blocks.iter().copied());
        let mut updated = record_ref.clone();
        updated.decoy_live_blocks = merged.iter().copied().collect();
        let mut marker_rng = OsCsprng;
        if write_duress_marker_block(
            store_dir,
            &vault_id,
            &marker_block_id,
            &marker_key,
            &updated,
            &mut marker_rng,
        )
        .is_err()
        {
            return false;
        }
        current_blocks = merged;
        *record_ref = updated;
        true
    };

    sweep_quick_drops_into_catalog(
        store_dir,
        &vault_id,
        &index_block_id,
        vmk,
        pq_kem,
        catalog,
        Some(marker_block_id),
        &mut keep_guard,
        should_abort,
        rng,
    );
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn sweep_quick_drops_into_catalog(
    store_dir: &Path,
    vault_id: &[u8; 32],
    index_block_id: &[u8; 16],
    vmk: &Key32,
    pq_kem: &PqKemKeypair,
    catalog: &mut VaultCatalog,
    excluded_blk: Option<[u8; 16]>,
    keep_guard: &mut dyn FnMut(&BTreeSet<[u8; 16]>) -> bool,
    should_abort: &dyn Fn() -> bool,
    rng: &mut dyn Csprng,
) {
    let mut live = catalog.live_block_set(*index_block_id);
    let Ok(all_blks) = list_block_ids(store_dir) else {
        return;
    };
    for blk_id in all_blks {
        if should_abort() {
            break;
        }
        if excluded_blk == Some(blk_id) || live.contains(&blk_id) {
            continue;
        }
        let Ok(opened) = try_open_quick_drop_block(store_dir, vault_id, &blk_id, pq_kem) else {
            continue;
        };
        if should_abort() {
            break;
        }
        match opened {
            OpenedQuickDrop::InlineV1(qd) => {
                let cleaned_data = Zeroizing::new(if qd.kind == ItemKind::Photo {
                    strip_image_metadata_in_ram(&qd.data)
                } else {
                    qd.data.clone()
                });
                if (cleaned_data.len() as u64) > MAX_IN_RAM_GET_BYTES {
                    continue;
                }
                let mut raw_dek = Zeroizing::new([0u8; 32]);
                if rng.fill_bytes(&mut *raw_dek).is_err() {
                    continue;
                }
                if *raw_dek == [0u8; 32] {
                    raw_dek[0] = 0x7F;
                }
                let qd_dek = Key32::from_bytes(*raw_dek);
                let slices: Vec<&[u8]> = if cleaned_data.is_empty() {
                    vec![&[][..]]
                } else {
                    cleaned_data.chunks(CHUNK_PLAIN_MAX).collect()
                };
                let mut new_chunks = Vec::with_capacity(slices.len());
                let mut write_ok = true;
                let mut aborted = false;
                for slice in slices {
                    if should_abort() {
                        aborted = true;
                        break;
                    }
                    match VaultCatalog::write_encrypted_stream_block(
                        store_dir, vault_id, &qd_dek, slice, rng,
                    ) {
                        Ok(cid) => new_chunks.push(cid),
                        Err(_) => {
                            write_ok = false;
                            break;
                        }
                    }
                }
                if aborted {
                    let _ = shred_block_ids(store_dir, &new_chunks, rng);
                    break;
                }
                if !write_ok {
                    let _ = shred_block_ids(store_dir, &new_chunks, rng);
                    continue;
                }
                if should_abort() {
                    let _ = shred_block_ids(store_dir, &new_chunks, rng);
                    break;
                }
                let mut proposed_live = live.clone();
                for cid in &new_chunks {
                    proposed_live.insert(*cid);
                }
                if !keep_guard(&proposed_live) {
                    let _ = shred_block_ids(store_dir, &new_chunks, rng);
                    continue;
                }
                let search_body = match qd.kind {
                    ItemKind::Note | ItemKind::Credential => String::from_utf8_lossy(&cleaned_data)
                        .chars()
                        .take(16_384)
                        .collect(),
                    ItemKind::Photo | ItemKind::Document => String::new(),
                };
                if catalog
                    .commit_prewritten_item(
                        store_dir,
                        vault_id,
                        index_block_id,
                        vmk,
                        None,
                        qd.kind,
                        qd.title.clone(),
                        qd.subtitle.clone(),
                        qd.tags.clone(),
                        qd.mime_type.clone(),
                        &qd_dek,
                        new_chunks.clone(),
                        cleaned_data.len() as u64,
                        search_body,
                        qd.created_at_unix,
                        rng,
                    )
                    .is_ok()
                {
                    live = catalog.live_block_set(*index_block_id);
                    let _ = shred_and_unlink(&block_path(store_dir, &blk_id), rng);
                } else {
                    let _ = shred_block_ids(store_dir, &new_chunks, rng);
                }
            }
            OpenedQuickDrop::ChunkedV2(qd) => {
                let expected_chunks = if qd.size_bytes == 0 {
                    1
                } else {
                    qd.size_bytes.div_ceil(STREAM_CHUNK_PLAIN_MAX as u64)
                };
                if qd.size_bytes > MAX_ITEM_PAYLOAD_BYTES
                    || (qd.chunk_blocks.len() as u64) != expected_chunks
                {
                    continue;
                }
                let qd_dek = Key32::from_bytes(qd.raw_dek);
                let mut seen_chunks = BTreeSet::new();
                let mut remaining = qd.size_bytes;
                let mut aborted = false;
                let mut valid_chunks = true;
                for cid in &qd.chunk_blocks {
                    if should_abort() {
                        aborted = true;
                        break;
                    }
                    let expected_plain_len = if qd.size_bytes == 0 {
                        0
                    } else {
                        let take = remaining.min(STREAM_CHUNK_PLAIN_MAX as u64);
                        remaining -= take;
                        take
                    };
                    if cid == &blk_id
                        || excluded_blk == Some(*cid)
                        || live.contains(cid)
                        || !seen_chunks.insert(*cid)
                        || !read_bounded_payload_block(store_dir, vault_id, cid, &qd_dek)
                            .is_ok_and(|plain| plain.len() as u64 == expected_plain_len)
                    {
                        valid_chunks = false;
                        break;
                    }
                }
                if aborted {
                    break;
                }
                if !valid_chunks || remaining != 0 {
                    continue;
                }
                if should_abort() {
                    break;
                }

                let mut proposed_live = live.clone();
                for cid in &qd.chunk_blocks {
                    proposed_live.insert(*cid);
                }
                if !keep_guard(&proposed_live) {
                    continue;
                }

                if catalog
                    .commit_prewritten_item(
                        store_dir,
                        vault_id,
                        index_block_id,
                        vmk,
                        None,
                        qd.kind,
                        qd.title.clone(),
                        qd.subtitle.clone(),
                        qd.tags.clone(),
                        qd.mime_type.clone(),
                        &qd_dek,
                        qd.chunk_blocks.clone(),
                        qd.size_bytes,
                        qd.search_body.clone(),
                        qd.created_at_unix,
                        rng,
                    )
                    .is_ok()
                {
                    live = proposed_live;
                    let _ = shred_and_unlink(&block_path(store_dir, &blk_id), rng);
                }
            }
        }
    }
}

fn derive_duress_hw_marker_key(
    decoy_hw_secret: &[u8; 32],
    vault_id: &[u8; 32],
) -> Result<Key32, CoreError> {
    Ok(derive_subkey(
        &Key32::from_bytes(*decoy_hw_secret),
        vault_id,
        "duress.marker.hw.v2",
    )?)
}

#[cfg(test)]
fn derive_test_fallback_marker_key(vault_id: &[u8; 32]) -> Result<Key32, CoreError> {
    const TEST_FALLBACK_HW: [u8; 32] = [0xD5; 32];
    derive_duress_hw_marker_key(&TEST_FALLBACK_HW, vault_id)
}

pub(crate) fn resolve_duress_marker_write_key_strict(
    hw_secrets: &[Option<[u8; 32]>; 2],
    decoy_hw_alias: u8,
    _unused_bio_hw: Option<[u8; 32]>,
    vault_id: &[u8; 32],
) -> Result<Key32, CoreError> {
    let slot_hw = hw_secrets
        .get(usize::from(decoy_hw_alias))
        .copied()
        .flatten();
    if let Some(hw) = slot_hw {
        return derive_duress_hw_marker_key(&hw, vault_id);
    }
    Err(CoreError::Unauthorized)
}

fn resolve_duress_marker_write_key(
    hw_secrets: &[Option<[u8; 32]>; 2],
    decoy_hw_alias: u8,
    fallback_bio_hw: Option<[u8; 32]>,
    vault_id: &[u8; 32],
) -> Result<Key32, CoreError> {
    if let Ok(key) = resolve_duress_marker_write_key_strict(
        hw_secrets,
        decoy_hw_alias,
        fallback_bio_hw,
        vault_id,
    ) {
        return Ok(key);
    }
    #[cfg(test)]
    if hw_secrets == &[None, None] {
        return derive_test_fallback_marker_key(vault_id);
    }
    Err(CoreError::Unauthorized)
}

fn derive_duress_marker_hdr_v3_key(
    marker_key: &Key32,
    vault_id: &[u8; 32],
) -> Result<Key32, CoreError> {
    Ok(derive_subkey(marker_key, vault_id, "duress.marker.hdr.v3")?)
}

fn write_duress_marker_block(
    store_dir: &Path,
    vault_id: &[u8; 32],
    marker_block_id: &[u8; 16],
    marker_key: &Key32,
    record: &DuressPendingRecord,
    rng: &mut dyn Csprng,
) -> Result<(), CoreError> {
    let mut body_record = record.clone();
    body_record.version = DURESS_MARKER_V3;
    let body_json = Zeroizing::new(
        serde_json::to_vec(&body_record)
            .map_err(|_| StoreError::CorruptFormat("duress_marker_encode"))?,
    );
    if body_json.len() > MAX_DURESS_MARKER_BYTES {
        return Err(CoreError::Store(StoreError::CorruptFormat(
            "duress_marker_too_large",
        )));
    }
    let body_paged = encode_pages(marker_key, vault_id, marker_block_id, &body_json, rng)?;
    if body_paged.is_empty() || !body_paged.len().is_multiple_of(PAGE_BYTES) {
        return Err(CoreError::Store(StoreError::CorruptFormat(
            "duress_marker_body_alignment",
        )));
    }
    let total_bytes = PAGE_BYTES
        .checked_add(body_paged.len())
        .ok_or(CoreError::Store(StoreError::CorruptFormat(
            "duress_marker_too_large",
        )))?;
    if total_bytes > MAX_DURESS_MARKER_BYTES {
        return Err(CoreError::Store(StoreError::CorruptFormat(
            "duress_marker_too_large",
        )));
    }
    let body_pages = u32::try_from(body_paged.len() / PAGE_BYTES)
        .map_err(|_| StoreError::CorruptFormat("duress_marker_page_overflow"))?;

    let hdr = DuressMarkerHeaderV3 {
        version: DURESS_MARKER_V3,
        op_id: body_record.op_id,
        primary_slot_index: body_record.primary_slot_index,
        primary_alias_index: body_record.primary_alias_index,
        decoy_index_block_id: body_record.decoy_index_block_id,
        body_pages,
    };
    let hdr_json = Zeroizing::new(
        serde_json::to_vec(&hdr)
            .map_err(|_| StoreError::CorruptFormat("duress_marker_hdr_encode"))?,
    );
    let hdr_key = derive_duress_marker_hdr_v3_key(marker_key, vault_id)?;
    let hdr_paged = encode_pages(&hdr_key, vault_id, marker_block_id, &hdr_json, rng)?;
    if hdr_paged.len() != PAGE_BYTES {
        return Err(CoreError::Store(StoreError::CorruptFormat(
            "duress_marker_hdr_size",
        )));
    }

    let mut combined = Vec::with_capacity(total_bytes);
    combined.extend_from_slice(&hdr_paged);
    combined.extend_from_slice(&body_paged);
    write_synced(&block_path(store_dir, marker_block_id), &combined)?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn write_duress_marker_block_legacy_v2(
    store_dir: &Path,
    vault_id: &[u8; 32],
    marker_block_id: &[u8; 16],
    marker_key: &Key32,
    record: &DuressPendingRecord,
    rng: &mut dyn Csprng,
) -> Result<(), CoreError> {
    let mut v2_rec = record.clone();
    v2_rec.version = DURESS_MARKER_V2;
    let json = Zeroizing::new(
        serde_json::to_vec(&v2_rec)
            .map_err(|_| StoreError::CorruptFormat("duress_marker_encode"))?,
    );
    if json.len() > MAX_DURESS_MARKER_BYTES {
        return Err(CoreError::Store(StoreError::CorruptFormat(
            "duress_marker_too_large",
        )));
    }
    let paged = encode_pages(marker_key, vault_id, marker_block_id, &json, rng)?;
    if paged.len() > MAX_DURESS_MARKER_BYTES {
        return Err(CoreError::Store(StoreError::CorruptFormat(
            "duress_marker_too_large",
        )));
    }
    write_synced(&block_path(store_dir, marker_block_id), &paged)?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn try_read_duress_marker_block(
    store_dir: &Path,
    vault_id: &[u8; 32],
    block_id: &[u8; 16],
    candidate_keys: &[Key32],
) -> DuressMarkerReadOutcome {
    try_read_duress_marker_block_with_key(store_dir, vault_id, block_id, candidate_keys).0
}

fn try_read_duress_marker_block_with_key(
    store_dir: &Path,
    vault_id: &[u8; 32],
    block_id: &[u8; 16],
    candidate_keys: &[Key32],
) -> (DuressMarkerReadOutcome, Option<usize>) {
    let mut f = match File::open(block_path(store_dir, block_id)) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return (DuressMarkerReadOutcome::NotMarker, None);
        }
        Err(_) => return (DuressMarkerReadOutcome::CorruptAuthenticated, None),
    };
    let Ok(file_len) = f.metadata().map(|m| m.len()) else {
        return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
    };
    if file_len == 0 {
        return (DuressMarkerReadOutcome::NotMarker, None);
    }
    if file_len < (PAGE_BYTES as u64) {
        return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
    }
    let mut first_page = [0u8; PAGE_BYTES];
    if f.read_exact(&mut first_page).is_err() {
        return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
    }

    // 1. O(1) v3 1-page self-authenticating header probe (`duress.marker.hdr.v3`, `total_pages = 1`).
    //    If page 0 authenticates under `hdr_key`, ANY truncation (even to 4096 B on a 16+-page
    //    marker), unaligned tail, corrupt body page, or header/body mismatch fails closed!
    for (key_idx, marker_key) in candidate_keys.iter().enumerate() {
        let Ok(hdr_key) = derive_duress_marker_hdr_v3_key(marker_key, vault_id) else {
            continue;
        };
        let Ok(hdr_plain) = decode_pages(&hdr_key, vault_id, block_id, &first_page) else {
            continue;
        };
        let Ok(hdr) = serde_json::from_slice::<DuressMarkerHeaderV3>(&hdr_plain) else {
            return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
        };
        let Some(expected_len) = u64::from(hdr.body_pages)
            .checked_add(1)
            .and_then(|pages| pages.checked_mul(PAGE_BYTES as u64))
        else {
            return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
        };
        if hdr.version != DURESS_MARKER_V3
            || hdr.primary_slot_index > 1
            || hdr.primary_alias_index > 1
            || hdr.body_pages < 1
            || file_len != expected_len
            || file_len > (MAX_DURESS_MARKER_BYTES as u64)
        {
            return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
        }
        let Ok(body_len) = usize::try_from(file_len - (PAGE_BYTES as u64)) else {
            return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
        };
        let mut body_disk = vec![0u8; body_len];
        if f.read_exact(&mut body_disk).is_err() {
            return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
        }
        let Ok(body_plain) = decode_pages(marker_key, vault_id, block_id, &body_disk) else {
            return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
        };
        let Ok(rec) = serde_json::from_slice::<DuressPendingRecord>(&body_plain) else {
            return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
        };
        if rec.version != DURESS_MARKER_V3
            || rec.op_id != hdr.op_id
            || rec.primary_slot_index != hdr.primary_slot_index
            || rec.primary_alias_index != hdr.primary_alias_index
            || rec.decoy_index_block_id != hdr.decoy_index_block_id
            || (!rec.repair_decoy_index_paged.is_empty()
                && rec.repair_decoy_index_paged.len() != PAGE_BYTES)
        {
            return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
        }
        return (DuressMarkerReadOutcome::Recovered(rec), Some(key_idx));
    }

    // 2. Legacy v2 fallback probe (`v0.2.1`..`v0.2.3` markers without a separate header page).
    let max_marker_bytes = MAX_DURESS_MARKER_BYTES as u64;
    if file_len > max_marker_bytes {
        return (DuressMarkerReadOutcome::NotMarker, None);
    }
    let Ok(min_pages) = u32::try_from(file_len.div_ceil(PAGE_BYTES as u64)) else {
        return (DuressMarkerReadOutcome::NotMarker, None);
    };
    let max_probe_pages = min_pages.max(8);
    let mut matched: Option<(usize, &Key32, u32)> = None;
    'probe: for cand_pages in min_pages..=max_probe_pages {
        for (key_idx, key) in candidate_keys.iter().enumerate() {
            if verify_first_page_only(key, vault_id, block_id, &first_page, cand_pages).is_ok() {
                matched = Some((key_idx, key, cand_pages));
                break 'probe;
            }
        }
    }
    let Some((matched_key_idx, matched_key, authed_total_pages)) = matched else {
        return (DuressMarkerReadOutcome::NotMarker, None);
    };

    if authed_total_pages != min_pages || !file_len.is_multiple_of(PAGE_BYTES as u64) {
        return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
    }
    let Ok(full_len) = usize::try_from(file_len) else {
        return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
    };
    let mut disk = vec![0u8; full_len];
    disk[..PAGE_BYTES].copy_from_slice(&first_page);
    if full_len > PAGE_BYTES && f.read_exact(&mut disk[PAGE_BYTES..]).is_err() {
        return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
    }

    let Ok(plain) = decode_pages(matched_key, vault_id, block_id, &disk) else {
        return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
    };
    let Ok(rec) = serde_json::from_slice::<DuressPendingRecord>(&plain) else {
        return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
    };
    if rec.version != DURESS_MARKER_V2
        || rec.primary_slot_index > 1
        || rec.primary_alias_index > 1
        || (!rec.repair_decoy_index_paged.is_empty()
            && rec.repair_decoy_index_paged.len() != PAGE_BYTES)
    {
        return (DuressMarkerReadOutcome::CorruptAuthenticated, None);
    }
    (
        DuressMarkerReadOutcome::Recovered(rec),
        Some(matched_key_idx),
    )
}

fn write_chaff_blocks(
    store_dir: &Path,
    count: usize,
    rng: &mut dyn Csprng,
) -> Result<(), StoreError> {
    for _ in 0..count {
        let mut blk_id = [0u8; 16];
        rng.fill_bytes(&mut blk_id)?;
        while block_path(store_dir, &blk_id).exists() {
            rng.fill_bytes(&mut blk_id)?;
        }
        let mut chaff = vec![0u8; PAGE_BYTES];
        rng.fill_bytes(&mut chaff)?;
        write_synced(&block_path(store_dir, &blk_id), &chaff)?;
    }
    Ok(())
}

fn seed_plausible_decoy_items(
    decoy_catalog: &mut VaultCatalog,
    store_dir: &Path,
    vault_id: &[u8; 32],
    index_block_id: &[u8; 16],
    vmk: &Key32,
    rng: &mut dyn Csprng,
) -> Result<(), StoreError> {
    let now = unix_now();
    let samples = [
        (
            ItemKind::Credential,
            "Home Wi-Fi & Router",
            "SSID: FiberNet-5G",
            vec!["network".to_owned(), "home".to_owned()],
            "application/json",
            &b"{\"username\":\"admin\",\"secret\":\"OakTree-7429-Wifi\",\"notes\":\"Hallway router bottom sticker\"}"[..],
        ),
        (
            ItemKind::Note,
            "Travel Packing & Flight Checklist",
            "Carry-on essentials",
            vec!["travel".to_owned(), "personal".to_owned()],
            "text/markdown",
            &b"- Passport & boarding pass\n- USB-C power bank & EU adapter\n- Noise-canceling headphones\n- Hotel booking confirmation #84920"[..],
        ),
        (
            ItemKind::Note,
            "Monthly Tax & Utility Reminders",
            "2026 Household",
            vec!["finance".to_owned()],
            "text/plain",
            &b"Electricity bill paid on the 12th.\nKeep train and meal receipts for quarterly reimbursement."[..],
        ),
    ];

    for (idx, (kind, title, sub, tags, mime, body)) in samples.into_iter().enumerate() {
        let _ = decoy_catalog.put_item(
            store_dir,
            vault_id,
            index_block_id,
            vmk,
            None,
            kind,
            title.to_owned(),
            sub.to_owned(),
            tags,
            mime.to_owned(),
            body,
            now.saturating_sub((3 - idx as u64) * 86_400),
            rng,
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use stronghold_crypto::DeterministicCsprng;

    #[test]
    fn full_lifecycle_exif_strip_pq_shvault_qdrop_and_biometric_duress_decoy() {
        let tmp = std::env::temp_dir().join(format!("stronghold_core_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x55; 32]);
        let hw0 = [0xA1; 32];
        let hw1 = [0xB2; 32];
        let bio_hw = [0xC3; 32];

        let mut engine = StrongHoldEngine::new();
        engine.set_storage_root(tmp.clone());
        assert!(!engine.status().unwrap().initialized);

        let st = engine
            .provision_vault_with_rng(
                ProvisionRequest {
                    primary_passphrase: b" investigative-source-key-2026 ",
                    duress_passphrase: Some(b"123456"),
                    arm_biometric_duress_trap: true,
                    seed_sample_decoy_items: true,
                    hw_secrets: [hw0, hw1],
                    bio_duress_hw_secret: Some(bio_hw),
                    kdf_params: Argon2Params::FAST_TEST_8MIB,
                },
                &mut rng,
            )
            .unwrap();
        assert!(st.initialized && st.unlocked);

        // Build synthetic JPEG containing an APP1 EXIF GPS marker (0xFF 0xE1) and verify it gets stripped!
        let fake_jpeg_with_exif = vec![
            0xFF, 0xD8, // SOI
            0xFF, 0xE1, 0x00, 0x10, // APP1 EXIF segment (16 bytes)
            b'E', b'x', b'i', b'f', 0, 0, b'G', b'P', b'S', b'4', b'0', b'N', b'1', b'4', 0xFF,
            0xDB, 0x00, 0x04, 0x01, 0x02, // DQT table (kept)
            0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00, 0x99, 0x88, // SOS + image scan
            0xFF, 0xD9, // EOI
        ];
        let photo_sum = engine
            .put_item(
                None,
                ItemKind::Photo,
                "Leaked Ledger Photo.jpg".to_owned(),
                "Camera Import".to_owned(),
                vec!["evidence".to_owned()],
                "image/jpeg".to_owned(),
                &fake_jpeg_with_exif,
            )
            .unwrap();
        let (_, stored_jpeg) = engine.get_item_payload(&photo_sum.id).unwrap();
        assert!(!stored_jpeg.windows(4).any(|w| w == b"Exif" || w == b"GPS4"));
        assert!(stored_jpeg.starts_with(&[0xFF, 0xD8, 0xFF, 0xDB]));

        // Export Post-Quantum .shvault dead-drop archive (ML-KEM-768+X25519 + ML-DSA-65+Ed25519)!
        let shvault_bytes = engine
            .export_pq_shvault(None, None, Some(b"dead-drop-editor-secret"))
            .unwrap();

        // Lock (< 10ms zeroize) and verify locked error
        engine.lock_and_zeroize();
        assert!(!engine.status().unwrap().unlocked);
        assert!(matches!(
            engine.list_items("", None),
            Err(CoreError::VaultLocked)
        ));

        // Perform a Zero-Unlock Post-Quantum Quick-Drop while locked!
        engine
            .quick_drop_locked(
                ItemKind::Note,
                "Field Contact License Plate".to_owned(),
                "Quick-Drop".to_owned(),
                vec!["field".to_owned()],
                "text/plain".to_owned(),
                b"Plate ZX-948-QR spotted at port",
            )
            .unwrap();

        // Unlock Primary with real passphrase -> Quick-Drop is swept automatically!
        let (st_unlocked, dir) = engine
            .unlock_with_passphrase_and_rng(
                b" investigative-source-key-2026 ",
                [Some(hw0), Some(hw1)],
                &mut rng,
            )
            .unwrap();
        assert_eq!(dir, HardwareDirective::None);
        assert_eq!(st_unlocked.item_count, 2);
        assert_eq!(engine.list_items("Plate", None).unwrap().len(), 1);

        // Lock again, then trigger ANY-BIOMETRIC HONEY-TRAP DURESS (2-phase silicon-first)!
        engine.lock_and_zeroize();
        let (st_phase1, duress_dir) = engine
            .trigger_biometric_duress_with_rng([Some(bio_hw), None], &mut rng)
            .unwrap();
        assert!(matches!(
            duress_dir,
            HardwareDirective::RotateAliasToChaff { .. }
        ));
        assert!(!st_phase1.unlocked);
        assert!(st_phase1.duress_pending);

        assert!(matches!(
            engine.confirm_duress_shred_with_rng(None, &mut rng),
            Err(CoreError::InvalidInput("duress_op_id_required"))
        ));
        let bio_op_id = match &duress_dir {
            HardwareDirective::RotateAliasToChaff { op_id, .. } => op_id.as_deref(),
            HardwareDirective::None => unreachable!("expected RotateAliasToChaff"),
        };
        let st_decoy = engine
            .confirm_duress_shred_with_rng(bio_op_id, &mut rng)
            .unwrap();
        assert!(st_decoy.unlocked);
        assert!(!st_decoy.duress_pending);
        assert!(st_decoy.quick_drop_available);
        assert_eq!(st_decoy.item_count, 3); // The 3 plausible seeded decoy items!
        assert!(engine.list_items("Ledger", None).unwrap().is_empty());
        assert_eq!(engine.list_items("Wi-Fi", None).unwrap().len(), 1);

        // Verify Primary is PERMANENTLY GONE even with real passphrase + original hw0/hw1!
        engine.lock_and_zeroize();
        assert!(
            engine
                .unlock_with_passphrase_and_rng(
                    b" investigative-source-key-2026 ",
                    [Some(hw0), Some(hw1)],
                    &mut rng,
                )
                .is_err()
        );

        // Post-duress Quick-Drop continuity (Claude H1): seal a Quick-Drop while locked after duress
        // and verify it is swept seamlessly into Decoy on the next Decoy unlock!
        engine
            .quick_drop_locked(
                ItemKind::Note,
                "Post-Duress Grocery Reminder".to_owned(),
                "Quick-Drop".to_owned(),
                vec!["personal".to_owned()],
                "text/plain".to_owned(),
                b"Milk, bread, espresso beans",
            )
            .unwrap();

        // Meanwhile, our exported PQ .shvault dead-drop archive still verifies ML-DSA-65+Ed25519 and imports cleanly!
        let (_, decoy_dir) = engine
            .unlock_with_passphrase_and_rng(b"123456", [Some(hw0), Some(hw1)], &mut rng)
            .unwrap();
        let op_id = match decoy_dir {
            HardwareDirective::RotateAliasToChaff { op_id, .. } => op_id,
            HardwareDirective::None => unreachable!("expected RotateAliasToChaff"),
        };
        let post_qdrop_st = engine
            .confirm_duress_shred_with_rng(op_id.as_deref(), &mut rng)
            .unwrap();
        assert_eq!(post_qdrop_st.item_count, 4);
        assert_eq!(
            engine
                .list_items("Post-Duress Grocery", None)
                .unwrap()
                .len(),
            1
        );
        let imported = engine
            .import_pq_shvault(&shvault_bytes, Some(b"dead-drop-editor-secret"))
            .unwrap();
        assert_eq!(imported, 1);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn two_phase_silicon_first_duress_passphrase_verifies_unshredded_phase1_then_shredded_phase2() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_core_twophase_duress_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x72; 32]);
        let hw0 = [0x1A; 32];
        let hw1 = [0x2B; 32];

        let mut engine = StrongHoldEngine::new();
        let (init_st, init_dir) = engine.init_storage_with_rng(tmp.clone(), &mut rng).unwrap();
        assert!(!init_st.initialized);
        assert_eq!(init_dir, HardwareDirective::None);

        engine
            .provision_vault_with_rng(
                ProvisionRequest {
                    primary_passphrase: b"real-journalist-passphrase",
                    duress_passphrase: Some(b"654321"),
                    arm_biometric_duress_trap: false,
                    seed_sample_decoy_items: true,
                    hw_secrets: [hw0, hw1],
                    bio_duress_hw_secret: None,
                    kdf_params: Argon2Params::FAST_TEST_8MIB,
                },
                &mut rng,
            )
            .unwrap();

        let primary_item = engine
            .put_item(
                None,
                ItemKind::Note,
                "Sensitive Witness Statement".to_owned(),
                "Primary Only".to_owned(),
                vec!["witness".to_owned()],
                "text/markdown".to_owned(),
                b"Confidential primary testimony",
            )
            .unwrap();
        assert!(!primary_item.id.is_empty());

        let pre_duress_manifest = fs::read(tmp.join("store/manifest.bin")).unwrap();
        let pre_duress_blocks: BTreeSet<[u8; 16]> = list_block_ids(&tmp.join("store"))
            .unwrap()
            .into_iter()
            .collect();
        engine.lock_and_zeroize();

        // PHASE 1: Enter Duress PIN ("654321") -> stages a disguised 4096 B `<hex32>.blk` marker
        // encrypted under Decoy's hardware secret WITHOUT creating `duress.pending` and WITHOUT shredding flash yet!
        let (phase1_st, phase1_dir) = engine
            .unlock_with_passphrase_and_rng(b"654321", [Some(hw0), Some(hw1)], &mut rng)
            .unwrap();
        assert!(
            !phase1_st.unlocked,
            "UnlockedSession must not open before Phase 2"
        );
        assert!(
            phase1_st.duress_pending,
            "duress_pending must be true in Phase 1"
        );
        let phase1_op_id = match &phase1_dir {
            HardwareDirective::RotateAliasToChaff {
                alias_index: 0 | 1,
                op_id: Some(op),
            } => op.clone(),
            _ => unreachable!("expected RotateAliasToChaff with op_id"),
        };
        assert!(matches!(
            engine.list_items("", None),
            Err(CoreError::VaultLocked)
        ));

        // Zero plaintext-named `store/duress.pending` files may EVER be created!
        assert!(!tmp.join("store/duress.pending").exists());

        let phase1_blocks: BTreeSet<[u8; 16]> = list_block_ids(&tmp.join("store"))
            .unwrap()
            .into_iter()
            .collect();
        let marker_diff: Vec<[u8; 16]> = phase1_blocks
            .difference(&pre_duress_blocks)
            .copied()
            .collect();
        assert_eq!(marker_diff.len(), 1);
        let marker_blk_path = block_path(&tmp.join("store"), &marker_diff[0]);
        assert_eq!(
            fs::metadata(&marker_blk_path).map_or(0, |m| m.len()),
            2 * (PAGE_BYTES as u64)
        );

        // Verify durable manifest & pre-existing blocks were NOT mutated before silicon deletion completes
        assert_eq!(
            fs::read(tmp.join("store/manifest.bin")).unwrap(),
            pre_duress_manifest
        );
        assert!(pre_duress_blocks.is_subset(&phase1_blocks));

        // Wrong op_id must be rejected without losing pending duress state
        assert!(
            engine
                .confirm_duress_shred_with_rng(Some("00000000000000000000000000000000"), &mut rng)
                .is_err()
        );

        // PHASE 2: Native shell confirms silicon deletion and calls `confirm_duress_shred(Some(&op_id))`
        let phase2_st = engine
            .confirm_duress_shred_with_rng(Some(&phase1_op_id), &mut rng)
            .unwrap();
        assert!(phase2_st.unlocked);
        assert!(!phase2_st.duress_pending);
        assert!(
            phase2_st.quick_drop_available,
            "Quick-Drop must remain available post-duress under Decoy's ML-KEM-768 key!"
        );
        assert_eq!(phase2_st.item_count, 3);
        assert!(!marker_blk_path.exists());
        assert_ne!(
            fs::read(tmp.join("store/manifest.bin")).unwrap(),
            pre_duress_manifest
        );
        assert!(engine.list_items("Witness", None).unwrap().is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn simulated_mid_duress_power_loss_crash_recovery_finishes_fail_closed() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_core_duress_crash_recovery_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x94; 32]);
        let hw0 = [0x41; 32];
        let hw1 = [0x52; 32];
        let bio_hw = [0x63; 32];

        let pre_crash_manifest: Vec<u8>;
        let pre_crash_blocks: BTreeSet<[u8; 16]>;
        {
            let mut engine1 = StrongHoldEngine::new();
            engine1
                .init_storage_with_hw_and_rng(tmp.clone(), [Some(hw0), Some(hw1)], &mut rng)
                .unwrap();
            engine1
                .provision_vault_with_rng(
                    ProvisionRequest {
                        primary_passphrase: b"top-secret-primary-pass",
                        duress_passphrase: Some(b"000000"),
                        arm_biometric_duress_trap: true,
                        seed_sample_decoy_items: true,
                        hw_secrets: [hw0, hw1],
                        bio_duress_hw_secret: Some(bio_hw),
                        kdf_params: Argon2Params::FAST_TEST_8MIB,
                    },
                    &mut rng,
                )
                .unwrap();
            engine1
                .put_item(
                    None,
                    ItemKind::Note,
                    "Primary Asset".to_owned(),
                    "Must Not Survive Interrupted Duress".to_owned(),
                    vec![],
                    "text/plain".to_owned(),
                    b"Primary secret data before power loss",
                )
                .unwrap();
            engine1.lock_and_zeroize();

            // Trigger Phase 1 duress with hardware secrets, then simulate sudden power loss before Phase 2!
            let (st1, dir1) = engine1
                .trigger_biometric_duress_with_hw_and_rng(bio_hw, [Some(hw0), Some(hw1)], &mut rng)
                .unwrap();
            assert!(st1.duress_pending && !st1.unlocked);
            assert!(matches!(dir1, HardwareDirective::RotateAliasToChaff { .. }));
            pre_crash_manifest = fs::read(tmp.join("store/manifest.bin")).unwrap();
            pre_crash_blocks = list_block_ids(&tmp.join("store"))
                .unwrap()
                .into_iter()
                .collect();
        }

        // Zero `store/duress.pending` file exists!
        assert!(!tmp.join("store/duress.pending").exists());

        // Offline / BFU observer lacking Decoy's hardware secret CANNOT distinguish the 4096 B marker .blk!
        let mut offline_probe = StrongHoldEngine::new();
        let (_, offline_dir) = offline_probe
            .init_storage_with_hw_and_rng(
                tmp.clone(),
                [Some([0xFE; 32]), Some([0xFD; 32])],
                &mut rng,
            )
            .unwrap();
        assert_eq!(offline_dir, HardwareDirective::None);

        // Cold boot Engine 2 with genuine enclave secrets -> `init_storage_with_hw` detects the
        // 4096 B marker .blk, surfaces `RotateAliasToChaff { alias_index, op_id }`, AND strictly
        // preserves silicon-first ordering (DOES NOT shred manifest.bin or .blk files before confirm_duress_shred)!
        let mut engine2 = StrongHoldEngine::new();
        let (rec_st, rec_dir) = engine2
            .init_storage_with_hw_and_rng(tmp.clone(), [Some(hw0), Some(hw1)], &mut rng)
            .unwrap();
        assert!(!rec_st.unlocked);
        assert!(rec_st.duress_pending);
        assert!(!rec_st.quick_drop_available);
        assert_eq!(
            fs::read(tmp.join("store/manifest.bin")).unwrap(),
            pre_crash_manifest,
            "cold-boot init_storage must NOT shred manifest.bin before silicon key deletion is confirmed!"
        );
        assert_eq!(
            list_block_ids(&tmp.join("store"))
                .unwrap()
                .into_iter()
                .collect::<BTreeSet<_>>(),
            pre_crash_blocks,
            "cold-boot init_storage must NOT shred complement .blk files before silicon key deletion is confirmed!"
        );
        let (rotated_idx, rec_op_id) = match rec_dir {
            HardwareDirective::RotateAliasToChaff {
                alias_index,
                op_id: Some(op),
            } => (alias_index, op),
            _ => unreachable!("expected RotateAliasToChaff with op_id on crash recovery"),
        };
        assert!(rotated_idx <= 1);

        // Even BEFORE `confirm_duress_shred` is called, Primary unlock and Quick-Drop MUST be rejected!
        assert!(
            engine2
                .unlock_with_passphrase_and_rng(
                    b"top-secret-primary-pass",
                    [Some(hw0), Some(hw1)],
                    &mut rng
                )
                .is_err()
        );
        assert!(
            engine2
                .quick_drop_locked(
                    ItemKind::Note,
                    "Blocked".to_owned(),
                    String::new(),
                    vec![],
                    "text/plain".to_owned(),
                    b"blocked",
                )
                .is_err()
        );

        // Mobile shell finishes rotating `rotated_idx` in silicon and calls `confirm_duress_shred(Some(&rec_op_id))`
        let post_confirm = engine2
            .confirm_duress_shred_with_rng(Some(&rec_op_id), &mut rng)
            .unwrap();
        assert!(!post_confirm.unlocked);
        assert!(!post_confirm.duress_pending);
        assert!(post_confirm.quick_drop_available);
        assert_ne!(
            fs::read(tmp.join("store/manifest.bin")).unwrap(),
            pre_crash_manifest
        );

        // Primary unlock STILL fails permanently after Phase 2 shred!
        assert!(
            engine2
                .unlock_with_passphrase_and_rng(
                    b"top-secret-primary-pass",
                    [Some(hw0), Some(hw1)],
                    &mut rng
                )
                .is_err()
        );

        // Simulate rotated silicon key (`rotated_idx` replaced with chaff `0xEE`), verify Decoy still works!
        let mut post_hw = [Some(hw0), Some(hw1)];
        post_hw[usize::from(rotated_idx)] = Some([0xEE; 32]);
        let (decoy_p1, decoy_dir2) = engine2
            .unlock_with_passphrase_and_rng(b"000000", post_hw, &mut rng)
            .unwrap();
        assert!(decoy_p1.duress_pending);
        let op2 = match decoy_dir2 {
            HardwareDirective::RotateAliasToChaff { op_id, .. } => op_id,
            HardwareDirective::None => None,
        };
        let decoy_p2 = engine2
            .confirm_duress_shred_with_rng(op2.as_deref(), &mut rng)
            .unwrap();
        assert!(decoy_p2.unlocked);
        assert_eq!(decoy_p2.item_count, 3);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn unlocked_9mib_irregular_stream_put_blake3_verify_chunk_reads_and_midstream_zeroize() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_core_stream_9mib_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x63; 32]);
        let hw0 = [0x11; 32];
        let hw1 = [0x22; 32];

        let mut engine = StrongHoldEngine::new();
        engine.init_storage_with_rng(tmp.clone(), &mut rng).unwrap();
        engine
            .provision_vault_with_rng(
                ProvisionRequest {
                    primary_passphrase: b"stream-test-passphrase",
                    duress_passphrase: None,
                    arm_biometric_duress_trap: false,
                    seed_sample_decoy_items: false,
                    hw_secrets: [hw0, hw1],
                    bio_duress_hw_secret: None,
                    kdf_params: Argon2Params::FAST_TEST_8MIB,
                },
                &mut rng,
            )
            .unwrap();

        // Build 9 MiB payload streamed via 6 x 1.5 MiB irregular writes -> 2 x 4 MiB + 1 x 1 MiB .blk files
        let total_len = 9 * 1024 * 1024;
        let write_slice_len = 1536 * 1024; // 1.5 MiB
        let mut full_payload = vec![0u8; total_len];
        for (i, b) in full_payload.iter_mut().enumerate() {
            *b = ((i * 31 + 17) % 251) as u8;
        }
        let expected_blake3 = hex_encode_32(blake3::hash(&full_payload).as_bytes());

        let sid = engine
            .stream_put_begin(
                None,
                ItemKind::Document,
                "BodycamEvidence.mp4".to_owned(),
                "9 MiB Streamed".to_owned(),
                vec!["evidence".to_owned()],
                "video/mp4".to_owned(),
            )
            .unwrap();

        let mut written_so_far = 0usize;
        for slice in full_payload.chunks(write_slice_len) {
            written_so_far += slice.len();
            let ack = engine.stream_write_chunk(&sid, slice).unwrap();
            assert_eq!(ack, written_so_far as u64);
        }

        let summary = engine.stream_finish(&sid).unwrap().unwrap();
        assert_eq!(summary.size_bytes, total_len as u64);

        let (meta_sum, chunk_count, preview) = engine.get_item_meta(&summary.id).unwrap();
        assert_eq!(meta_sum.id, summary.id);
        assert_eq!(chunk_count, 3); // 4 MiB + 4 MiB + 1 MiB
        assert_eq!(preview.len(), 32_768);
        assert_eq!(preview.as_slice(), &full_payload[..32_768]);

        // Out-of-lock streaming BLAKE3 verification matches blake3::hash(&full_payload)
        let plan = engine.prepare_item_verification(&summary.id).unwrap();
        assert_eq!(plan.chunk_count(), 3);
        let verified_hex = verify_prepared_item_blake3(&plan, || false).unwrap();
        assert_eq!(verified_hex, expected_blake3);

        // Verify mid-verification abort callback immediately returns zeroized_during_verify
        assert!(matches!(
            verify_prepared_item_blake3(&plan, || true),
            Err(CoreError::InvalidInput("zeroized_during_verify"))
        ));

        // Reassemble from chunked reads and verify byte-exact equality
        let mut reassembled = Vec::with_capacity(total_len);
        for idx in 0..chunk_count {
            let chunk = engine.read_item_chunk(&summary.id, idx).unwrap();
            reassembled.extend_from_slice(&chunk);
        }
        assert_eq!(reassembled, full_payload);
        assert!(matches!(
            engine.read_item_chunk(&summary.id, chunk_count),
            Err(CoreError::Store(StoreError::ChunkOutOfRange))
        ));

        // Mid-stream lock_and_zeroize() MUST shred and unlink all uncommitted .blk segments!
        let blocks_before_partial: BTreeSet<[u8; 16]> = list_block_ids(&tmp.join("store"))
            .unwrap()
            .into_iter()
            .collect();
        let partial_sid = engine
            .stream_put_begin(
                None,
                ItemKind::Document,
                "InterruptedUpload.bin".to_owned(),
                String::new(),
                vec![],
                "application/octet-stream".to_owned(),
            )
            .unwrap();
        // Write 5 MiB -> flushes one 4 MiB .blk segment on disk and holds 1 MiB in pending_buf
        engine
            .stream_write_chunk(&partial_sid, &full_payload[..3 * 1024 * 1024])
            .unwrap();
        engine
            .stream_write_chunk(&partial_sid, &full_payload[..2 * 1024 * 1024])
            .unwrap();
        let blocks_mid_stream: BTreeSet<[u8; 16]> = list_block_ids(&tmp.join("store"))
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(blocks_mid_stream.len(), blocks_before_partial.len() + 1);

        // Trigger emergency lock_and_zeroize() -> partial .blk is immediately shredded & unlinked!
        engine.lock_and_zeroize();
        let blocks_after_zeroize: BTreeSet<[u8; 16]> = list_block_ids(&tmp.join("store"))
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(blocks_after_zeroize, blocks_before_partial);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn locked_quick_drop_v2_9mib_o1_primary_sweep_and_biometric_duress_shred() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_core_qdrop_v2_9mib_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x74; 32]);
        let hw0 = [0x31; 32];
        let hw1 = [0x42; 32];
        let bio_hw = [0x53; 32];

        let mut engine = StrongHoldEngine::new();
        engine.init_storage_with_rng(tmp.clone(), &mut rng).unwrap();
        engine
            .provision_vault_with_rng(
                ProvisionRequest {
                    primary_passphrase: b"qdrop-v2-primary-secret",
                    duress_passphrase: Some(b"999999"),
                    arm_biometric_duress_trap: true,
                    seed_sample_decoy_items: true,
                    hw_secrets: [hw0, hw1],
                    bio_duress_hw_secret: Some(bio_hw),
                    kdf_params: Argon2Params::FAST_TEST_8MIB,
                },
                &mut rng,
            )
            .unwrap();
        engine.lock_and_zeroize();

        let store_dir = tmp.join("store");
        let blocks_before_drop: BTreeSet<[u8; 16]> =
            list_block_ids(&store_dir).unwrap().into_iter().collect();

        // Stream a 9 MiB file while LOCKED via Quick-Drop v2!
        let payload_9m = vec![0x9C; 9 * 1024 * 1024];
        let expected_hash = hex_encode_32(blake3::hash(&payload_9m).as_bytes());
        let qsid = engine
            .quick_drop_stream_begin(
                ItemKind::Document,
                "CheckpointRecording.mkv".to_owned(),
                "Locked PQ Stream".to_owned(),
                vec!["quick-drop".to_owned()],
                "video/x-matroska".to_owned(),
            )
            .unwrap();
        for part in payload_9m.chunks(2 * 1024 * 1024) {
            engine.stream_write_chunk(&qsid, part).unwrap();
        }
        assert!(engine.stream_finish(&qsid).unwrap().is_none());

        // 3 payload blocks (4 MiB + 4 MiB + 1 MiB) + 1 Quick-Drop v2 header block = 4 new .blk files
        let blocks_after_drop: BTreeSet<[u8; 16]> =
            list_block_ids(&store_dir).unwrap().into_iter().collect();
        let added_blocks: BTreeSet<[u8; 16]> = blocks_after_drop
            .difference(&blocks_before_drop)
            .copied()
            .collect();
        assert_eq!(added_blocks.len(), 4);

        // Unlock Primary -> O(1) metadata sweep adopts the 3 payload block IDs in place WITHOUT
        // re-encrypting payload blocks, and shreds ONLY the 1 Quick-Drop v2 header block!
        let (st, _) = engine
            .unlock_with_passphrase_and_rng(
                b"qdrop-v2-primary-secret",
                [Some(hw0), Some(hw1)],
                &mut rng,
            )
            .unwrap();
        assert_eq!(st.item_count, 1);

        let blocks_after_sweep: BTreeSet<[u8; 16]> =
            list_block_ids(&store_dir).unwrap().into_iter().collect();
        let surviving_drop_blocks: BTreeSet<[u8; 16]> = blocks_after_sweep
            .difference(&blocks_before_drop)
            .copied()
            .collect();
        assert_eq!(
            surviving_drop_blocks.len(),
            3,
            "exact 3 payload blocks adopted in O(1) without re-encryption, header shredded"
        );
        assert!(surviving_drop_blocks.is_subset(&added_blocks));

        let items = engine.list_items("CheckpointRecording", None).unwrap();
        assert_eq!(items.len(), 1);
        let plan = engine.prepare_item_verification(&items[0].id).unwrap();
        assert_eq!(
            verify_prepared_item_blake3(&plan, || false).unwrap(),
            expected_hash
        );

        // Lock again, drop a SECOND 9 MiB Quick-Drop v2 file, then trigger Biometric Duress
        // and verify 100% of unswept Quick-Drop v2 payload + header blocks AND Primary blocks are shredded!
        engine.lock_and_zeroize();
        let qsid2 = engine
            .quick_drop_stream_begin(
                ItemKind::Document,
                "UnsweptDrop.bin".to_owned(),
                String::new(),
                vec![],
                "application/octet-stream".to_owned(),
            )
            .unwrap();
        for part in payload_9m.chunks(3 * 1024 * 1024) {
            engine.stream_write_chunk(&qsid2, part).unwrap();
        }
        engine.stream_finish(&qsid2).unwrap();

        let (p1, dir) = engine
            .trigger_biometric_duress_with_hw_and_rng(bio_hw, [Some(hw0), Some(hw1)], &mut rng)
            .unwrap();
        assert!(p1.duress_pending);
        let op_id = match dir {
            HardwareDirective::RotateAliasToChaff { op_id, .. } => op_id,
            HardwareDirective::None => unreachable!("expected RotateAliasToChaff"),
        };
        let p2 = engine
            .confirm_duress_shred_with_rng(op_id.as_deref(), &mut rng)
            .unwrap();
        assert!(p2.unlocked);
        assert_eq!(p2.item_count, 3); // Only Decoy items remain!

        // Confirm zero multi-megabyte .blk files remain in store/ after Duress!
        for blk_id in list_block_ids(&store_dir).unwrap() {
            let len = fs::metadata(block_path(&store_dir, &blk_id)).unwrap().len();
            assert!(
                len <= 65_536,
                "surviving block exceeded 64 KiB after biometric duress: {len}"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn photo_stream_strips_exif_and_enforces_64mib_cap_while_concurrent_limit_holds() {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_core_photo_stream_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0x85; 32]);
        let hw0 = [0x61; 32];
        let hw1 = [0x72; 32];

        let mut engine = StrongHoldEngine::new();
        engine.init_storage_with_rng(tmp.clone(), &mut rng).unwrap();
        engine
            .provision_vault_with_rng(
                ProvisionRequest {
                    primary_passphrase: b"photo-stream-pass",
                    duress_passphrase: None,
                    arm_biometric_duress_trap: false,
                    seed_sample_decoy_items: false,
                    hw_secrets: [hw0, hw1],
                    bio_duress_hw_secret: None,
                    kdf_params: Argon2Params::FAST_TEST_8MIB,
                },
                &mut rng,
            )
            .unwrap();

        // Stream a JPEG with APP1 EXIF GPS segment across two chunks -> verify EXIF stripped!
        let fake_jpeg_with_exif = vec![
            0xFF, 0xD8, // SOI
            0xFF, 0xE1, 0x00, 0x10, // APP1 EXIF segment
            b'E', b'x', b'i', b'f', 0, 0, b'G', b'P', b'S', b'9', b'9', b'N', b'1', b'2', 0xFF,
            0xDB, 0x00, 0x04, 0x01, 0x02, // DQT
            0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00, 0x77, 0x66, // SOS
            0xFF, 0xD9, // EOI
        ];
        let psid = engine
            .stream_put_begin(
                None,
                ItemKind::Photo,
                "StreamedSource.jpg".to_owned(),
                "Camera".to_owned(),
                vec![],
                "image/jpeg".to_owned(),
            )
            .unwrap();
        engine
            .stream_write_chunk(&psid, &fake_jpeg_with_exif[..12])
            .unwrap();
        engine
            .stream_write_chunk(&psid, &fake_jpeg_with_exif[12..])
            .unwrap();
        let photo_sum = engine.stream_finish(&psid).unwrap().unwrap();
        assert!(photo_sum.size_bytes < fake_jpeg_with_exif.len() as u64);

        let chunk0 = engine.read_item_chunk(&photo_sum.id, 0).unwrap();
        assert!(!chunk0.windows(4).any(|w| w == b"Exif" || w == b"GPS9"));
        assert!(chunk0.starts_with(&[0xFF, 0xD8, 0xFF, 0xDB]));

        // Reject > 64 MiB Photo stream while allowing > 64 MiB Document stream!
        let big_photo_sid = engine
            .stream_put_begin(
                None,
                ItemKind::Photo,
                "OversizedPhoto.jpg".to_owned(),
                String::new(),
                vec![],
                "image/jpeg".to_owned(),
            )
            .unwrap();
        let buf_4m = vec![0xAA; STREAM_CHUNK_PLAIN_MAX];
        for _ in 0..16 {
            engine.stream_write_chunk(&big_photo_sid, &buf_4m).unwrap(); // 64 MiB exact
        }
        assert!(matches!(
            engine.stream_write_chunk(&big_photo_sid, &[0xBB]),
            Err(CoreError::InvalidInput(
                "photo_exceeds_64mib_exif_limit_import_as_document"
            ))
        ));

        // Document stream beyond 64 MiB (e.g., 64 MiB + 1 KiB) succeeds cleanly via constant-RAM streaming!
        let doc_sid = engine
            .stream_put_begin(
                None,
                ItemKind::Document,
                "LargeArchive65M.tar".to_owned(),
                String::new(),
                vec![],
                "application/x-tar".to_owned(),
            )
            .unwrap();
        for _ in 0..16 {
            engine.stream_write_chunk(&doc_sid, &buf_4m).unwrap();
        }
        engine.stream_write_chunk(&doc_sid, &[0xCC; 1024]).unwrap();
        let big_doc_sum = engine.stream_finish(&doc_sid).unwrap().unwrap();
        assert_eq!(big_doc_sum.size_bytes, (64 * 1024 * 1024) + 1024);
        assert!(matches!(
            engine.get_item_payload(&big_doc_sum.id),
            Err(CoreError::Store(StoreError::RequiresStreamingAccess))
        ));

        // Large (> 64 MiB) items must be rejected cleanly by export_pq_shvault before reading payloads!
        assert!(matches!(
            engine.export_pq_shvault(Some(&big_doc_sum.id), None, Some(b"pw")),
            Err(CoreError::InvalidInput(
                "item_exceeds_64mib_shvault_ram_limit_use_stream_export"
            ))
        ));
        assert!(matches!(
            engine.export_pq_shvault(None, None, Some(b"pw")),
            Err(CoreError::InvalidInput(
                "item_exceeds_64mib_shvault_ram_limit_use_stream_export"
            ))
        ));

        // Enforce max 4 concurrent streams
        let mut sids = Vec::new();
        for i in 0..4 {
            sids.push(
                engine
                    .stream_put_begin(
                        None,
                        ItemKind::Note,
                        format!("Stream {i}"),
                        String::new(),
                        vec![],
                        "text/plain".to_owned(),
                    )
                    .unwrap(),
            );
        }
        assert!(matches!(
            engine.stream_put_begin(
                None,
                ItemKind::Note,
                "Stream 5".to_owned(),
                String::new(),
                vec![],
                "text/plain".to_owned()
            ),
            Err(CoreError::InvalidInput("too_many_active_streams"))
        ));
        for s in sids {
            engine.stream_abort(&s).unwrap();
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn forged_quick_drop_v2_cannot_adopt_foreign_blocks_and_duress_fails_closed_without_decoy_index()
     {
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_core_forged_qdrop_and_failclosed_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut rng = DeterministicCsprng::from_seed([0xB9; 32]);
        let hw0 = [0x13; 32];
        let hw1 = [0x24; 32];
        let bio_hw = [0x35; 32];

        let mut engine = StrongHoldEngine::new();
        engine
            .init_storage_with_hw_and_rng(tmp.clone(), [Some(hw0), Some(hw1)], &mut rng)
            .unwrap();
        engine
            .provision_vault_with_rng(
                ProvisionRequest {
                    primary_passphrase: b"primary-forged-qdrop-guard",
                    duress_passphrase: Some(b"777777"),
                    arm_biometric_duress_trap: true,
                    seed_sample_decoy_items: true,
                    hw_secrets: [hw0, hw1],
                    bio_duress_hw_secret: Some(bio_hw),
                    kdf_params: Argon2Params::FAST_TEST_8MIB,
                },
                &mut rng,
            )
            .unwrap();

        let store_dir = tmp.join("store");
        let primary_idx = engine.session.as_ref().unwrap().index_block_id;
        let vid = engine.session.as_ref().unwrap().vault_id;
        let qdrop_pk =
            ManifestHeader::from_bytes(&fs::read(store_dir.join("manifest.bin")).unwrap())
                .unwrap()
                .quick_drop_public_key()
                .unwrap();

        // Identify non-Primary blocks (Decoy index, Decoy items, and 4096 B chaff blocks)
        let non_primary_blocks: Vec<[u8; 16]> = list_block_ids(&store_dir)
            .unwrap()
            .into_iter()
            .filter(|id| *id != primary_idx)
            .collect();
        assert!(!non_primary_blocks.is_empty());

        engine.lock_and_zeroize();

        // Forge QuickDropChunkedV2 headers referencing every non-Primary block (Decoy index/items/chaff)
        // under an attacker-chosen raw_dek, plus a real chunk with a lying size_bytes!
        for &foreign_blk in &non_primary_blocks {
            let foreign_len = fs::metadata(block_path(&store_dir, &foreign_blk))
                .unwrap()
                .len();
            let forged_hdr = QuickDropChunkedV2 {
                version: 2,
                kind: ItemKind::Document,
                title: "ForgedAdoptDecoy.bin".to_owned(),
                subtitle: String::new(),
                tags: vec![],
                mime_type: "application/octet-stream".to_owned(),
                created_at_unix: 1_700_500_000,
                size_bytes: foreign_len.saturating_sub(42).min(4000),
                raw_dek: [0x99; 32],
                chunk_blocks: vec![foreign_blk],
                search_body: String::new(),
            };
            let _ = seal_quick_drop_chunked_v2(&store_dir, &vid, &qdrop_pk, &forged_hdr, &mut rng)
                .unwrap();
        }

        // Also forge a QuickDropChunkedV2 with a genuine chunk encrypted under attacker_dek,
        // but claiming wrong `size_bytes` (tail length mismatch)!
        let attacker_dek = Key32::from_bytes([0x5E; 32]);
        let real_att_blk = VaultCatalog::write_encrypted_stream_block(
            &store_dir,
            &vid,
            &attacker_dek,
            &[0x41; 5000], // 2 pages (4054 + 946)
            &mut rng,
        )
        .unwrap();
        let bad_len_hdr = QuickDropChunkedV2 {
            version: 2,
            kind: ItemKind::Document,
            title: "WrongTailLen.bin".to_owned(),
            subtitle: String::new(),
            tags: vec![],
            mime_type: "application/octet-stream".to_owned(),
            created_at_unix: 1_700_500_001,
            size_bytes: 4999, // Lies by 1 byte!
            raw_dek: [0x5E; 32],
            chunk_blocks: vec![real_att_blk],
            search_body: String::new(),
        };
        let _ = seal_quick_drop_chunked_v2(&store_dir, &vid, &qdrop_pk, &bad_len_hdr, &mut rng)
            .unwrap();

        // Unlock Primary -> ALL forged QuickDropChunkedV2 headers MUST be rejected (0 items adopted!),
        // and all Decoy/foreign blocks remain intact!
        let (st_prim, _) = engine
            .unlock_with_passphrase_and_rng(
                b"primary-forged-qdrop-guard",
                [Some(hw0), Some(hw1)],
                &mut rng,
            )
            .unwrap();
        assert_eq!(
            st_prim.item_count, 0,
            "forged QuickDropChunkedV2 headers must never adopt foreign or length-mismatched blocks"
        );
        for &foreign_blk in &non_primary_blocks {
            assert!(
                block_path(&store_dir, &foreign_blk).is_file(),
                "Decoy / chaff block must remain untouched"
            );
        }

        // Verify monotonic session_id increments on re-unlock
        let sid_1 = engine.current_session_id().unwrap();
        engine.lock_and_zeroize();
        let _ = engine
            .unlock_with_passphrase_and_rng(
                b"primary-forged-qdrop-guard",
                [Some(hw0), Some(hw1)],
                &mut rng,
            )
            .unwrap();
        let sid_2 = engine.current_session_id().unwrap();
        assert!(sid_2 > sid_1);
        engine.lock_and_zeroize();

        // Now delete ALL non-Primary blocks (including Decoy's index block!) to simulate corrupted/deleted
        // Decoy index block on flash, and verify Biometric Duress STILL FAILS CLOSED (never aborts!),
        // shredding Primary and opening a fresh empty Decoy catalog!
        for &foreign_blk in &non_primary_blocks {
            let _ = fs::remove_file(block_path(&store_dir, &foreign_blk));
        }

        let (d_p1, d_dir) = engine
            .trigger_biometric_duress_with_hw_and_rng(bio_hw, [Some(hw0), Some(hw1)], &mut rng)
            .unwrap();
        assert!(d_p1.duress_pending);
        let d_op = match d_dir {
            HardwareDirective::RotateAliasToChaff { op_id, .. } => op_id,
            HardwareDirective::None => unreachable!("expected RotateAliasToChaff"),
        };
        let d_p2 = engine
            .confirm_duress_shred_with_rng(d_op.as_deref(), &mut rng)
            .unwrap();
        assert!(d_p2.unlocked);
        assert_eq!(d_p2.item_count, 0);
        assert!(d_p2.quick_drop_available);

        // Primary is permanently destroyed!
        engine.lock_and_zeroize();
        assert!(
            engine
                .unlock_with_passphrase_and_rng(
                    b"primary-forged-qdrop-guard",
                    [Some(hw0), Some(hw1)],
                    &mut rng,
                )
                .is_err()
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
