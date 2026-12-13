//! Safe `KeyArenaProvider` trait and `ArenaProtectedKey32` XOR-share key wrapper (`#![forbid(unsafe_code)]`).
//!
//! Splits active `32 B` symmetric session keys (`VMK`, pending duress keys, and active upload stream
//! `DEK`s) into a `32 B` CSPRNG heap `mask` XORed with a `32 B` slot share (`share = secret ^ mask`)
//! stored in an OS-protected `KeyArena` (`mlock` + `MADV_DONTDUMP` + async-signal-safe fatal-signal
//! wipe in `stronghold-ffi`, with a `100%` safe `[AtomicU8]` fallback for standalone `stronghold-core`
//! unit tests). A swapped heap page alone reveals `0` bits of any protected key without its `KeyArena` share.

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering, compiler_fence};
use std::sync::OnceLock;

use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use stronghold_crypto::{Csprng as _, Key32, OsCsprng};

use crate::CoreError;

/// Total byte capacity of the fixed key-share arena (`16 KiB`, page-aligned on `4 KiB` and `16 KiB` kernels).
pub const KEY_ARENA_BYTES: usize = 16_384;
/// Byte width of each symmetric key share slot (`256 bits` = `32 B`).
pub const KEY_ARENA_SLOT_BYTES: usize = 32;
/// Number of `32 B` slots inside a `16 KiB` `KeyArena` (`512` slots).
pub const KEY_ARENA_SLOTS: usize = KEY_ARENA_BYTES / KEY_ARENA_SLOT_BYTES;
const BITMAP_WORDS: usize = KEY_ARENA_SLOTS / 64;

const _: () = assert!(KEY_ARENA_SLOTS * KEY_ARENA_SLOT_BYTES == KEY_ARENA_BYTES);
const _: () = assert!(BITMAP_WORDS * 64 == KEY_ARENA_SLOTS);

/// Safe interface to a fixed-slot `32 B` key-share arena (`100%` `#![forbid(unsafe_code)]` in `stronghold-core`).
pub trait KeyArenaProvider: Send + Sync {
    /// Reserves an unused `32 B` slot index (`0..512`), or `None` if all slots are active.
    fn allocate_slot(&self) -> Option<usize>;
    /// Atomically writes `share` into `slot_id`.
    fn write_slot(&self, slot_id: usize, share: &[u8; KEY_ARENA_SLOT_BYTES]);
    /// Generation-tagged variant of [`Self::write_slot`] (defaulting to [`Self::write_slot`]).
    fn write_slot_for_generation(
        &self,
        slot_id: usize,
        share: &[u8; KEY_ARENA_SLOT_BYTES],
        _generation: u64,
    ) {
        self.write_slot(slot_id, share);
    }
    /// Atomically reads the current `32 B` share stored in `slot_id`.
    fn read_slot(&self, slot_id: usize) -> [u8; KEY_ARENA_SLOT_BYTES];
    /// Atomically zeroes `slot_id` and releases it for subsequent reuse.
    fn zeroize_and_free_slot(&self, slot_id: usize);
    /// Generation-tagged variant of [`Self::zeroize_and_free_slot`] (defaulting to [`Self::zeroize_and_free_slot`]).
    fn zeroize_and_free_slot_for_generation(&self, slot_id: usize, _generation: u64) {
        self.zeroize_and_free_slot(slot_id);
    }
    /// Atomically zeroes all `16,384` bytes across every slot (`zeroize_global_engine` / fatal signal).
    fn wipe_all_slots(&self);
}

/// Safe in-memory `[AtomicU8; 16384]` fallback arena used when `stronghold-core` runs standalone tests
/// without `stronghold-ffi`'s `mmap`/`mlock` provider registered (or when `mmap` falls back).
pub struct AtomicFallbackKeyArena {
    bytes: [AtomicU8; KEY_ARENA_BYTES],
    bitmap: [AtomicU64; BITMAP_WORDS],
    slot_generation: [AtomicU64; KEY_ARENA_SLOTS],
}

impl AtomicFallbackKeyArena {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [const { AtomicU8::new(0) }; KEY_ARENA_BYTES],
            bitmap: [const { AtomicU64::new(0) }; BITMAP_WORDS],
            slot_generation: [const { AtomicU64::new(u64::MAX) }; KEY_ARENA_SLOTS],
        }
    }

    fn wipe_signal_safe(&self) {
        for gen_cell in &self.slot_generation {
            gen_cell.store(u64::MAX, Ordering::SeqCst);
        }
        for cell in &self.bytes {
            cell.store(0, Ordering::SeqCst);
        }
        for word in &self.bitmap {
            word.store(0, Ordering::SeqCst);
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Default for AtomicFallbackKeyArena {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyArenaProvider for AtomicFallbackKeyArena {
    fn allocate_slot(&self) -> Option<usize> {
        for (word_idx, word) in self.bitmap.iter().enumerate() {
            let mut cur = word.load(Ordering::Acquire);
            while cur != u64::MAX {
                let bit = (!cur).trailing_zeros() as usize;
                let mask = 1u64 << bit;
                match word.compare_exchange_weak(
                    cur,
                    cur | mask,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return Some(word_idx * 64 + bit),
                    Err(actual) => cur = actual,
                }
            }
        }
        None
    }

    fn write_slot(&self, slot_id: usize, share: &[u8; KEY_ARENA_SLOT_BYTES]) {
        if slot_id >= KEY_ARENA_SLOTS {
            return;
        }
        let start = slot_id * KEY_ARENA_SLOT_BYTES;
        for (cell, &b) in self.bytes[start..start + KEY_ARENA_SLOT_BYTES]
            .iter()
            .zip(share.iter())
        {
            cell.store(b, Ordering::SeqCst);
        }
    }

    fn write_slot_for_generation(
        &self,
        slot_id: usize,
        share: &[u8; KEY_ARENA_SLOT_BYTES],
        generation: u64,
    ) {
        if slot_id >= KEY_ARENA_SLOTS {
            return;
        }
        if WIPES_IN_PROGRESS.load(Ordering::SeqCst) != 0
            || WIPE_GENERATION.load(Ordering::SeqCst) != generation
        {
            return;
        }
        self.slot_generation[slot_id].store(generation, Ordering::SeqCst);
        self.write_slot(slot_id, share);
    }

    fn read_slot(&self, slot_id: usize) -> [u8; KEY_ARENA_SLOT_BYTES] {
        let mut out = [0u8; KEY_ARENA_SLOT_BYTES];
        if slot_id >= KEY_ARENA_SLOTS {
            return out;
        }
        let start = slot_id * KEY_ARENA_SLOT_BYTES;
        for (dst, cell) in out
            .iter_mut()
            .zip(self.bytes[start..start + KEY_ARENA_SLOT_BYTES].iter())
        {
            *dst = cell.load(Ordering::SeqCst);
        }
        out
    }

    fn zeroize_and_free_slot(&self, slot_id: usize) {
        if slot_id >= KEY_ARENA_SLOTS {
            return;
        }
        self.slot_generation[slot_id].store(u64::MAX, Ordering::SeqCst);
        let start = slot_id * KEY_ARENA_SLOT_BYTES;
        for cell in &self.bytes[start..start + KEY_ARENA_SLOT_BYTES] {
            cell.store(0, Ordering::SeqCst);
        }
        compiler_fence(Ordering::SeqCst);
        let word_idx = slot_id / 64;
        let bit = slot_id % 64;
        self.bitmap[word_idx].fetch_and(!(1u64 << bit), Ordering::SeqCst);
    }

    fn zeroize_and_free_slot_for_generation(&self, slot_id: usize, generation: u64) {
        if slot_id >= KEY_ARENA_SLOTS {
            return;
        }
        if self.slot_generation[slot_id]
            .compare_exchange(generation, u64::MAX, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let start = slot_id * KEY_ARENA_SLOT_BYTES;
        for cell in &self.bytes[start..start + KEY_ARENA_SLOT_BYTES] {
            cell.store(0, Ordering::SeqCst);
        }
        compiler_fence(Ordering::SeqCst);
        let word_idx = slot_id / 64;
        let bit = slot_id % 64;
        self.bitmap[word_idx].fetch_and(!(1u64 << bit), Ordering::SeqCst);
    }

    fn wipe_all_slots(&self) {
        self.wipe_signal_safe();
    }
}

static FALLBACK_KEY_ARENA: AtomicFallbackKeyArena = AtomicFallbackKeyArena::new();
static REGISTERED_KEY_ARENA: OnceLock<&'static dyn KeyArenaProvider> = OnceLock::new();
static WIPE_GENERATION: AtomicU64 = AtomicU64::new(0);
static WIPES_IN_PROGRESS: AtomicU64 = AtomicU64::new(0);

/// Enters a `KeyArena` wipe critical section (`Ordering::SeqCst` only; async-signal-safe).
pub fn begin_key_arena_wipe() {
    WIPES_IN_PROGRESS.fetch_add(1, Ordering::SeqCst);
    WIPE_GENERATION.fetch_add(1, Ordering::SeqCst);
}

/// Exits a `KeyArena` wipe critical section (`Ordering::SeqCst` only; async-signal-safe).
pub fn end_key_arena_wipe() {
    WIPE_GENERATION.fetch_add(1, Ordering::SeqCst);
    WIPES_IN_PROGRESS.fetch_sub(1, Ordering::SeqCst);
}

/// Zeroes all `AtomicU8` bytes and bitmap words of `FALLBACK_KEY_ARENA` using lock-free
/// `Ordering::SeqCst` atomics only (`0` `OnceLock` or mutex calls; async-signal-safe).
pub fn wipe_fallback_key_arena_signal_safe() {
    FALLBACK_KEY_ARENA.wipe_signal_safe();
}

/// Registers the process-wide OS-backed [`KeyArenaProvider`] (e.g., `stronghold-ffi`'s `mlock` +
/// `MADV_DONTDUMP` `mmap` arena). Idempotent if called more than once.
pub fn register_key_arena_provider(provider: &'static dyn KeyArenaProvider) {
    let _ = REGISTERED_KEY_ARENA.set(provider);
}

/// Returns the registered OS [`KeyArenaProvider`], or the safe `[AtomicU8]` fallback arena in standalone tests.
#[must_use]
pub fn active_key_arena() -> &'static dyn KeyArenaProvider {
    REGISTERED_KEY_ARENA
        .get()
        .copied()
        .unwrap_or(&FALLBACK_KEY_ARENA)
}

/// Atomically zeroes all `16,384` bytes in the registered OS `KeyArena` (if any) and fallback arena.
pub fn wipe_active_key_arena() {
    begin_key_arena_wipe();
    if let Some(provider) = REGISTERED_KEY_ARENA.get() {
        provider.wipe_all_slots();
    }
    FALLBACK_KEY_ARENA.wipe_all_slots();
    end_key_arena_wipe();
}

/// Heap-mask + `KeyArena`-share (`share = secret ^ mask`) wrapper protecting an active `32 B` symmetric key.
pub struct ArenaProtectedKey32 {
    provider: &'static dyn KeyArenaProvider,
    slot_id: usize,
    mask: [u8; KEY_ARENA_SLOT_BYTES],
    generation: u64,
    freed: bool,
}

impl ArenaProtectedKey32 {
    /// Splits `secret` into a random `32 B` heap `mask` and a `32 B` non-zero `KeyArena` slot share,
    /// immediately zeroizing the input `secret` copy.
    ///
    /// # Errors
    /// Returns [`CoreError`] on CSPRNG failure, concurrent arena wipe, or if all `512` `KeyArena` slots are occupied.
    pub fn new(mut secret: [u8; KEY_ARENA_SLOT_BYTES]) -> Result<Self, CoreError> {
        let mut mask = [0u8; KEY_ARENA_SLOT_BYTES];
        if WIPES_IN_PROGRESS.load(Ordering::SeqCst) != 0 {
            secret.zeroize();
            mask.zeroize();
            return Err(CoreError::VaultLocked);
        }
        let rng_res = OsCsprng.fill_bytes(&mut mask);
        if let Err(err) = rng_res {
            secret.zeroize();
            mask.zeroize();
            return Err(CoreError::Crypto(err));
        }
        // Guarantee `share = secret ^ mask != [0u8; 32]` so an all-zero slot unambiguously
        // indicates that `wipe_all_slots()` / fatal-signal wipe invalidated the arena share.
        if bool::from(mask.ct_eq(&secret)) {
            mask[0] ^= 0xA5;
        }
        let mut share = Zeroizing::new([0u8; KEY_ARENA_SLOT_BYTES]);
        for i in 0..KEY_ARENA_SLOT_BYTES {
            share[i] = secret[i] ^ mask[i];
        }
        secret.zeroize();

        if WIPES_IN_PROGRESS.load(Ordering::SeqCst) != 0 {
            mask.zeroize();
            return Err(CoreError::VaultLocked);
        }
        let generation = WIPE_GENERATION.load(Ordering::SeqCst);
        let provider = active_key_arena();
        let Some(slot_id) = provider.allocate_slot() else {
            mask.zeroize();
            return Err(CoreError::InvalidInput("key_arena_exhausted"));
        };
        provider.write_slot_for_generation(slot_id, &share, generation);
        if WIPES_IN_PROGRESS.load(Ordering::SeqCst) != 0
            || WIPE_GENERATION.load(Ordering::SeqCst) != generation
        {
            provider.zeroize_and_free_slot_for_generation(slot_id, generation);
            mask.zeroize();
            return Err(CoreError::VaultLocked);
        }
        Ok(Self {
            provider,
            slot_id,
            mask,
            generation,
            freed: false,
        })
    }

    /// Splits an existing [`Key32`] into a heap mask and `KeyArena` slot share.
    ///
    /// # Errors
    /// Returns [`CoreError`] on CSPRNG failure, concurrent arena wipe, or if all `512` `KeyArena` slots are occupied.
    pub fn from_key32(key: &Key32) -> Result<Self, CoreError> {
        Self::new(*key.as_bytes())
    }

    /// Returns the assigned `KeyArena` slot index (`0..512`).
    #[must_use]
    pub const fn slot_id(&self) -> usize {
        self.slot_id
    }

    /// Reconstructs the protected [`Key32`] on the stack (`secret = share ^ mask`), returning `None`
    /// if this handle was zeroized or if `KeyArena` was wiped (`zeroize_global_engine` / fatal signal).
    #[must_use]
    pub fn try_unmask(&self) -> Option<Key32> {
        if self.freed {
            return None;
        }
        if WIPES_IN_PROGRESS.load(Ordering::SeqCst) != 0
            || WIPE_GENERATION.load(Ordering::SeqCst) != self.generation
        {
            return None;
        }
        let share = Zeroizing::new(self.provider.read_slot(self.slot_id));
        if WIPES_IN_PROGRESS.load(Ordering::SeqCst) != 0
            || WIPE_GENERATION.load(Ordering::SeqCst) != self.generation
        {
            return None;
        }
        if bool::from(share.ct_eq(&[0u8; KEY_ARENA_SLOT_BYTES])) {
            return None;
        }
        let mut raw = Zeroizing::new([0u8; KEY_ARENA_SLOT_BYTES]);
        for i in 0..KEY_ARENA_SLOT_BYTES {
            raw[i] = share[i] ^ self.mask[i];
        }
        Some(Key32::from_bytes(*raw))
    }

    /// Reconstructs the protected [`Key32`] or fails closed with [`CoreError::VaultLocked`] if wiped.
    ///
    /// # Errors
    /// Returns [`CoreError::VaultLocked`] if the key share was wiped or zeroized.
    pub fn unmask_or_err(&self) -> Result<Key32, CoreError> {
        self.try_unmask().ok_or(CoreError::VaultLocked)
    }
}

impl Zeroize for ArenaProtectedKey32 {
    fn zeroize(&mut self) {
        self.mask.zeroize();
        if !self.freed {
            self.provider
                .zeroize_and_free_slot_for_generation(self.slot_id, self.generation);
            self.freed = true;
        }
    }
}

impl Drop for ArenaProtectedKey32 {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ArenaProtectedKey32 {}
