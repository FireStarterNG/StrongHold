# Project StrongHold — `v0.2.4` Technical Specification (`versionCode = 6`)

> **Historical Specification Note (`v0.2.5` Supersession):** This document records the `v0.2.4` (`versionCode = 6`) design milestone. In `v0.2.5` (`versionCode = 7`, [`SPEC-v0.2.5.md`](SPEC-v0.2.5.md)), `KeyArena` shares add seqlock generation fencing (`WIPE_GENERATION` + `WIPES_IN_PROGRESS`), post-duress Decoy catalog loading fails closed across all `StoreError` variants while pre-encrypting `1`-page `repair_decoy_index_paged` on first duress, Android defaults to **Copy** (**Move Into Vault** starts **off** until opted in), and failure-boundary claims are narrowed below.

- **License:** Dual `MIT OR Apache-2.0`
- **Release Target:** `0.2.4` (Android `versionCode = 6`, iOS `CURRENT_PROJECT_VERSION` / `CFBundleVersion = 6`)
- **Baseline Lineage:** Strictly append-only `TZ=UTC` (`+0000`) evolution over `SPEC-v0.1.0.md` and `v0.2.3` (`versionCode = 5`), preserving in-place `adb install -r` compatibility across `v0.2.0`..`v0.2.3` vaults.
- **Crate Safety Boundary:** `stronghold-crypto`, `stronghold-store`, and `stronghold-core` remain `100%` `#![forbid(unsafe_code)]`; OS virtual-memory locking (`mlock`, `MADV_DONTDUMP`) and async-signal-safe fatal-signal key zeroization reside exclusively in an audited module inside `stronghold-ffi`.

---

## 1. Scope Overview (`A1` – `A9`)

`v0.2.4` closes every remaining finding from the dual `v0.2.3` code + GrapheneOS Google Pixel 9a (`ARMv9.2-A` `MTE3`) hardware audits and ships verified counter-forensic **Move Into Vault** and **Move Out** workflows on Android (`0` new manifest permissions, `0` `android.permission.INTERNET`):

| ID | Subsystem | Requirement Summary |
| :--- | :--- | :--- |
| **`A1`** | Android SAF Import Integrity | Enforce exact byte-length (`streamedBytes == declaredSize`) and pre/post-read `(SIZE, COLUMN_LAST_MODIFIED)` stability on all streamed imports; abort & shred written `.blk` chunks on mismatch. |
| **`A2`** | Android Export Hygiene | Open export descriptors exclusively with truncating modes (`"rwt"` / `"wt"`), suggest neutral filenames (`stronghold-export.<ext>`), and unlink (`DocumentsContract.deleteDocument`) or `0`-byte truncate partial target files on any failed, cancelled, or lock-interrupted (`uiEpoch`) export. |
| **`A3`** | Retained Counter-Forensic Lifecycle & USB Notice | Retain `CounterForensicLifecycle`, `documentPickerGraceUntilElapsed` (`60 s`), `120 s` inactivity timer, `pendingImportPassphrase`, and process-wide USB baseline across `MainActivity` recreations; add `orientation\|screenSize\|screenLayout\|smallestScreenSize\|keyboardHidden` `configChanges`; surface a Lock-Screen *"USB data connection active"* banner when tethered. |
| **`A4`** | `O(1)` Self-Authenticating Duress Marker Header (`v3`) | Write page `0` (`4096 B`) of the pending duress marker as a `1`-page header authenticated under `"duress.marker.hdr.v3"` followed by authenticated body pages (`1..=1,023`), guaranteeing fail-closed Primary fencing on cold boot across the full `4 MiB` marker range even if truncated after page `0` (while retaining `v2` marker recovery). |
| **`A5`** | `KeyArena` (`mlock` + `MADV_DONTDUMP`) & Fatal-Signal Wipe | Split/back active `32 B` FFI-session secrets against a static page-aligned (`16 KiB`) `[AtomicU8; 16384]` `KeyArena` in `stronghold-ffi` protected by best-effort `libc::mlock` + `MADV_DONTDUMP` (`linux` / `android`), paired with an async-signal-safe `sigaction` hook (`SIGSEGV`, `SIGBUS`, `SIGABRT`) that bumps `WIPE_EPOCH` and executes byte-wise `AtomicU8` zeroization across `KeyArena` (seqlock-fenced in `v0.2.5`) before chaining to `debuggerd` / previous handlers. |
| **`A6`** | Post-Duress Decoy Catalog I/O Fail-Closed Guard | Preserve never-abort empty-Decoy fallback strictly on a *first* duress (`manifest.bin` does not yet hold Decoy's Quick-Drop public key); on an *already-post-duress* vault, propagate `StoreError::Io` and `StoreError::CatalogCapacityExceeded` from `VaultCatalog::load_from_disk` instead of overwriting Decoy's catalog. |
| **`A7`** | Verified **"Move Into Vault"** (`Move & Delete Original`) | User-controlled per-import toggle **ON by default** on **unlocked** local Android document/video imports, **DISABLED (Copy-only)** on **Locked Quick-Drop**, metadata-stripped **Photos**, non-local/virtual providers, and iOS. Mandatory full vault `BLAKE3` read-back verification (`vaultBlake3 == sourceBlake3`) before unlinking original via `DocumentsContract.deleteDocument` or `MediaStore.getMediaUri` -> `MediaStore.createDeleteRequest` (`0` multi-GB `"rw"` stream scrubs), tracked via encrypted `source_delete_pending`. |
| **`A8`** | Verified **"Move Out"** (`Export & Shred Vault Item`) | Local verifiable Android authorities only; capture deterministic item `revision_tag` + `itemBlake3` -> write via `"rwt"` + `Os.fsync` + close -> re-open destination read-only to verify `destBytes == size_bytes && destBlake3 == itemBlake3` -> verify `uiEpoch` unchanged -> atomically invoke `delete_item_if_unchanged(id, expected_revision_tag)`. |
| **`A9`** | Default Hardware MTE, Dual `GiB`/`GB` Display & Honest Docs | Declare `android:memtagMode="sync"` on `<application>`; display dual binary/decimal + exact byte sizes (`1.33 GiB (1.43 GB) · 1,428,684,800 B`); update `README.md`, `SPEC-v0.1.0.md`, and `docs/FORENSIC_CHALLENGE_PROTOCOL.md` with empirical `v0.2.3` (`versionCode = 5`) Pixel 9a `MTE3` metrics (`14.47 MiB` native heap, `8.04 MiB` chunk decode peak, external wrapper signing, and honest `fscrypt`/MediaStore WAL/FTL limits). |

---

## 2. Rust Core, Store & FFI Contracts (`Phase A`)

### 2.1 `A4`: Self-Authenticating `1`-Page Duress Marker Header (`duress.marker.hdr.v3`)
1. **Wire Format (`<= 4 MiB`, `4096 B`-page aligned):**
   - Derive `hdr_key = derive_subkey(marker_key, vault_id, "duress.marker.hdr.v3")`.
   - Serialize `DuressMarkerHeaderV3 { version: 3, op_id: [u8; 16], primary_slot_index: u8, primary_alias_index: u8, decoy_index_block_id: [u8; 16], body_pages: u32 }` into JSON (`< 512 B`) and seal via `encode_pages(&hdr_key, vault_id, marker_block_id, &hdr_json, rng)` producing **exactly `1` page (`4096 B`, `total_pages = 1`)** at bytes `[0..4096]`.
   - Serialize `DuressPendingRecord` (`version = 3`) and seal via `encode_pages(marker_key, vault_id, marker_block_id, &body_json, rng)` producing `body_pages` (`>= 1`) pages appended at bytes `[4096 .. 4096 * (1 + body_pages)]`, enforcing `4096 * (1 + body_pages) <= MAX_DURESS_MARKER_BYTES` (`4 MiB`).
2. **Cold-Boot Detection (`try_read_duress_marker_block`):**
   - For each candidate `marker_key`, compute `hdr_key` and attempt `decode_pages(&hdr_key, vault_id, block_id, &first_page)` (`O(1)`, single-page check).
   - If `first_page` authenticates as `DuressMarkerHeaderV3`:
     - Validate `hdr.version == 3`, `hdr.primary_slot_index <= 1`, `hdr.primary_alias_index <= 1`, `hdr.body_pages >= 1`, `file_len == u64::from(1 + hdr.body_pages) * 4096`, and `file_len <= MAX_DURESS_MARKER_BYTES as u64`.
     - Read and `decode_pages(marker_key, vault_id, block_id, &disk[4096..])` into `DuressPendingRecord`, checking `rec.version == 3`, `rec.op_id == hdr.op_id`, `rec.primary_slot_index == hdr.primary_slot_index`, `rec.primary_alias_index == hdr.primary_alias_index`, and `rec.decoy_index_block_id == hdr.decoy_index_block_id`.
     - Any mismatch, truncation (even to `4096 B` on a `16+`-page marker), unaligned tail, or corrupt body page MUST return `DuressMarkerReadOutcome::CorruptAuthenticated`, engaging the fail-closed Primary unlock fence (`pending_corrupt_duress_marker`).
   - Retain the existing `v2` fallback probe (`min_pages ..= min_pages.max(8)` under `marker_key` with `rec.version == 2`) when `first_page` does not authenticate under `hdr_key`, preserving seamless recovery across `v0.2.1`..`v0.2.3` upgrades.

### 2.2 `A5`: Page-Aligned `KeyArena` (`mlock` + `MADV_DONTDUMP`) & Async-Signal-Safe Fatal-Signal Wipe
1. **Crate Boundary (`#![forbid(unsafe_code)]` Preserved in `crypto`/`store`/`core`):**
   - `stronghold-core` defines a `100%` safe trait `KeyArenaProvider: Send + Sync` (allocating, reading, writing, and zeroizing fixed `32 B` slot shares by `slot_id: usize`, plus `wipe_all_slots()`) and an `ArenaProtectedKey32` wrapper (`ZeroizeOnDrop`) that stores a `32 B` random heap `mask` XORed with a `32 B` `KeyArena` slot share `share = secret ^ mask` (falling back to an in-memory `[AtomicU8]` table when no OS arena is registered in standalone unit tests).
   - `UnlockedSession` (`vmk`), `PendingDuressState` (`marker_key` and `payload.vmk` masked or wrapped), and `ActiveUploadStream` (`raw_dek`) protect their active `32 B` symmetric keys via `ArenaProtectedKey32`, so a swapped heap page alone reveals `0` bits of any key without the `mlock`ed `KeyArena` share.
2. **OS `KeyArena` Allocation (`crates/stronghold-ffi/src/key_arena.rs`, `#[cfg(unix)]`):**
   - Allocate a `16,384 B` (`16 KiB` = `512` × `32 B` slots, aligned on both `4 KiB` and `16 KiB` kernels) anonymous private mapping via `libc::mmap(null_mut(), 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)` viewed strictly as `&'static [AtomicU8; 16384]` (`0` `&mut` aliasing).
   - Apply best-effort `libc::mlock(ptr, 16384)` (recording a diagnostic boolean `is_mlocked()`, never aborting on restricted `RLIMIT_MEMLOCK` sandboxes).
   - On `#[cfg(any(target_os = "linux", target_os = "android"))]`, apply best-effort `libc::madvise(ptr, 16384, libc::MADV_DONTDUMP)`.
   - Call `wipe_all_slots()` inside `zeroize_global_engine()` (`AtomicU8::store(0, Ordering::SeqCst)` across all `16,384` bytes + `compiler_fence(Ordering::SeqCst)`).
3. **Async-Signal-Safe Fatal-Signal Handler (`#[cfg(unix)]`):**
   - On `global_engine()` initialization (`OnceLock`), register an async-signal-safe `SA_SIGINFO | SA_ONSTACK` `sigaction` handler for `SIGSEGV`, `SIGBUS`, and `SIGABRT` (preserving previously installed `sigaction` structs, e.g., ART / `debuggerd` / `libsigchain`).
   - Inside the handler (using ONLY lock-free atomics and raw `sigaction` chaining — `0` heap allocations, `0` mutex locks, `0` formatting/I/O):
     1. Increment `WIPE_EPOCH.fetch_add(1, Ordering::SeqCst)`.
     2. Execute byte-wise `AtomicU8` zeroization (`0u8`, `Ordering::SeqCst`) across all `16,384` `AtomicU8` bytes of `KeyArena` followed by `core::sync::atomic::compiler_fence(Ordering::SeqCst)` (upgraded to seqlock-fenced byte-wise `AtomicU8` zeroization in `v0.2.5`).
     3. Guard against recursive re-entry via an atomic per-signal flag; chain to the saved `SA_SIGINFO` / `sa_handler` if non-default/non-ignore, otherwise restore `SIG_DFL` via `libc::sigaction` and `libc::raise(sig)`.

### 2.3 `A6`: Post-Duress Decoy Catalog Load Fail-Closed Semantics
- Determine `is_already_post_duress = hdr.quick_drop_public_key().is_ok_and(|pk| &pk == decoy_pq_kem.public_key())`.
- Both in Phase 1 (`complete_unlock_with_slot` `CompartmentRole::Decoy`) and Phase 2 (`confirm_duress_shred_cancellable`):
  - If `!is_already_post_duress` (*first* duress event): keep fail-safe `VaultCatalog::new()` fallback on any `VaultCatalog::load_from_disk` error so coercion duress never aborts.
  - If `is_already_post_duress` (*subsequent* unlock of an already-post-duress Decoy vault): on `Err(StoreError::Io)` or `Err(StoreError::CatalogCapacityExceeded)`, fail closed by returning the error without overwriting Decoy's index block with an empty catalog.

### 2.4 `A7` & `A8` Catalog Metadata & Revision-Bound Deletion (`stronghold-store` / `stronghold-core` / `stronghold-ffi`)
1. **Encrypted `source_delete_pending` Flag (`A7`):**
   - Add `#[serde(default)] pub source_delete_pending: bool` to `VaultItemMeta` and `ItemSummary` (backward-compatible default `false` on `v0.1.0`..`v0.2.3` catalogs).
   - Accept optional `#[serde(default)] source_delete_pending: bool` on `PutItem` and `StreamPutBegin` (persisted when `StreamFinish` commits an unlocked vault item).
   - Add FFI command `SetSourceDeletePending { id: String, pending: bool }` updating `VaultItemMeta.source_delete_pending` + `updated_at_unix` and saving the catalog atomically.
2. **Deterministic `revision_tag` & `DeleteItemIfUnchanged` (`A8`):**
   - Compute `VaultItemMeta::revision_tag(&self) -> String` as the 64-char lowercase hex `BLAKE3` digest over domain `"stronghold.item.rev.v1\0"`, `id_bytes`, `size_bytes.to_le_bytes()`, `updated_at_unix.to_le_bytes()`, `[u8::from(source_delete_pending)]`, `(wrapped_dek.len() as u64).to_le_bytes()`, `wrapped_dek`, `(chunk_blocks.len() as u64).to_le_bytes()`, and all `chunk_blocks`.
   - Expose `pub revision_tag: String` on `ItemSummary` (computed on `to_summary()`) and include it in `GetItemMeta` / `VerifyItemIntegrity` responses.
   - Add `StrongHoldEngine::delete_item_if_unchanged(&mut self, item_id_hex: &str, expected_revision_tag: &str) -> Result<(), CoreError>` and FFI command `DeleteItemIfUnchanged { id: String, expected_revision_tag: String }`:
     - Under the engine mutex, look up `item_id_hex`; if missing, return `InvalidInput("item_not_found")`; if `subtle::ConstantTimeEq` / exact string match on `item.revision_tag() != expected_revision_tag`, return `CoreError::InvalidInput("item_revision_changed")` without deleting anything; otherwise delete the item, persist the catalog, and shred its `.blk` chunks identically to `delete_item`.

---

## 3. Android, iOS & Documentation Contracts (`Phase B`)

### 3.1 `A1`: Stream Import Length & Source-Stability Guard (Android)
- Before opening `InputStream` on a SAF `uri`, query `(OpenableColumns.SIZE, DocumentsContract.Document.COLUMN_LAST_MODIFIED, DocumentsContract.Document.COLUMN_FLAGS)`:
  - Parse `declaredSize: Long?` (`>= 0L` when non-null) and `preLastModified: Long?`.
- Stream chunks while computing incremental `BLAKE3` (`sourceBlake3` — computed via a lightweight streaming JNI/FFI helper or existing Rust chunk hash returned by `StreamFinish`! **Design cleanliness:** computing an incremental `BLAKE3-256` inside Rust `ActiveUploadStream` across every plaintext chunk written and returning `stream_blake3_hex` in `StreamFinish` avoids duplicating `BLAKE3` in Kotlin and works identically on Android and iOS with `0` extra dependencies!).
- After `InputStream` hits `EOF` and **before** calling `StreamFinish`:
  - If `declaredSize != null && declaredSize >= 0L && streamedBytes != declaredSize`, call `StreamAbort` and fail with `"Source file size changed or truncated during import"`.
  - Re-query `(OpenableColumns.SIZE, COLUMN_LAST_MODIFIED)`; if either non-null post-read metadata value differs from its pre-read value, call `StreamAbort` and fail with `"Source file was modified during import"`.

### 3.2 `A2`: Export Truncation Mode, Neutral Suggested Filename & Partial-Plaintext Cleanup (Android)
- Suggest neutral filename `stronghold-export.<ext>` (deriving `<ext>` strictly from `summary.mime_type` or a sanitized extension suffix — **never** exposing `summary.title` to `DocumentsUI` / `MediaProvider`).
- Open all export destinations (`exportItemStreamingToUri` and `writePendingExportToUri`) via `contentResolver.openFileDescriptor(uri, "rwt") ?: contentResolver.openFileDescriptor(uri, "wt")` (never default `"w"`, eliminating Android `MediaProvider` `am_wtf` path logs and stale trailing bytes on existing files).
- Wrap export streaming in `try / finally`: if export does not reach verified `100%` completion (including `IOException`, cancellation, or `uiEpoch != startEpoch` lock wipe), immediately attempt `DocumentsContract.deleteDocument(contentResolver, uri)` and, if that throws or returns `false`, open `"wt"` and truncate to `0` bytes + `fsync`.

### 3.3 `A3`: Retained `CounterForensicLifecycle`, `configChanges` & USB Tether Banner (Android)
- Move `CounterForensicLifecycle` ownership (including `documentPickerGraceUntilElapsed`, `120 s` inactivity deadline, `transferActive`, and process-wide `usbDataConnected: StateFlow<Boolean>`), plus `pendingImportPassphrase` and pending MediaStore delete request state, into `StrongHoldViewModel` (`AndroidViewModel` bound to `applicationContext`) so `MainActivity` recreation never resets timers, grace windows, sticky USB state, or modal state.
- Query sticky `IntentFilter(ACTION_USB_STATE)` (`registerReceiver(null, IntentFilter(ACTION_USB_STATE))`) on startup to populate initial `usbDataConnected` (`connected || configured || hostConnected`), displaying a prominent non-blocking warning banner on `UnlockScreen` (*"USB connection detected — disconnect cable before unlocking in high-risk environments"*) while still triggering immediate `zeroizeNow()` on any dynamic attach transition!
- Add `android:configChanges="orientation|screenSize|screenLayout|smallestScreenSize|keyboardHidden"` on `.MainActivity` in `AndroidManifest.xml` (intentionally omitting `uiMode` and `density` so system dark/light theme changes recreate UI chrome cleanly while `StrongHoldViewModel` retains all lifecycle timers).

### 3.4 `A7`: Verified **"Move Into Vault"** (`Move & Delete Original`)
1. **Default & User Control (Locked Owner Decision):**
   - Display a clear toggle in the unlocked Vault import UI: **"Move into vault (verify & delete original)"**, **ON by default (`true`)** for **unlocked** document/file/video imports. The user can toggle it OFF at any time before picking a file.
   - **Strictly DISABLED (`false`, Copy-only)** for:
     - **Locked Quick-Drop** (Quick-Drop preserves the original source file in `v0.2.4`),
     - **Photos** (`VaultItemKind.PHOTO`, because `strip_image_metadata_in_ram` intentionally alters bytes so vault `BLAKE3` differs from unstripped source bytes),
     - `.shvault` bundle imports,
     - Non-local / cloud / virtual SAF authorities, and
     - iOS (`v0.2.4` keeps iOS imports/exports Copy-only until macOS Xcode hardware validation).
2. **Allowlisted Local Android Authorities & Pre-Checks:**
   - Only allow source deletion when `uri.scheme == "content"` and `uri.authority` is one of:
     - `"com.android.externalstorage.documents"`
     - `"com.android.providers.downloads.documents"`
     - `"com.android.providers.media.documents"`
   - Also reject virtual documents (`COLUMN_FLAGS and Document.FLAG_VIRTUAL_DOCUMENT != 0`). If Move is toggled ON and the user picks a URI outside these local authorities (e.g., cloud drive), import the file safely as **Copy In** (`source_delete_pending = false`) and show a clear notice: *"Imported copy only — provider does not support verified local source removal."*
   - When requesting `OPEN_DOCUMENT` with Move toggled ON, launch via a custom `OpenDocument` contract adding `Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION` (`0` manifest storage permissions).
3. **End-to-End State Machine (Read-Back Verified Prior to Source Unlink, Subject to OS/Provider `fsync` Truthfulness; `0` Multi-GB `"rw"` Overwrite Scrub):**
   1. Stream source into vault enforcing `A1` (`streamedBytes == declaredSize` and stable `LAST_MODIFIED`), capturing `sourceBlake3` (`stream_blake3_hex`).
   2. Commit item via `StreamFinish` with `source_delete_pending = true` when Move is active on an allowlisted local URI.
   3. **Mandatory Full Vault `BLAKE3` Read-Back Verification:** Before touching the source URI, invoke `VerifyItemIntegrity(id)` (`verify_prepared_item_blake3`) and assert `ok && verifiedBlake3 == sourceBlake3 && verifiedSize == streamedBytes`. If read-back fails or `uiEpoch` changed (vault locked mid-verify), **STOP immediately** — never touch the source file (item retains `source_delete_pending = true` badge so the user knows the original still exists).
   4. **Non-Cancellable Source Unlink (`NonCancellable` coroutine step, no `"rw"` stream overwrite):**
      - If `COLUMN_FLAGS` includes `Document.FLAG_SUPPORTS_DELETE` (or on `externalstorage`/`downloads`), invoke `DocumentsContract.deleteDocument(contentResolver, uri)`.
      - If `deleteDocument` returns `false` or throws `UnsupportedOperationException` / `SecurityException` on `"com.android.providers.media.documents"`, resolve `val mediaUri = MediaStore.getMediaUri(appContext, uri)` (`API 29+`) and emit `MediaStore.createDeleteRequest(contentResolver, listOf(mediaUri)).intentSender` to `MainActivity`'s `StartIntentSenderForResult` launcher (extending picker grace while the system 1-tap confirmation sheet is visible).
   5. **Post-Delete Absence Check:** Re-query `contentResolver.query(uri, arrayOf(Document.COLUMN_DOCUMENT_ID), null, null, null)` (catching `SecurityException` / `FileNotFoundException` as deleted when `deleteDocument` returned `true` or `createDeleteRequest` returned `RESULT_OK`); once absence is confirmed (and `uiEpoch == startEpoch`), dispatch `SetSourceDeletePending(id, pending = false)`. If the user declined the OS delete sheet or the vault locked before confirmation, keep `source_delete_pending = true` and render a visible **"Original source not removed"** chip on the item row & detail sheet (with a manual *"Mark resolved"* button calling `SetSourceDeletePending(id, false)`).

### 3.5 `A8`: Verified **"Move Out"** (`Export & Shred Vault Item`)
1. **Explicit User Action & Local Authority Check:**
   - Keep **"Export Copy"** as the primary non-destructive export button, and add an explicit secondary **"Move Out (Export & Shred Vault Copy)"** action (with confirmation dialog) in the item detail inspector.
   - Restrict Move Out destination `CREATE_DOCUMENT` URIs to the same three allowlisted local authorities (`externalstorage.documents`, `downloads.documents`, `media.documents`); if the user chooses a non-local destination URI, abort Move Out cleanly (cleaning up any created `0`-byte placeholder via `A2`) without deleting the vault item and notify the user to use **Export Copy** for cloud providers.
2. **End-to-End Verification Before Vault Shred (Read-Back Verified Prior to Catalog Delete, Subject to OS/Provider `fsync` Truthfulness):**
   1. Run `VerifyItemIntegrity(id)` (or capture `expectedRevisionTag = summary.revision_tag`, `expectedSize = summary.size_bytes`, and compute `vaultBlake3` while streaming chunks out).
   2. Open destination via `"rwt"` / `"wt"`, stream all decrypted chunks, call `Os.fsync(pfd.fileDescriptor)`, and close the writer descriptor. (If any error or `uiEpoch != startEpoch` occurs, clean up partial destination via `A2` and retain the vault item untouched.)
   3. **Mandatory Destination Read-Back Proof:** Re-open `uri` read-only (`openInputStream(uri)`), stream through `100%` of written destination bytes computing `destBlake3` (via a handle-indexed, `0`-raw-pointer JNI streaming `BLAKE3` helper in `stronghold-ffi` — `blake3HasherNew` / `blake3HasherUpdate` / `blake3HasherFinalize` / `blake3HasherFree` backed by `stronghold-ffi`'s pure-Rust `blake3` crate so `0` new Maven dependencies are added) and `destBytes`, and assert `destBytes == expectedSize && destBlake3 == vaultBlake3`. If read-back mismatches, clean up destination via `A2` and abort without deleting the vault item.
   4. Check `uiEpoch == startEpoch`, then invoke `DeleteItemIfUnchanged(id, expected_revision_tag = expectedRevisionTag)`. If `uiEpoch` changed or `item_revision_changed`, retain the vault item (both copies survive safely) and inform the user.

### 3.6 `A9`: Hardware ARM MTE Manifest Opt-In, Dual Size Formatting & Documentation Updates
1. **`AndroidManifest.xml`:** Add `android:memtagMode="sync"` on `<application>` so ARMv9 devices (Google Pixel 8/9+, GrapheneOS) enable synchronous hardware Memory Tagging out of the box (paired with `A5`'s fatal-signal `KeyArena` wipe).
2. **Dual Binary + Decimal + Exact Byte Formatting (Android & iOS UI):**
   - For items `>= 1 MiB`, format sizes as `<binary> (<decimal>)` in list summaries (e.g., `1.33 GiB (1.43 GB)`) and `<binary> (<decimal>) · <exact,grouped> B` in the detail inspector so users comparing against Android `DocumentsUI` (`1000`-based `GB`/`MB`) see exact parity immediately.
3. **Documentation & Disclosure Updates (`README.md`, `SPEC-v0.1.0.md`, `docs/FORENSIC_CHALLENGE_PROTOCOL.md`):**
   - Update version references to `v0.2.4` (`versionCode = 6`).
   - Record accurate empirical `v0.2.3` (`versionCode = 5`) GrapheneOS Pixel 9a (`tegu`, Tensor G4 `ARMv9.2-A` `MTE3`) figures: `~8.04 MiB` per-chunk decode buffer pair (`14.47 MiB` allocated native heap under `hardened_malloc` + `MTE3`, `3.82 MiB` live ART heap, `0` SQLite, `0` WebViews), noting `4 KiB` (`4096`) kernel page boot vs `16 KiB` ELF alignment (`pageSizeCompat=0`).
   - Document external out-of-tree APK signing custody (`zipalign -P 16` + `apksigner` `v2 + v3` outside unattended build contexts).
   - Explicitly disclose counter-forensic filesystem limits for **Move Into Vault**: unlinking the plaintext source removes live directory entries and MediaStore rows against logical / `AFU` file-tree extraction, **but** prior plaintext writes outside StrongHold remain subject to OS `fscrypt` policy, `MediaProvider` SQLite `-wal` history, and NAND FTL wear-leveling remap pools (so sensitive captures should still originate directly in volatile RAM or encrypted storage whenever possible).

---

## 4. Required Regression Tests & Verification Gates

1. **Rust Workspace Tests (`cargo test --workspace --locked` & `--release`):**
   - `A4`: `16`-page (`64 KiB+`) `v3` duress marker truncated to `1` page (`4096 B`), `5` pages, and unaligned byte lengths MUST return `CorruptAuthenticated` and fence Primary unlock on cold boot; intact `16`-page `v3` marker and legacy `v2` marker MUST both recover and complete Phase 2 cleanly.
   - `A5`: `ArenaProtectedKey32` XOR-share round-trip, `zeroize_global_engine()` wiping all `16,384` `KeyArena` bytes while invalidating outstanding shares, `mlock` / `MADV_DONTDUMP` initialization smoke test on Unix, and fatal-signal handler unit test verifying `WIPE_EPOCH` increment + `KeyArena` zeroization.
   - `A6`: First-duress `VaultCatalog::load_from_disk` I/O/corrupt failure still falls back to `VaultCatalog::new()`, whereas already-post-duress (`manifest.bin` carries Decoy's Quick-Drop key) fails closed on `StoreError::Io` / `CatalogCapacityExceeded` without overwriting Decoy's index `.blk`.
   - `A7`/`A8` Rust FFI/Core: `StreamFinish` returns exact `stream_blake3_hex` matching `VerifyItemIntegrity`; `source_delete_pending` persists across lock/unlock (`false` default on legacy catalog JSON) and toggles via `SetSourceDeletePending`; `DeleteItemIfUnchanged` succeeds with matching `revision_tag` and rejects stale `revision_tag` after item update (`item_revision_changed`) leaving the updated item intact.
2. **Full Repository Gate (`scripts/verify.sh --force`):**
   - Version parity (`0.2.4` / build `6` across Cargo, Android, iOS), `rustfmt`, `clippy --all-targets --locked -- -D warnings`, debug & release Rust test suites, `check-ios-static.py` (`7/7` self-tests), `check-clean-room.sh` (`0` denylist hits, `0` host paths, `+0000` UTC), Lean `4.36.0` `Audit.lean` (`27` theorems), `16 KiB` Android APK audit (`check-apk.sh`), and iOS `staticlib` host-path audit (`audit-native.py`).
