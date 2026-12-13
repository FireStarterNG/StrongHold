# Project StrongHold — `v0.2.5` Public-Release Hardening Specification (`versionCode = 7`)

- **License:** Dual `MIT OR Apache-2.0`
- **Release Target:** `0.2.5` (Android `versionCode = 7`, iOS `CURRENT_PROJECT_VERSION` / `CFBundleVersion = 7`)
- **Baseline Lineage:** Strictly append-only `TZ=UTC` (`+0000`) evolution over `SPEC-v0.1.0.md`, `SPEC-v0.2.4.md`, and `v0.2.4` (`versionCode = 6`), preserving in-place `adb install -r` compatibility across release-signed `v0.2.0`..`v0.2.4` vaults.
- **Crate Safety Boundary:** `stronghold-crypto`, `stronghold-store`, and `stronghold-core` remain `100%` `#![forbid(unsafe_code)]` (enforced via `[workspace.lints.rust]` and crate roots); OS virtual-memory locking (`mlock`, `MADV_DONTDUMP`) and async-signal-safe fatal-signal key zeroization reside exclusively inside `crates/stronghold-ffi/src/key_arena.rs`.

---

## 1. Scope Overview (`Stage 1` – `Stage 3`)

`v0.2.5` closes all converged findings from the dual independent `v0.2.4` adversarial audits (reproducible concurrency races, SAF/durability edge cases, iOS `XcodeGen` `Info.plist` preservation, and `433 / 433` ZIP-entry APK-to-build equivalence) and prepares the repository for initial public open-source evaluation:

| ID | Subsystem | Requirement Summary |
| :--- | :--- | :--- |
| **`B1`** | `KeyArena` Seqlock + Catalog Key Pre-Check (`V24-H1`) | Prevent concurrent `wipe_active_key_arena` / `wipe_mmap_arena_signal_safe` sweeps from ever yielding a partly zeroed share in `ArenaProtectedKey32::try_unmask()` or `new()` via `WIPE_GENERATION` + `WIPES_IN_PROGRESS` (`Ordering::SeqCst`), verify existing on-disk catalog page `0` under `vmk` before overwriting in `VaultCatalog::save_to_disk`, and fence mutating FFI commands on `WIPE_EPOCH`. |
| **`B2`** | Post-Duress Decoy Catalog Fail-Closed Guard (`GPT H4`, `V24-L1/L3`) | On an already-post-duress vault (`is_already_post_duress == true`), fail closed on **every** `VaultCatalog::load_from_disk` error (`Io`, `CatalogCapacityExceeded`, `CorruptFormat`, `Crypto`), while on a *first* duress (`!is_already_post_duress`) whose Decoy catalog is missing/unreadable, pre-encrypt a `1`-page (`4096 B`) empty Decoy catalog (`repair_decoy_index_paged`) inside `DuressPendingRecord` so cold-boot recovery materializes it without needing Decoy's passphrase in RAM. |
| **`B3`** | Parent-Dir Durability, Compact Serialization & Batch Delete (`GPT H3/M1`, `V24-L2/L4/L5/L6/L7`) | Surface `write_synced_durable` (`catalog_durable: bool`) across FFI `PutItem`/`StreamFinish`; add `skip_serializing_if` on `VaultItemMeta.source_delete_pending`; batch `shred_block_ids` in `VaultCatalog::delete_item` returning `Ok(bool)` once the catalog commit lands; preserve full `libc::sigaction` structs + fallback-arena signal wipe + `key_arena_mlocked: bool` status; fence `< 4096 B` `.blk` remnants & re-seal recovered `v2` markers to `v3`. |
| **`B4`** | Public Default (Copy on, Move off) & Hardened Android Move In/Out (`GPT H1–H3`, `V24-M1/L8–L12`) | Default `moveIntoVaultEnabled` to **`false` (`Copy` by default, 1-tap opt-in `Move`)**; check `postSize != streamedBytes` independently of `declaredSize`; require non-null pre/post size+timestamp+flags and `catalogDurable == true` (`catalogDurable: Boolean?`) before authorizing Move In; re-query `(SIZE, LAST_MODIFIED)` + `uiEpoch` immediately before `deleteDocument`; hard-require `Os.fsync` on Move Out; close descriptors immediately via `.use`; require `cursor.count == 0` (or `FileNotFoundException`) to clear `source_delete_pending`; default unknown MIME extensions to `"bin"`. |
| **`B5`** | Compose Editor Inactivity Reset, Grace Timers & iOS `XcodeGen` (`V24-M2/M3/M4/L13/L15`) | Reset the `120 s` inactivity timer on Compose dialog/sheet pointer events and editor typing while hoisting Note/Credential drafts into `StrongHoldViewModel`; timer-bound the `60 s` picker grace window on Android & iOS and zeroize in `onCleared()`; replace `info: path: Info.plist` with `INFOPLIST_FILE: Info.plist` in `mobile/ios/project.yml` and add `uiEpoch` + file-size checks in `StrongHoldViewModel.swift`. |
| **`B6`** | APK-to-Tree Equivalence, CI Hardening & Public Release Docs (`V24-M5/M6/L14/L16/L18/L19`, `GPT M3/M4/L1`) | Verify `100%` per-ZIP-entry SHA-256 equivalence + manifest flags (`debuggable=false`, `testOnly=false`, `memtagMode=sync`) in `scripts/check-apk.sh`; honor `VERIFY_ALLOW_NOT_RUN=android-unit` before checking `ANDROID_HOME` in `scripts/verify.sh`; verify all `4` `dist/ios/` entries + `SHA256SUMS`; pin Gradle `8.10.2` SHA-256 and require non-empty tag denylist in CI; add `SECURITY.md`, `REPRODUCIBLE_BUILD.md`, and updated `README.md` with upfront limitations, exact build attributions, collaborator bench notes, and open hardware research notes. |

---

## 2. Stage 1 — Rust Engine, Store & FFI Contracts

### 2.1 `B1`: `KeyArena` Seqlock, Catalog Page-0 Key Verification & `WIPE_EPOCH` Fencing
1. **Seqlock Generation & Wipe-In-Progress Protocol (`crates/stronghold-core/src/key_arena.rs`, `crates/stronghold-ffi/src/key_arena.rs`):**
   - Maintain `static WIPE_GENERATION: AtomicU64` and `static WIPES_IN_PROGRESS: AtomicU64` (exported via `begin_key_arena_wipe()` and `end_key_arena_wipe()`, lock-free `Ordering::SeqCst` only so async-signal handlers remain 100% lock/heap-free).
   - `begin_key_arena_wipe()` increments `WIPES_IN_PROGRESS` then `WIPE_GENERATION` (`SeqCst`) *before* zeroing the first byte; `end_key_arena_wipe()` increments `WIPE_GENERATION` then decrements `WIPES_IN_PROGRESS` (`SeqCst`) *after* zeroing completes.
   - Wrap both `wipe_active_key_arena()` and `wipe_mmap_arena_signal_safe()` (plus direct `KeyArenaProvider::wipe_all_slots()` implementations or callers) in `begin_key_arena_wipe()` / `end_key_arena_wipe()`, and have `wipe_mmap_arena_signal_safe()` also zero the fallback atomic table via lock-free atomics when `ARENA_PTR` is null.
   - `ArenaProtectedKey32` stores `generation: u64`:
     - In `ArenaProtectedKey32::new`: reject with `Err(CoreError::VaultLocked)` if `WIPES_IN_PROGRESS != 0`; capture `generation = WIPE_GENERATION.load(SeqCst)`; write share; then re-check `WIPES_IN_PROGRESS.load(SeqCst) != 0 || WIPE_GENERATION.load(SeqCst) != generation` (zeroizing/freeing slot and returning `Err(CoreError::VaultLocked)` on race).
     - In `ArenaProtectedKey32::try_unmask`: return `None` if `WIPES_IN_PROGRESS != 0 || WIPE_GENERATION != self.generation`, read `share`, then re-check `WIPES_IN_PROGRESS != 0 || WIPE_GENERATION != self.generation` and `share.ct_eq(&[0u8; 32])` before returning `Some(secret)`.
2. **Defense-in-Depth Catalog Overwrite Key Pre-Check (`crates/stronghold-store/src/index.rs`):**
   - In `VaultCatalog::save_to_disk`, before encoding/writing replacement pages for `target_block_path(store_dir, index_block_id)`: if that index `.blk` file already exists on disk with `file_len >= 4096 && file_len % 4096 == 0`, read its first `4096 B` page and verify `verify_first_page_only(&index_key, vault_id, index_block_id, &page0, (file_len / 4096) as u32)` succeeds before replacing it (returning `Err(StoreError::Crypto)` if the caller's `vmk` does not authenticate the existing catalog on disk). Note: deliberate compartment rotation that resets an index uses a freshly rotated or explicitly unlinked/empty compartment path; verify all existing duress and rotation flows pass cleanly.
3. **Mutating Command `WIPE_EPOCH` Guards (`crates/stronghold-ffi/src/dispatch.rs`):**
   - Snapshot `start_epoch = current_wipe_epoch()` at command entry and reject (`vault_locked_mid_operation`) if `current_wipe_epoch() != start_epoch` on `PutItem`, `DeleteItem`, `DeleteItemIfUnchanged`, `SetSourceDeletePending`, and `ImportShvault`.

### 2.2 `B2`: Post-Duress Decoy Catalog Preservation & Interrupted First-Duress Recovery
- Add `#[serde(default, skip_serializing_if = "Vec::is_empty")] repair_decoy_index_paged: Vec<u8>` (validated when non-empty to be exactly `PAGE_BYTES` = `4096 B`) to `DuressPendingRecord`.
- During Phase 1 of a *first* duress (`!is_already_post_duress`): if `VaultCatalog::load_from_disk` fails (because Decoy's index `.blk` is missing or damaged), fall back to `VaultCatalog::new()` so coercion duress never aborts, pre-encrypt that empty catalog into a `1`-page (`4096 B`) AEAD block (`repair_decoy_index_paged`) under `derive_subkey(&vmk, &vid, "catalog.index")`, and persist `repair_decoy_index_paged` inside `DuressPendingRecord`.
- During Phase 2 (`confirm_duress_shred`):
  - In-session (`pending_duress`, `!is_already_post_duress`): if `VaultCatalog::load_from_disk` fails, commit `VaultCatalog::new()` directly under `vmk` and zeroize/clear `repair_decoy_index_paged`.
  - Cold-boot recovery (`pending_duress_recovery`, where `VMK_decoy` is not in RAM): if `!recovery.record.repair_decoy_index_paged.is_empty()`, write `repair_decoy_index_paged` via `write_synced` to `block_path(&store_dir, &recovery.record.decoy_index_block_id)` before replacing `manifest.bin` and shredding complement blocks.
- Whenever `is_already_post_duress == true` (`manifest.bin` already holds Decoy's Quick-Drop public key): propagate **every** `VaultCatalog::load_from_disk` error (`Io`, `CatalogCapacityExceeded`, `CorruptFormat`, `Crypto`) fail-closed in both Phase 1 and Phase 2 without overwriting Decoy's index block or shredding blocks.

### 2.3 `B3`: Durability Flag, Batch Chunk Delete, Compact Catalog JSON & Signal Hygiene
1. **`write_synced_durable` (`crates/stronghold-store/src/lib.rs`):**
   - Add `pub fn write_synced_durable(path: &Path, bytes: &[u8]) -> Result<bool, StoreError>` returning `Ok(true)` when parent-directory `sync_all()` succeeds after `fs::rename` and `Ok(false)` when post-rename directory `sync_all()` fails (`write_synced` delegates to `write_synced_durable(path, bytes).map(|_| ())`).
   - Return `catalog_durable: bool` from `VaultCatalog::save_to_disk_durable` and surface `catalog_durable` in FFI `PutItem` and `StreamFinish` JSON responses.
2. **Compact `source_delete_pending` & Batch `delete_item` (`crates/stronghold-store/src/index.rs`):**
   - Annotate `VaultItemMeta.source_delete_pending` with `#[serde(default, skip_serializing_if = "is_false")]` so `false` items incur `0` extra bytes on `32 MiB`-ceiling catalogs upgraded from `v0.2.3`.
   - Update `VaultCatalog::delete_item` (and `delete_item_if_unchanged`) to save the updated catalog first and then invoke `shred_block_ids(store_dir, &removed.chunk_blocks)` in batch, returning `Ok(bool)` (`chunks_shredded_cleanly` — never returning `Err` after the catalog deletion has already committed on disk!), and surface `cleanup_incomplete: bool` in FFI responses. *(Note: the delete path exposes a single `chunks_shredded_cleanly` cleanup boolean rather than a separate directory-durability boolean.)*
3. **Cold-Boot Marker Hygiene & Full `sigaction` Preservation:**
   - In `try_read_duress_marker_block`, treat `.blk` files with `0 < file_len < 4096` or read I/O errors during marker probing as `CorruptAuthenticated` (fail-closed Primary fence), and re-seal recovered legacy `v2` pending markers into `v3` format on recovery.
   - In `crates/stronghold-ffi/src/key_arena.rs`, store full `libc::sigaction` structs (preserving `sa_mask` and honoring `SIG_IGN`), install the signal handler even if `mmap` falls back to `FALLBACK_KEY_ARENA`, and expose `key_arena_mlocked: bool` in `VaultStatus`.

---

## 3. Stage 2 — Android, iOS & Public Release Documentation Contracts

### 3.1 `B4`: Public Default (Copy on, Move off) & Hardened Android Transfer Policy
1. **Default Toggle (`StrongHoldViewModel.kt`):**
   - Initialize `moveIntoVaultEnabled: Boolean = false` (**Copy Into Vault by default**, 1-tap opt-in toggle to **Move Into Vault** on unlocked local imports).
2. **`CounterForensicTransferPolicy.kt` & `StrongHoldViewModel.kt` Hardening:**
   - Check `if (postSize != null && postSize >= 0L && streamedBytes != postSize)` **independently** of whether `declaredSize` is non-null.
   - Add `canAuthorizeDestructiveMoveIn(..., catalogDurable: Boolean?)`: require non-null `declaredSize >= 0`, `preLastModified`, `postSize >= 0`, `postLastModified`, `documentFlags`, and explicit `catalogDurable == true` (automatically downgrading to Copy with an explicit user notice whenever a provider omits size/timestamp/flag metadata or `catalogDurable` is `null`/`false`).
   - Capture `val moveRequested = _uiState.value.moveIntoVaultEnabled` at picker launch (`requestDocumentImport`), disable import launch buttons while `state.busy`, bump `uiEpoch` *before* `StrongHoldBridge.zeroizeNow()`, and re-query source `(SIZE, COLUMN_LAST_MODIFIED)` + verify `uiEpoch == startEpoch` **immediately before** invoking `DocumentsContract.deleteDocument` or `MediaStore.createDeleteRequest` (after full vault `BLAKE3` read-back completes).
   - Require an opened post-delete `ContentResolver.query` cursor with `cursor.count == 0` (or caught `FileNotFoundException` / `SecurityException` confirming non-existence) before clearing `source_delete_pending`; if `query` returns `null` or throws an unexpected exception, keep `source_delete_pending = true` (`"Original removal unconfirmed"`).
   - On `Move Out`, **hard-require `Os.fsync(descriptor.fileDescriptor)`** to succeed before read-back verification (retaining the vault item if `fsync` throws); acquire `openTruncatingWriteDescriptor` directly into `.use { pfd -> ... }` before any `uiEpoch` early-return; only attempt failed-export destination cleanup after target open/truncation begins; queue lock-interrupted Move In/Out warnings so they display on next unlock; and default unknown MIME types to `"bin"` (`0` title-token extension fallback) on both Android and iOS.

### 3.2 `B5`: Compose Dialog Inactivity Reset, Bounded Picker Grace & iOS `INFOPLIST_FILE`
1. **Android UI & Lifecycle (`StrongHoldApp.kt`, `StrongHoldViewModel.kt`, `CounterForensicLifecycle.kt`):**
   - Attach pointer/key interaction forwarding to Compose `AlertDialog` and `ModalBottomSheet` roots plus every editor `onValueChange` callback so active typing resets the `120 s` inactivity timer, and store Note/Credential editor draft fields in `StrongHoldViewModel` (`zeroized` on save, cancel, or lock).
   - Schedule a `60_000 ms` `Handler(Looper.getMainLooper())` expiry callback inside `CounterForensicLifecycle.beginSystemDocumentPickerFlow()` so backgrounded sessions whose picker grace expires without returning still lock and zeroize at `60 s`, and call `zeroizeAndResetSession()` inside `StrongHoldViewModel.onCleared()`.
2. **iOS Project & Lifecycle (`mobile/ios/project.yml`, `SplashBoardPrivacyShield.swift`, `StrongHoldViewModel.swift`):**
   - Remove `info: path: Info.plist` from `mobile/ios/project.yml` and set `INFOPLIST_FILE: Info.plist` under target `settings.base` so `xcodegen generate` uses our checked-in `Info.plist` (`NSFaceIDUsageDescription`, `UILaunchScreen`, `ITSAppUsesNonExemptEncryption`, version `0.2.5` / build `7`) verbatim without clobbering it.
   - Add a `60 s` expiry timestamp + background expiry timer to `SplashBoardPrivacyShield` (`beginSystemFilePickerGrace` / `endSystemFilePickerGrace`), clear grace on picker cancel, add `uiEpoch` checks across async continuations in `StrongHoldViewModel.swift`, and verify pre/post file size stability on iOS document imports.

### 3.3 `B6` (Docs): Honest Claims Ledger, Collaborator Bench Notes & Open Research
- **`README.md`:** Keep `Hello, World!` + Italian/English epigraph at top; place a clear **"Experimental Research PoC — Use Synthetic Test Data Only"** callout + **"Experimental Status & Known Limitations"** right below; qualify every storage/memory/duress statement with exact crash, `fscrypt`, FTL, and kernel (`4 KiB` kernel vs `16 KiB` ELF on `v0.2.3` `versionCode = 5`) context; add **"Notes From the Bench"** (personal first-person notes from **FireStarterNG**, **Antigravity**, **Claude**, and **GPT / Astra**) and **"Open Research Notes"** (summarizing the attested Pixel 9a `Titan M2` `Tag::USAGE_COUNT_LIMIT = 1` `[405]` `softwareEnforced` negative hardware finding and external `CTAP 2.1` / `Track Carry` follow-up questions).
- **Add `SECURITY.md` and `REPRODUCIBLE_BUILD.md`**, and align `AGENTS.md`, `SPEC-v0.1.0.md`, and `docs/FORENSIC_CHALLENGE_PROTOCOL.md` with the exact `v0.2.5` code and claims ledger.

---

## 4. Stage 3 — Verification Gates, `100%` APK ZIP-Entry Equivalence & CI Hardening

1. **`scripts/check-apk.sh`:**
   - Inspect `aapt2 dump xmltree "$apk" --file AndroidManifest.xml` to assert `debuggable` is absent/`false`, `testOnly` is absent/`false`, and `memtagMode` is `sync` (`0x2` / `2`).
   - When `UNSIGNED_REFERENCE_APK` is set (fail-closed if path missing; mandatory in `scripts/verify.sh` full mode and in CI) or `mobile/android/app/build/outputs/apk/release/app-release-unsigned.apk` is present, require a **separate unsigned** input (rejecting self-copies or already-signed APKs) and run an embedded `python3 -I -B` ZIP-entry digest comparator verifying `100%` identical entry set, uncompressed byte sizes, compression types, and SHA-256 digests across all packaged entries (`classes*.dex`, `AndroidManifest.xml`, `resources.arsc`, `res/**`, and `lib/{arm64-v8a,x86_64}/libstronghold_ffi.so`). Standalone inspection without an unsigned reference explicitly logs `apk-entry-equivalence NOT RUN`.
2. **`scripts/verify.sh`, `scripts/build-ios-dist.sh`, `scripts/check-ios-static.py`:**
   - In `scripts/verify.sh`: check `[[ ",${VERIFY_ALLOW_NOT_RUN:-}," == *",android-unit,"* ]]` *before* probing `ANDROID_HOME` so hosted Linux CI runners with pre-populated `ANDROID_HOME` (but no `cargo-ndk` in the Rust/Lean job) honor `VERIFY_ALLOW_NOT_RUN`; verify all `4` expected files in `dist/ios/` plus `(cd dist/ios && sha256sum -c SHA256SUMS)`; and require `${CHECK_RELEASE_CERT:-1} == 1`, empty `VERIFY_ALLOW_NOT_RUN`, `${CLEAN_ROOM_ALLOW_NO_DENYLIST:-0} != 1`, and empty inline `${CLEAN_ROOM_DENYLIST:-}` before stamping `.git/.verified-tree`.
   - In `scripts/build-ios-dist.sh`: resolve target directory via `cargo metadata --format-version 1 --no-deps` (respecting `CARGO_TARGET_DIR`) and `rm -rf dist/ios` before populating fresh archives.
   - In `scripts/check-ios-static.py`: add check + negative mutation self-test #8 asserting `mobile/ios/project.yml` sets `INFOPLIST_FILE: Info.plist` and does **not** contain a clobbering `info:` `path: Info.plist` block.
3. **Supply-Chain & Release Workflow Hardening (`gradle-wrapper.properties`, `.github/workflows/release-binaries.yml`):**
   - Add `distributionSha256Sum=31c55713e40233a8303827ceb42ca48a47267a0ad4bab9177123121e71524c26` to `mobile/android/gradle/wrapper/gradle-wrapper.properties`.
   - In `.github/workflows/release-binaries.yml`: fail closed on `refs/tags/v*` if `secrets.CLEAN_ROOM_DENYLIST` is empty (`CLEAN_ROOM_ALLOW_NO_DENYLIST=0` mandatory on release tags), and run `./scripts/check-clean-room.sh` in `ios-ipa` after packaging `dist/StrongHold-v${VER}.ipa`.
