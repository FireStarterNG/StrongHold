# Project StrongHold (`v0.2.4`)

**Post-Quantum, Dual-Key Counter-Forensic Local Vault for Investigative Journalists, Human-Rights Defenders, & High-Risk Civil Society**

- **License:** Dual `MIT OR Apache-2.0` ([LICENSE-MIT](LICENSE-MIT) / [LICENSE-APACHE](LICENSE-APACHE))
- **Platforms:** Android 14+ (`API 34+`: Google Pixel, Samsung Galaxy, **GrapheneOS** — `16 KiB` ELF page-aligned + `android:memtagMode="sync"` ARMv9 MTE, `versionCode = 6`, `adb install -r` in-place `v0.1.0 / v0.2.0 / v0.2.1 / v0.2.2 / v0.2.3 -> v0.2.4` backward-compatible) & iOS 17+ (Apple iPhone, build `6`)
- **Per-Item Capacity:** Up to **`2 GiB` (`2,048 MiB` / `2,147,483,648` B)** per encrypted file via **constant-RAM (`~8.04 MiB` per-chunk decode buffer pair) `4 MiB` binary chunk streaming** (`0` Base64 heap bloat, `0` import/viewer flash temp files), with verified Android **Move Into Vault** & **Move Out** and dual binary/decimal (`1.33 GiB (1.43 GB)`) + exact byte (`1,428,684,800 B`) inspection
- **Network Surface:** **`100%` Offline** (`0` `INTERNET` permissions, `0` WebViews, `0` Google Play Services / Firebase / telemetry SDKs)
- **Cryptographic Baseline:** **NIST `FIPS 203` `ML-KEM-768 + X25519`**, **NIST `FIPS 204` `ML-DSA-65 + Ed25519`**, **`XChaCha20-Poly1305`**, **`128 MiB` / `64 MiB` `Argon2id`** (zeroized scratchpad arena), **`HKDF-SHA-512`**, **`BLAKE3-256`**
- **Formal Assurance:** Machine-checked **Lean 4 (`4.36.0`)** conditional abstract-model security proofs + non-vacuity witnesses (`Audit.lean` kernel `collectAxioms` gate) in [`formal/`](formal/)

> ### Lab Evaluation Status, External Signing Custody, & Upgrading (`adb install -r`)
> - **Experimental Engineering & Forensic-Challenge Build:** `v0.2.4` (`versionCode = 6`) is an experimental engineering and laboratory forensic-evaluation release. Host-verified checks executed directly by `./scripts/verify.sh --force` on Linux cover Rust workspace formatting/lints, debug + `--release` unit/regression suites, Lean 4 kernel `collectAxioms` verification, Linux-side iOS Swift/FFI static contract & host-path archive audits, Android JVM unit tests, and Android `16 KiB` APK verification. Empirically validated on **GrapheneOS** (`Google Pixel 9a` / `tegu`, Tensor G4 `ARMv9.2-A` `MTE3`, `4 KiB` (`4096`) kernel page boot paired with `16 KiB` ELF segment alignment and `pageSizeCompat=0`), streaming `2 GiB` chunks maintains a `~8.04 MiB` per-chunk decode buffer pair (`14.47 MiB` allocated native heap under `hardened_malloc` + `MTE3`, `3.82 MiB` live ART heap, `0` SQLite files, `0` WebViews). Full macOS Xcode `.ipa` compilation runs on `macos-15` CI / macOS hosts, and empirical Cellebrite / GrayKey / Magnet AXIOM benchmarks require physical Android and iOS extraction hardware rigs per [`docs/FORENSIC_CHALLENGE_PROTOCOL.md`](docs/FORENSIC_CHALLENGE_PROTOCOL.md).
> - **Out-of-Tree Release Signing & In-Place Android Upgrades (`adb install -r`):** Release signing credentials reside strictly outside unattended build workspaces; unsigned `app-release-unsigned.apk` artifacts are aligned and signed out-of-tree via `zipalign -P 16 4` + `apksigner sign --v2-signing-enabled true --v3-signing-enabled true` under the pinned release certificate SHA-256 `23a3963fd8e21ba90b7564d68b973f8cb7eb4b2cc8d5b95caf02d8cb2d2c548d`. `adb install -r dist/stronghold-v0.2.4.apk` upgrades seamlessly in place across `v0.1.0` (`6f9e8aa`+), `v0.2.0`, `v0.2.1`, `v0.2.2`, `v0.2.3`, and `v0.2.4`. Automated engine format and migration compatibility tests cover `v0.2.0`..`v0.2.4` (retaining legacy `v2` duress marker recovery alongside `v3` `duress.marker.hdr.v3` 1-page headers, while scrubbing any interrupted legacy `v0.2.0` plaintext `store/duress.pending` file on upgrade). Any earlier pre-`6f9e8aa` prototype signed with a different key requires exporting items to `.shvault`, uninstalling the prototype, and installing `v0.2.4`.

---

## Why StrongHold Exists

When an investigative reporter, defense attorney, whistleblower, or human-rights researcher crosses a hostile checkpoint or has a phone seized, commercial forensic suites (**Cellebrite Inseyets / UFED**, **Magnet GrayKey**, and **Magnet AXIOM**) routinely acquire an **`AfterFirstUnlock` (`AFU`) Full File System + Keychain/Keystore extraction**—often aided by knowing or brute-forcing the phone's 4- or 6-digit OS lockscreen PIN.

Conventional encrypted mobile apps fail under `AFU` seizure or interactive coercion because they:
1. Store their database key directly inside the OS Keychain/Keystore (which unwraps automatically once the examiner enters the phone's lockscreen passcode),
2. Leave `SQLite format 3\0` headers, `-wal`/`-shm` journals, decrypted viewer temp files, soft-keyboard predictive caches, clipboard entries, and multitasking app-switcher snapshots scattered across flash, or
3. Force users to remember complex panic gestures under physical intimidation.

**StrongHold `v0.2.4`** addresses these failure modes simultaneously while strictly respecting mobile OS sandboxes (**StrongHold never invokes device-admin or factory-reset APIs and cannot brick a user's phone**), and upgrades `v0.1.0`..`v0.2.3` vaults seamlessly in place.

---

## Core Security Architecture

### 1. Dual-Key Hardware + Memorized Passphrase Custody (`K_hw || K_user`)
No vault decryption key is ever persisted on flash, in Android Keystore, or in iOS Keychain. Unlocking derives a 256-bit composite slot key strictly inside `zeroize`-managed Rust RAM:

```text
K_composite = HKDF-SHA-512(
    s_hw || Argon2id_{m, t, p}(K_user, slot_salt),
    slot_salt,
    "stronghold.composite.v1"
)
```

- **`s_hw` (Silicon-Gated Secret):** Wrapped by a non-exportable hardware key inside **Android StrongBox / TEE** (`AES-256-GCM` with versioned `v2` per-vault instance + alias AAD, `setUnlockedDeviceRequired(true)`, `setUserAuthenticationRequired(false)`) or **Apple Secure Enclave** (`secp256r1` ECIES, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `[.privateKeyUsage]` without `.userPresence`). Unwrapped 32-byte secrets cross the JSON FFI boundary transiently as base64 during provisioning/unlock while raw byte buffers and Rust KDF inputs are immediately zeroized.
- **`K_user` (Memorized UTF-8 Passphrase):** Never stored on the device; stretched through **`128 MiB` `Argon2id`** (`t = 3, p = 1`) by default, or **`64 MiB` `Argon2id`** (`t = 4, p = 1`) automatically on `<= 4 GiB` low-RAM devices, using a caller-owned `Zeroizing<Vec<argon2::Block>>` arena so the entire `128 MiB` / `64 MiB` scratchpad is zeroed before deallocation.
- **Simultaneous Compromise Necessity:** An offline NAND dump lacks `s_hw` (locked inside silicon). An `AFU` live extraction with the phone's known OS passcode can unwrap `s_hw`, **but still lacks `K_user`** and faces memory-hard `Argon2id` per guess.

### 2. Chameleon Single-Pool Storage & Two-Phase Silicon-First `"Any Biometric = Silent Duress"`
- **Crash-Consistent Headerless Pool (`store/manifest.bin` + `store/*.blk`):** Fixed `4096 B` headerless manifest with randomized slot ordering (`Slot 0` / `Slot 1`), uniform hardware aliases (`org.stronghold.vault.k0` and `org.stronghold.vault.k1`), and `4096 B`-paged `XChaCha20-Poly1305` blocks updated via atomic temp-file + `fsync` + `rename` + directory `fsync` (`write_synced`). Zero `SQLite format 3\0` headers and zero `-wal`/`-shm` journals (`100%` `#![forbid(unsafe_code)]` pure-Rust `ZeroizeOnDrop` in-RAM catalog).
- **Never Auto-Prompts Biometrics on Launch:** Opening StrongHold never automatically triggers Face ID or `BiometricPrompt`—preventing accidental self-wipes.
- **Two-Phase Silicon-First Duress & Hardware-Keyed Crash Recovery (Zero Panic UI):**
  1. **Phase 1 (Disguised Hardware-Keyed `<hex32>.blk` Crash Marker With `1`-Page `v3` Self-Authenticating Header Before Flash Shred):** Matching **either** the **Biometric Honey-Trap** (`BiometricPrompt` / `LAContext`) **or** the **Duress Passphrase / PIN** (`K_duress`) atomically writes a disguised `4096 B`-paged (`<= 4 MiB`) `store/<random_32_hex>.blk` crash-recovery record encrypted strictly under Decoy's surviving StrongBox/Secure Enclave hardware-wrapped slot secret: page `0` (`[0..4096]`) is a standalone `1`-page `DuressMarkerHeaderV3` block under `duress.marker.hdr.v3` (`total_pages = 1`), followed by `body_pages` (`>= 1`) pages of `DuressPendingRecord` (`version = 3`) under `duress.marker.hw.v2` (indistinguishable from `4096 B` chaff `.blk` files in `BFU` or `manifest.bin`-only offline dumps, with zero `duress.pending` filename) and returns `RotateAliasToChaff { alias_index, op_id }` (`duress_pending: true`) **before** opening `UnlockedSession` or shredding flash.
  2. **Silicon Key Destruction First & `O(1)` Cold-Boot Page-`0` Truncation Fencing:** The native Android/iOS shell verifies `op_id` is non-empty, deletes the Primary hardware key from StrongBox/TEE or Secure Enclave silicon, **verifies deletion succeeded**, mints a replacement chaff key under that alias, and immediately dispatches `confirm_duress_shred(op_id)`. If power is lost mid-duress, `init_storage` probes only `4,096 B` page `0` in `O(1)` against `duress.marker.hdr.v3` (retaining legacy `v2` fallback probing): whenever page `0` authenticates as a `v3` header, **any** truncation (even down to `4,096 B` on a `16+`-page marker), unaligned tail, corrupt body page, or header/body mismatch returns `CorruptAuthenticated` and engages a fail-closed cold-boot fence (`duress_pending: true`, blocking all Primary unlocks and Locked Quick-Drops with `Unauthorized`), deferring flash shredding until silicon key rotation is confirmed.
  3. **Phase 2 (`confirm_duress_shred`), Re-Sealed Crash Marker, Fail-Closed Post-Duress Catalog Guard, & Hardware-Backed Cryptographic Erasure:** Sweeps pending Decoy Quick-Drops (preserving any authenticated Decoy Quick-Drop envelopes and `ChunkedV2` chunks that could not be committed due to the `32 MiB` catalog bound, transient I/O, or `WIPE_EPOCH` abort) and atomically re-seals the `v3` crash marker `.blk` whenever Decoy's live block set grows. Atomically replaces `manifest.bin` via `temp + fsync + rename` (`write_synced`) with the Primary slot filled by CSPRNG chaff while installing **Decoy's** genuine `ML-KEM-768 + X25519` public key as the active Quick-Drop key (`shred_slot_and_set_qdrop_pk`). Executes best-effort `O(#blocks)` complement `.blk` shredding while keeping `marker_block_id` durable on disk until `write_chaff_blocks` completes, unlinks the marker `.blk` **last**, and seamlessly opens the Decoy Vault. While a *first* duress falls back to `VaultCatalog::new()` if Decoy's index block was damaged (never aborting under coercion), any *already-post-duress* vault (where `manifest.bin` already carries Decoy's Quick-Drop public key) propagates `StoreError::Io` and `StoreError::CatalogCapacityExceeded` fail-closed instead of silently resetting Decoy's lived-in catalog.

### 3. Full Post-Quantum Hybrid Cryptography, `2 GiB` Constant-RAM Binary Streaming, & Verified Android Move In / Move Out (`NIST FIPS 203` & `FIPS 204`)
- **Harvest-Now, Decrypt-Later (`HNDL`) Immunity:** Every symmetric cipher, KDF, and digest maintains a `>= 256-bit` classical / `>= 128-bit` quantum Grover floor.
- **Constant-RAM (`~8.04 MiB` Decode Pair) `2 GiB` Binary Chunk Streaming & SAF Stability Guard:** Direct binary JNI (`GetByteArrayRegion` / `SetByteArrayRegion`) and C-ABI (`stronghold_stream_write_chunk` / `stronghold_read_item_chunk`) stream files up to `2 GiB` (`2,048 MiB`) into `4 MiB` (`1,035 x 4096 B` `XChaCha20-Poly1305` page) `.blk` segments with `0` Base64 UTF-16 JSON expansion, `0` import flash temp files, incremental `BLAKE3-256` stream hashing (`stream_blake3_hex`), pre/post-read Android SAF `(SIZE, COLUMN_LAST_MODIFIED)` stability validation (`StreamAbort` on concurrent source mutation or truncation), out-of-lock `WIPE_EPOCH`-fenced and catalog-generation-bound `100%` AEAD + `BLAKE3` verification, and single-`fsync` batch chunk shredding (`shred_block_ids`) on abort, lock, or duress.
- **Verified Android `"Move Into Vault"` & `"Move Out"` (`0` Data-Loss Window, `0` Multi-GB `"rw"` Overwrite Scrubs):**
  - **Move Into Vault** (toggle ON by default for unlocked document/file/video imports on allowlisted local Android authorities `externalstorage.documents`, `downloads.documents`, and `media.documents`; strictly Copy-only for Locked Quick-Drop, EXIF-stripped Photos, `.shvault` archives, cloud/virtual SAF providers, and iOS): commits the streamed item with `source_delete_pending = true`, executes a mandatory `100%` vault AEAD + `BLAKE3` read-back check matching `stream_blake3_hex`, unlinks the local source via `NonCancellable` `DocumentsContract.deleteDocument` (with `MediaStore.getMediaUri` -> `MediaStore.createDeleteRequest` system confirmation fallback on `media.documents`, never performing multi-GB `"rw"` overwrite scrubs on copy-on-write flash), confirms URI absence, and clears `source_delete_pending` (or displays a persistent *"Original source not removed"* badge with a *"Mark resolved"* action if the OS prompt was declined).
  - **Move Out (Export & Shred Vault Copy)** (secondary to primary non-destructive **Export Copy**, restricted to allowlisted local Android destination authorities): writes decrypted chunks via `"rwt"` + `Os.fsync` using neutral `stronghold-export.<ext>` filenames (cleaning up partial files on any error/cancel/lock), re-opens the destination URI read-only to verify `100%` of written bytes through native JNI `BLAKE3`, checks `uiEpoch`, and invokes `revision_tag`-bound `DeleteItemIfUnchanged` so concurrent item updates or failed destination writes never lose data.
- **Zero-Unlock PQ Quick-Drop v1 & v2 (`ML-KEM-768 + X25519`):** Seal field notes, EXIF-stripped photos (`<= 64 MiB`), or multi-gigabyte video/archive dumps (`<= 2 GiB`, Copy-only so field sources remain untouched until unlocked review) into the vault **while Locked** using only its masked `1,216 B` `ML-KEM-768 + X25519` public key.
- **Quantum-Safe `.shvault` Dead-Drop Archives & Neutral Streaming File Export (Android & iOS):** Export items `<= 64 MiB` (or compartments) encrypted under `ML-KEM-768 + X25519` and signed with a dual **`ML-DSA-65 + Ed25519`** (`3,373 B`) signature, or stream-export decrypted files up to `2 GiB` using neutral `stronghold-export.<ext>` filenames (`"rwt"`/`"wt"` truncating SAF descriptors + partial-output cleanup on Android; per-operation `export-staging/<UUID>/stronghold-export.<ext>` subdirectory with `FileProtectionType.complete` and `isExcludedFromBackup = true` on iOS).

### 4. Five Sealed Mobile Forensic Side-Channels & `KeyArena` Crash/RAM Hardening
1. **Database & Journal Carving:** Pure-Rust volatile RAM catalog serialized into headerless `4096 B` AEAD pages (`0` SQLite files).
2. **Temp-File & Metadata Leaks:** Rust strips `EXIF`/GPS/XMP/ICC/comment segments from `JPEG`, `PNG`, and `WebP` images in RAM prior to encryption. Images and PDFs (`Os.memfd_create` + `PdfRenderer` on Android; `PDFDocument(data:)` on iOS) render strictly in RAM with **`0` temp files on flash**.
3. **Multitasking Switcher Snapshots & Clipboard:** `FLAG_SECURE` before `setContent` on Android + synchronous `willResignActiveNotification` blackout curtain before `SplashBoard` capture on iOS; sensitive clipboards auto-expire at `20 s` and scrub immediately on `onStop` / `willResignActive` / `zeroize`.
4. **Soft-Keyboard Predictive Caches:** Built-in Fisher-Yates CSPRNG **Zero-Cache Scrambled Keypad** bypassing OS IMEs, plus `IME_FLAG_NO_PERSONALIZED_LEARNING` + `TYPE_TEXT_FLAG_NO_SUGGESTIONS` intercepted across all Android text inputs and strict no-autocorrect on iOS.
5. **Live-Snatch, USB Tether, & Fatal-Signal / Swap / Core-Dump RAM Hardening (`KeyArena` + Synchronous ARM MTE):**
   - Active `32 B` symmetric session keys (`UnlockedSession.vmk`, `PendingDuressState` keys, and `ActiveUploadStream` `DEK`s) are split via XOR shares (`ArenaProtectedKey32`) against a `16,384 B` (`16 KiB` = `512 × 32 B`) `mmap` `KeyArena` protected with best-effort `mlock` (preventing compressed swap / paging leaks) and `MADV_DONTDUMP` (excluding key shares from kernel core dumps), atomically zeroed on `zeroize_global_engine()` and via an async-signal-safe `SA_SIGINFO | SA_ONSTACK` `sigaction` hook on `SIGSEGV`, `SIGBUS`, and `SIGABRT` paired with `<application android:memtagMode="sync">` synchronous hardware ARMv9 Memory Tagging (`MTE`) on supported Android devices.
   - `CounterForensicLifecycle`, SAF picker grace windows, and the `120 s` inactivity timer live inside `StrongHoldViewModel` (`applicationContext`) with `configChanges` rotation handling so orientation/foldable transitions never interrupt multi-GB streams, while dynamic `USB_STATE` / `ADB_ENABLED` attach fires immediate `zeroizeNow()` and pre-existing USB tethering displays a prominent Lock-Screen *"USB connection detected"* warning banner.

### 5. Operational & Forensic Scope Notes
1. **Move Into Vault Filesystem & NAND Remap Disclosure:** Unlinking an original plaintext file via **Move Into Vault** removes live directory entries and `MediaStore` rows against logical and `AfterFirstUnlock` (`AFU`) file-tree extraction, **but** prior plaintext writes made outside StrongHold remain subject to the host OS `fscrypt` policy, `MediaProvider` SQLite `-wal` history, and NAND Flash Translation Layer (`FTL`) wear-leveling remap pools (StrongHold therefore intentionally avoids ineffective multi-GB `"rw"` userspace stream overwrites on copy-on-write flash). High-risk captures should still originate directly in volatile RAM or encrypted storage whenever possible.
2. **Pre-Duress Block-Count Histogram:** While every `.blk` file consists strictly of headerless `4096 B`-aligned `XChaCha20-Poly1305` pages (`>= 7.98 bits/byte` Shannon entropy, `0` magic bytes), multi-chunk `4 MiB` `.blk` clusters from large Primary files are visible on a *pre-duress* filesystem snapshot (`Image_t0`). Full free-space chaff padding is outside `v0.2.x` scope; once duress executes, post-duress `Image_t1` unlinks all Primary chunks.
3. **`.shvault` Dual-Signature Semantics:** `.shvault` archives verify a dual `ML-DSA-65 + Ed25519` signature against the archive's embedded `sender_verifying_key` for quantum-safe tamper and integrity protection; authenticating a specific human or device sender requires out-of-band key/fingerprint comparison.
4. **Upgrade Verification Scope:** Engine format and migration compatibility are verified by automated tests across `v0.2.0`..`v0.2.4` (`v2` and `v3` hardware-keyed `.blk` duress markers and legacy catalogs without `source_delete_pending` / `revision_tag`, while scrubbing any interrupted legacy `v0.2.0` plaintext `store/duress.pending` file on upgrade).

---

## Repository Structure

```text
project-stronghold/
├── Cargo.toml                     # Rust 2024 workspace (v0.2.4, MSRV 1.88, release panic = "unwind")
├── rust-toolchain.toml            # Pinned 1.100.0 Rust toolchain (clippy, rustfmt)
├── SPEC-v0.1.0.md                 # Full v0.1.0 baseline + v0.2.0..v0.2.4 streaming & audit hardening specification
├── SPEC-v0.2.4.md                 # v0.2.4 KeyArena mlock/signal wipe, v3 marker header, & Move In/Out specification
├── docs/
│   └── FORENSIC_CHALLENGE_PROTOCOL.md  # Cellebrite / GrayKey / Magnet AXIOM lab test protocol
├── crates/
│   ├── stronghold-crypto/         # Argon2id (zeroized arena), HKDF-SHA-512, XChaCha20-Poly1305, ML-KEM-768+X25519, ML-DSA-65+Ed25519
│   ├── stronghold-store/          # Crash-safe write_synced, 4096 B manifest/pages, symmetric 32 MiB catalog & revision_tag, best-effort shredder
│   ├── stronghold-core/           # v3 1-page duress marker header, ArenaProtectedKey32 XOR shares, post-duress catalog guard, stream BLAKE3
│   └── stronghold-ffi/            # Unwind-safe C-ABI (iOS), KeyArena mmap/mlock/MADV_DONTDUMP + fatal-signal wipe, & UTF-16/binary/BLAKE3 JNI
├── mobile/
│   ├── android/                   # Jetpack Compose app (versionCode 6, memtagMode="sync", Move In/Out, ViewModel lifecycle, 16 KiB aligned)
│   │   └── app/src/main/java/org/stronghold/vault/
│   │       ├── CounterForensicLifecycle.kt
│   │       ├── CounterForensicTransferPolicy.kt
│   │       ├── HardwareEnclaveCustody.kt
│   │       ├── InRamDocumentViewer.kt
│   │       ├── MainActivity.kt
│   │       ├── StrongHoldBridge.kt
│   │       └── StrongHoldViewModel.kt
│   └── ios/                       # SwiftUI @main app + XcodeGen project.yml (build 6, dual GiB/GB sizes, per-UUID .complete export staging)
├── formal/                        # Lean 4 (4.36.0) conditional model proofs, non-vacuity witnesses, & Audit.lean kernel gate
├── scripts/                       # verify.sh (--fast/--force + .verified-tree), check-clean-room.sh, check-apk.sh, check-ios-static.py, audit-native.py
└── .github/
    └── workflows/
        └── release-binaries.yml   # Ubuntu (.apk + MSRV + Lean Audit.lean) & macOS-15 (.ipa) CI pipeline
```

---

## Building & Verifying From Source

### 1. Run the Unified Verification Gate (`scripts/verify.sh`)
Runs version parity (`0.2.4` / build `6`), `rustfmt`, `clippy --all-targets --locked -D warnings`, debug + `--release` Rust test suites (`2 GiB` / `4 MiB` binary chunk streaming, `KeyArena` `mlock`/`MADV_DONTDUMP` + fatal-signal wipe, `v3` `1`-page duress marker header truncation fencing + `v2` fallback, post-duress Decoy catalog fail-closed I/O/capacity guards, `stream_blake3_hex` + `source_delete_pending` + `revision_tag`-bound `DeleteItemIfUnchanged`, JNI streaming `BLAKE3`, and `--release` FFI panic-unwind isolation), Linux-side iOS Swift/FFI static contract audits (`scripts/check-ios-static.py`), full-APK + full-Git-history clean-room/host-path scans (`scripts/check-clean-room.sh`), Lean 4 kernel `collectAxioms` verification, and native binary / Android APK `16 KiB` audits:
```bash
./scripts/verify.sh --force
```
Activate the local pre-commit guardrail (`scripts/verify.sh --fast`, deduplicated via `.git/.verified-tree` scratch-index tree hashing):
```bash
git config --local core.hooksPath .githooks
```

### 2. Machine-Check Lean 4 Formal Security Models (`formal/`)
Requires [Elan / Lean `4.36.0`](https://lean-lang.org/):
```bash
cd formal
lake build
lake env lean Audit.lean
```
Verifies all four conditional abstract-model modules (`CompositeKeySecurity`, `PqHybridCombiners`, `DuressAutomaton`, and `SandboxSafety`) plus non-vacuity witnesses, rejecting any theorem or helper depending on axioms outside `[propext, Classical.choice, Quot.sound]`. *(See [`SPEC-v0.1.0.md §8`](SPEC-v0.1.0.md) for modeled assumptions and scope.)*

### 3. Build & Sign Android Release APK (`mobile/android`)
Requires JDK 21, Android SDK 36, genuine Android NDK `27.0.12077973`, and `cargo-ndk 4.1.2`. Unattended builds emit `app-release-unsigned.apk` and run JVM unit tests; production release signing runs out-of-tree via `zipalign -P 16` + `apksigner` (`v2 + v3`):
```bash
cd mobile/android
./gradlew testDebugUnitTest assembleRelease --no-daemon
cd ../..
# Out-of-tree release signing custody (outside unattended build environments):
zipalign -f -P 16 4 mobile/android/app/build/outputs/apk/release/app-release-unsigned.apk dist/stronghold-v0.2.4-aligned.apk
apksigner sign --v2-signing-enabled true --v3-signing-enabled true --ks /path/to/stronghold-release.jks \
  --out dist/stronghold-v0.2.4.apk dist/stronghold-v0.2.4-aligned.apk
scripts/check-apk.sh dist/stronghold-v0.2.4.apk
```

### 4. Build iOS Static Libraries & Sideloadable `.ipa` (`mobile/ios`)
Cross-compile path-remapped Rust static libraries for physical iPhone (`aarch64-apple-ios`) and Simulator (`aarch64-apple-ios-sim`):
```bash
SEP=$(printf '\x1f')
CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${PWD}=/stronghold${SEP}--remap-path-prefix=${HOME}/.cargo=/cargo${SEP}--remap-path-prefix=${HOME}/.rustup=/rustup" \
  cargo rustc --release --locked -p stronghold-ffi --target aarch64-apple-ios --crate-type staticlib
CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${PWD}=/stronghold${SEP}--remap-path-prefix=${HOME}/.cargo=/cargo${SEP}--remap-path-prefix=${HOME}/.rustup=/rustup" \
  cargo rustc --release --locked -p stronghold-ffi --target aarch64-apple-ios-sim --crate-type staticlib
```
On macOS 15+ with Xcode 16+ and `xcodegen` (automated in [`.github/workflows/release-binaries.yml`](.github/workflows/release-binaries.yml)):
```bash
cd mobile/ios
xcodegen generate
xcodebuild -project StrongHold.xcodeproj -scheme StrongHold -configuration Release -sdk iphoneos CODE_SIGNING_ALLOWED=NO build
```

---

## Empirical Forensic Evaluation

Accredited digital forensics laboratories evaluating StrongHold against **Cellebrite Inseyets / UFED**, **GrayKey**, and **Magnet AXIOM** should follow the standardized three-run benchmark in [`docs/FORENSIC_CHALLENGE_PROTOCOL.md`](docs/FORENSIC_CHALLENGE_PROTOCOL.md).

## License

Dual-licensed under either of:
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))
- **MIT License** ([LICENSE-MIT](LICENSE-MIT))

at your option.
