# Project StrongHold (`v0.2.5`)

**Experimental Post-Quantum, Dual-Key Local Vault Proof of Concept for Android (`GrapheneOS` / Pixel / Galaxy) & iOS**

`Hello, World!` — in tribute to the first line of code every beginner writes. This repository is mine.

This proof of concept started with a little Italian *ingenuità*. We’re hoping it translates into English as *ingenuity*. [Lean 4](formal/) has yet to verify the translation.

> *Un po’ d’ingenuità per provarci, un po’ d’ingegno per riuscirci, e abbastanza umiltà per lasciarsi correggere.*

Corrections to the code, the assumptions, and the translation are all welcome.

> **Experimental Research PoC — Use Synthetic Test Data Only.** StrongHold has **not** undergone an independent commercial cryptographic audit or an accredited commercial forensic-extraction lab test, and the iOS target has not yet been executed on a physical iPhone. Do **not** rely on this software for personal safety or to hold the only copy of irreplaceable files ([`SECURITY.md`](SECURITY.md)).

- **License:** Dual `MIT OR Apache-2.0` ([LICENSE-MIT](LICENSE-MIT) / [LICENSE-APACHE](LICENSE-APACHE))
- **Platform Targets:** Android 14+ (`API 34`, `targetSdk = 36`, `versionCode = 7`: `16 KiB` ELF page-aligned + `android:memtagMode="sync"` ARMv9 MTE; exercised on a GrapheneOS Google Pixel 9a) & iOS 17+ (build `7`, cross-compiled & CI-packaged; not yet executed on physical iPhone hardware)
- **Per-Item Capacity & Transfer Default:** Up to **`2 GiB` (`2,048 MiB` / `2,147,483,648` B)** per encrypted file via **`4 MiB` binary chunk streaming** (`~8.04 MiB` per-chunk decode buffer pair measured on `v0.2.3`). **Android copies imports by default (`Move Into Vault` starts off** until explicitly opted in on eligible local providers), with dual binary/decimal (`1.33 GiB (1.43 GB)`) + exact byte (`1,428,684,800 B`) inspection
- **Network Surface:** Offline design (`0` `android.permission.INTERNET` permissions in the Android manifest; `0` WebViews or telemetry SDKs linked in project sources; manifest checks do not evaluate external SAF providers or iOS OS services)
- **Cryptographic Components:** **`ML-KEM-768 + X25519`** (`NIST FIPS 203` + ECDH hybrid), **`ML-DSA-65 + Ed25519`** (`NIST FIPS 204` + EdDSA hybrid), **`XChaCha20-Poly1305`**, **`128 MiB` / `64 MiB` `Argon2id`** (zeroized scratchpad arena), **`HKDF-SHA-512`**, **`BLAKE3-256`** *(algorithm names describe the implementation design and imply no product certification)*
- **Formal Models:** Machine-checked **Lean 4 (`4.36.0`)** conditional abstract-model security proofs + non-vacuity witnesses (`Audit.lean` kernel `collectAxioms` gate) in [`formal/`](formal/)

## Experimental Status & Known Limitations

StrongHold `v0.2.5` (`versionCode = 7`) is published as an open-source engineering experiment and proposed forensic-challenge baseline ([`SECURITY.md`](SECURITY.md)):

1. **No External Audit or Commercial Extraction-Bench Certification:** StrongHold has **not** yet been audited by an independent cryptography firm or tested on a Cellebrite Inseyets / UFED or Magnet GrayKey extraction rig. Proposed replication procedures for accredited labs are published in [`docs/FORENSIC_CHALLENGE_PROTOCOL.md`](docs/FORENSIC_CHALLENGE_PROTOCOL.md).
2. **Verification Scope & Untested Physical iOS Runtime:** The full Linux gate (`./scripts/verify.sh --force`) checks Rust formatting/lints, debug + `--release` unit and multi-threaded concurrency tests, Lean `4.36.0` `collectAxioms` abstract-model proofs, Android JVM transfer-policy unit tests, `100%` per-ZIP-entry equivalence (`433 / 433` entries) between a **separately built** `app-release-unsigned.apk` and the signed release APK (`scripts/check-apk.sh`), Linux-side iOS Swift/FFI static contracts (`scripts/check-ios-static.py`), and cross-compiled `dist/ios/*.a` archives (`scripts/build-ios-dist.sh`). macOS CI (`.github/workflows/release-binaries.yml`) compiles the SwiftUI app and packages an unsigned `.ipa`, **but the iOS app has not yet been executed on a physical iPhone** ([`REPRODUCIBLE_BUILD.md`](REPRODUCIBLE_BUILD.md)).
3. **Copy Default, Opt-In `Move Into Vault`, & Pre-Import Storage Remnants:** Android defaults to **Copy** (**Move Into Vault** starts **off**). When opted in on eligible local providers with complete pre/post size, timestamp, flag, and `catalogDurable == true` confirmations, `Move Into Vault` requests source deletion *after* `100%` vault AEAD + `BLAKE3` read-back verification (subject to OS/provider `fsync` truthfulness). Provider deletion cannot scrub prior flash-translation-layer (`FTL`) wear-leveling pages, `fscrypt` caches, thumbnails, backups, or external `MediaProvider` `SQLite` `-wal` frames created outside StrongHold.
4. **Active-Unlock Compromise Out of Scope:** Malware or a physical attacker with live kernel, root, or debugger control while the vault is open is outside the threat model of any local user-space application.
5. **Device Telemetry Scope & Offline Signing Custody:** Earlier streaming memory figures (`~8.04 MiB` per-chunk decode buffer pair, `14.47 MiB` allocated native heap under GrapheneOS `hardened_malloc` + synchronous `MTE3`, `3.82 MiB` live ART heap) were measured on **`v0.2.3` (`versionCode = 5`)** on a GrapheneOS Google Pixel 9a (`tegu`, `4 KiB` kernel page boot with `16 KiB` ELF alignment and on-device `pageSizeCompat=0`). A separate `v0.2.5` (`versionCode = 7`) GrapheneOS Pixel 9a smoke run (with `Native code debugging: Blocked`, `WebView JIT: Disabled`, `Dynamic code loading: Restricted`, and `OTHER_SENSORS` denied) reported process totals of `VmLck: 16 kB` (`KeyArena` size) and `VmSwap: 26,072 kB`, settling to `17.44 MiB` allocated native heap and `2.72 MiB` live ART heap (`0` crashes); point-in-time `/proc/<pid>/status` totals do not identify individual swapped page contents. Production release signing keys remain strictly offline outside CI (`zipalign -P 16 4` + `apksigner` `v2 + v3` under pinned certificate SHA-256 `23a3963fd8e21ba90b7564d68b973f8cb7eb4b2cc8d5b95caf02d8cb2d2c548d`, while CI uses an ephemeral test key). Automated engine format-migration tests cover selected `v0.2.0`..`v0.2.5` catalog and marker layouts.

---

## Motivation & Experimental Scope

We wanted to explore how far a mobile user-space vault design can go against **`AfterFirstUnlock` (`AFU`) Full File System + Keychain/Keystore extractions** (where a device's 4- or 6-digit lockscreen PIN is known, brute-forced, or coerced), and document honestly where OS storage layers, flash hardware, and human usability set hard limits.

Specifically, StrongHold explores defenses against three recurring local-storage failure modes while staying strictly within normal mobile OS sandboxes (**never invoking device-admin or factory-reset APIs**):
1. Wrapping a database master key solely inside OS Keychain/Keystore (which unwraps once the phone's lockscreen passcode is entered in `AFU` state),
2. Leaving `SQLite format 3\0` headers, `-wal`/`-shm` journals, decrypted viewer temp files, soft-keyboard predictive caches, clipboard entries, or app-switcher snapshots inside the app sandbox, and
3. Relying on visible panic gestures under interactive coercion.

We welcome independent attempts to reproduce our measurements or break our assumptions using synthetic test data.

---

## Core Security Architecture

*The sections below describe intended design behavior under stated cryptographic and platform assumptions. Host unit tests and abstract-model Lean proofs do not certify physical silicon behavior.*

### 1. Dual-Key Hardware + Memorized Passphrase Custody (`K_hw || K_user`)
No vault decryption key is persisted on flash, in Android Keystore, or in iOS Keychain. Unlocking derives a 256-bit composite slot key inside `zeroize`-managed Rust RAM:

```text
K_composite = HKDF-SHA-512(
    s_hw || Argon2id_{m, t, p}(K_user, slot_salt),
    slot_salt,
    "stronghold.composite.v1"
)
```

- **`s_hw` (Silicon-Gated Secret):** Wrapped by a non-exportable hardware key inside **Android StrongBox / TEE** (`AES-256-GCM` with versioned `v2` per-vault instance + alias AAD, `setUnlockedDeviceRequired(true)`, `setUserAuthenticationRequired(false)`) or **Apple Secure Enclave** (`secp256r1` ECIES, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `[.privateKeyUsage]` without `.userPresence`). Unwrapped 32-byte secrets cross the JSON FFI boundary transiently as base64 during provisioning/unlock while raw byte buffers and Rust KDF inputs are immediately zeroized.
- **`K_user` (Memorized UTF-8 Passphrase):** Never stored on the device; stretched through **`128 MiB` `Argon2id`** (`t = 3, p = 1`) by default, or **`64 MiB` `Argon2id`** (`t = 4, p = 1`) automatically on `<= 4 GiB` low-RAM devices, using a caller-owned `Zeroizing<Vec<argon2::Block>>` arena so the `128 MiB` / `64 MiB` scratchpad is zeroed before deallocation.
- **Modeled Assumption:** Under the dual-key model, an offline flash dump lacks `s_hw` (gated by silicon), while an `AFU` acquisition that unwraps `s_hw` via the OS passcode still lacks `K_user` and faces memory-hard `Argon2id` per guess. Real-device guarantees depend on the underlying hardware keystore implementation.

### 2. Chameleon Single-Pool Storage & Two-Phase Silicon-First `"Any Biometric = Silent Duress"`
- **Crash-Consistent Headerless Pool (`store/manifest.bin` + `store/*.blk`):** Fixed `4096 B` headerless manifest with randomized slot ordering (`Slot 0` / `Slot 1`), uniform hardware aliases (`org.stronghold.vault.k0` and `org.stronghold.vault.k1`), and `4096 B`-paged `XChaCha20-Poly1305` blocks updated via atomic temp-file + `fsync` + `rename` + directory `fsync` (`write_synced` / `write_synced_durable`, verifying existing on-disk catalog page `0` under `vmk` prior to overwrite). Zero `SQLite format 3\0` headers and zero `-wal`/`-shm` journals (`100%` `#![forbid(unsafe_code)]` pure-Rust `ZeroizeOnDrop` in-RAM catalog).
- **Never Auto-Prompts Biometrics on Launch:** Opening StrongHold never automatically triggers Face ID or `BiometricPrompt`—preventing accidental self-wipes.
- **Two-Phase Silicon-First Duress & Hardware-Keyed Crash Recovery (Zero Panic UI):**
  1. **Phase 1 (Disguised Hardware-Keyed `<hex32>.blk` Crash Marker With `1`-Page `v3` Self-Authenticating Header Before Flash Shred):** Matching **either** the **Biometric Honey-Trap** (`BiometricPrompt` / `LAContext`) **or** the **Duress Passphrase / PIN** (`K_duress`) writes a disguised `4096 B`-paged (`<= 4 MiB`) `store/<random_32_hex>.blk` crash-recovery record encrypted strictly under Decoy's surviving StrongBox/Secure Enclave hardware-wrapped slot secret: page `0` (`[0..4096]`) is a standalone `1`-page `DuressMarkerHeaderV3` block under `duress.marker.hdr.v3` (`total_pages = 1`), followed by `body_pages` (`>= 1`) pages of `DuressPendingRecord` (`version = 3`) under `duress.marker.hw.v2` (with zero `duress.pending` filename) and returns `RotateAliasToChaff { alias_index, op_id }` (`duress_pending: true`) **before** opening `UnlockedSession` or shredding flash.
  2. **Silicon Key Destruction First & `O(1)` Cold-Boot Page-`0` Truncation Fencing:** The native Android/iOS shell verifies `op_id` is non-empty, deletes the Primary hardware key from StrongBox/TEE or Secure Enclave silicon, **verifies deletion succeeded**, mints a replacement chaff key under that alias, and immediately dispatches `confirm_duress_shred(op_id)`. If power is lost mid-duress, `init_storage` probes `4,096 B` page `0` in `O(1)` against `duress.marker.hdr.v3` (retaining legacy `v2` fallback probing and re-sealing recovered `v2` markers to `v3`): whenever page `0` authenticates as a `v3` header—or a `.blk` remnant is `< 4096 B` / unreadable during probing—any truncation, unaligned tail, corrupt body page, or header/body mismatch returns `CorruptAuthenticated` and engages a fail-closed cold-boot fence (`duress_pending: true`, blocking Primary unlocks and Locked Quick-Drops with `Unauthorized`), deferring flash shredding until silicon key rotation is confirmed.
  3. **Phase 2 (`confirm_duress_shred`), Pre-Encrypted Empty-Decoy Recovery, Fail-Closed Post-Duress Catalog Guard, & Hardware-Backed Cryptographic Erasure:** Sweeps pending Decoy Quick-Drops (preserving authenticated Decoy Quick-Drop envelopes and `ChunkedV2` chunks that could not be committed due to the `32 MiB` catalog bound, transient I/O, or `WIPE_EPOCH` abort) and re-seals the `v3` crash marker `.blk` whenever Decoy's live block set grows. Replaces `manifest.bin` via `temp + fsync + rename` (`write_synced`) with the Primary slot filled by CSPRNG chaff while installing **Decoy's** `ML-KEM-768 + X25519` public key as the active Quick-Drop key (`shred_slot_and_set_qdrop_pk`). Executes best-effort `O(#blocks)` complement `.blk` shredding while keeping `marker_block_id` durable on disk until `write_chaff_blocks` completes, unlinks the marker `.blk` **last**, and opens the Decoy Vault. While a *first* duress falls back to `VaultCatalog::new()` and embeds a pre-encrypted `1`-page (`4096 B`) `repair_decoy_index_paged` block in the marker so cold-boot recovery succeeds without needing Decoy's passphrase in RAM, any *already-post-duress* vault propagates **every** `VaultCatalog::load_from_disk` error (`Io`, `CatalogCapacityExceeded`, `CorruptFormat`, `Crypto`) fail-closed instead of overwriting Decoy's catalog.

### 3. Post-Quantum Hybrid Cryptography, `2 GiB` Constant-RAM Binary Streaming, & Android Transfers
- **Harvest-Now, Decrypt-Later (`HNDL`) Resistance:** Symmetric encryption (`XChaCha20-Poly1305`) and key derivation (`HKDF-SHA-512`, `Argon2id`) use `256-bit` keys (`128-bit` generic Grover search floor); `BLAKE3-256` provides `256-bit` classical preimage and `128-bit` classical collision resistance; asymmetric paths pair `ML-KEM-768 + X25519` and `ML-DSA-65 + Ed25519`.
- **Constant-RAM (`~8.04 MiB` Decode Pair Measured on `v0.2.3`) `2 GiB` Binary Chunk Streaming & SAF Stability Guard:** Direct binary JNI (`GetByteArrayRegion` / `SetByteArrayRegion`) and C-ABI (`stronghold_stream_write_chunk` / `stronghold_read_item_chunk`) stream files up to `2 GiB` (`2,048 MiB`) into `4 MiB` (`1,035 x 4096 B` `XChaCha20-Poly1305` page) `.blk` segments with `0` Base64 UTF-16 JSON expansion, `0` import flash temp files, incremental `BLAKE3-256` stream hashing (`stream_blake3_hex`), independent pre-read and post-read `(SIZE, COLUMN_LAST_MODIFIED)` byte-length stability validation (`StreamAbort` on concurrent source mutation or truncation), out-of-lock `WIPE_EPOCH`-fenced and catalog-generation-bound `100%` AEAD + `BLAKE3` verification, and single-`fsync` batch chunk shredding (`shred_block_ids`) on abort, lock, or duress.
- **Safe-Default Copy & Opt-In Android `"Move Into Vault"` / `"Move Out"` (Read-Back Verified Prior to Source Unlink or Catalog Delete, Subject to OS/Provider `fsync` Truthfulness):**
  - **Move Into Vault starts off (Copy is the default).** Users may opt in via a 1-tap toggle for unlocked document/file/video imports on allowlisted local Android authorities (`externalstorage.documents`, `downloads.documents`, and `media.documents`); imports stay Copy-only for Locked Quick-Drop, EXIF-stripped Photos, `.shvault` archives, cloud/virtual SAF providers, providers omitting size/timestamp/flag metadata, missing or `false` `catalogDurable` parent-directory sync confirmation, and on iOS. When authorized, Move Into Vault commits the streamed item with `source_delete_pending = true`, executes a `100%` vault AEAD + `BLAKE3` read-back check matching `stream_blake3_hex`, re-queries source `(SIZE, COLUMN_LAST_MODIFIED)` and verifies `uiEpoch` immediately before calling `DocumentsContract.deleteDocument` (or `MediaStore.createDeleteRequest` on `media.documents`), requires an opened `0`-row cursor or confirmed not-found exception before clearing `source_delete_pending`, and retains a visible *"Original source not removed"* badge whenever unlink is declined, interrupted, or unconfirmed.
  - **Move Out (Export & Shred Vault Copy)** (secondary to primary non-destructive **Export Copy**, restricted to allowlisted local Android destination authorities): writes decrypted chunks via truncating descriptors (`"rwt"`/`"wt"`) using MIME-only neutral `stronghold-export.<ext>` filenames (defaulting unknown MIME types strictly to `stronghold-export.bin`), hard-requires `Os.fsync` to succeed before read-back, re-opens the destination URI read-only to verify `100%` of written bytes through native JNI `BLAKE3` prior to catalog delete (subject to OS/provider `fsync` truthfulness), checks `uiEpoch`, and invokes `revision_tag`-bound `DeleteItemIfUnchanged`.
- **Zero-Unlock PQ Quick-Drop v1 & v2 (`ML-KEM-768 + X25519`):** Seal field notes, EXIF-stripped photos (`<= 64 MiB`), or large video/archive files (`<= 2 GiB`, Copy-only so external sources remain untouched until unlocked review) into the vault **while Locked** using only its masked `1,216 B` `ML-KEM-768 + X25519` public key.
- **`.shvault` Dead-Drop Archives & Neutral Streaming File Export (Android & iOS):** Export items `<= 64 MiB` (or compartments) encrypted under `ML-KEM-768 + X25519` and signed with a dual **`ML-DSA-65 + Ed25519`** (`3,373 B`) signature, or stream-export decrypted files up to `2 GiB` using neutral MIME-derived `stronghold-export.<ext>` (`stronghold-export.bin` fallback) filenames (`"rwt"`/`"wt"` truncating SAF descriptors + post-open partial-output cleanup on Android; per-operation `export-staging/<UUID>/stronghold-export.<ext>` subdirectory with `FileProtectionType.complete` and `isExcludedFromBackup = true` on iOS).

### 4. Five Addressed Mobile Storage & UI Side-Channels + Seqlock-Fenced `KeyArena`
1. **Database & Journal Carving:** Pure-Rust volatile RAM catalog serialized into headerless `4096 B` AEAD pages (`0` SQLite files inside StrongHold's sandbox).
2. **Temp-File & Metadata Leaks:** Rust strips `EXIF`/GPS/XMP/ICC/comment segments from `JPEG`, `PNG`, and `WebP` images in RAM prior to encryption. Images and PDFs (`Os.memfd_create` + `PdfRenderer` on Android; `PDFDocument(data:)` on iOS) render in RAM without writing decrypted viewer temp files to flash.
3. **Multitasking Switcher Snapshots & Clipboard:** `FLAG_SECURE` before `setContent` on Android + synchronous `willResignActiveNotification` blackout curtain before `SplashBoard` capture on iOS; sensitive clipboards auto-expire at `20 s` and scrub on `onStop` / `willResignActive` / `zeroize`.
4. **Soft-Keyboard Predictive Caches:** Built-in Fisher-Yates CSPRNG **Zero-Cache Scrambled Keypad** bypassing OS IMEs, plus `IME_FLAG_NO_PERSONALIZED_LEARNING` + `TYPE_TEXT_FLAG_NO_SUGGESTIONS` across Android text inputs and no-autocorrect on iOS.
5. **Live-Snatch, USB Tether, & Fatal-Signal / Swap / Core-Dump RAM Hardening (`KeyArena` Seqlock + Synchronous ARM MTE):**
   - Active `32 B` symmetric session keys (`UnlockedSession.vmk`, `PendingDuressState` keys, and `ActiveUploadStream` `DEK`s) are split via XOR shares (`ArenaProtectedKey32`) against a `16,384 B` (`16 KiB` = `512 × 32 B`) `mmap` `KeyArena` protected with best-effort `mlock` (reported via `key_arena_mlocked`) and `MADV_DONTDUMP` (excluding key shares from kernel core dumps), cleared via **seqlock-fenced byte-wise `AtomicU8` zeroization** (`WIPE_GENERATION` + `WIPES_IN_PROGRESS` `SeqCst` generation checks preventing torn share reads across concurrent wipes) on `zeroize_global_engine()` and via an async-signal-safe `SA_SIGINFO | SA_ONSTACK` `sigaction` hook on `SIGSEGV`, `SIGBUS`, and `SIGABRT` paired with `<application android:memtagMode="sync">` synchronous hardware ARMv9 Memory Tagging (`MTE`) on supported Android devices.
   - `CounterForensicLifecycle`, timer-bounded `60 s` SAF/Files picker grace windows, Compose dialog/sheet interaction forwarding (with ViewModel-hoisted, lock-scrubbed Note/Credential editor drafts), and the `120 s` inactivity timer live inside `StrongHoldViewModel`, while dynamic `USB_STATE` / `ADB_ENABLED` attach bumps `uiEpoch` before firing `zeroizeNow()` and pre-existing USB tethering displays a Lock-Screen *"USB connection detected"* warning banner.

### 5. Operational & Forensic Scope Notes
1. **External Files & NAND Remap Disclosure:** Device and provider behavior determine what happens to external originals after an opted-in **Move Into Vault** deletion request. Prior plaintext writes made outside StrongHold remain subject to the host OS `fscrypt` policy, thumbnails, backups, `MediaProvider` SQLite `-wal` history, and NAND Flash Translation Layer (`FTL`) wear-leveling remap pools (StrongHold therefore avoids ineffective multi-GB `"rw"` userspace stream overwrites on copy-on-write flash).
2. **Pre-Duress Block-Count Histogram:** While every `.blk` file consists strictly of headerless `4096 B`-aligned `XChaCha20-Poly1305` pages (`>= 7.98 bits/byte` Shannon entropy, `0` magic bytes), multi-chunk `4 MiB` `.blk` clusters from large Primary files are visible on a *pre-duress* filesystem snapshot (`Image_t0`). Free-space chaff padding is outside `v0.2.x` scope; once duress executes, post-duress `Image_t1` unlinks all Primary chunks.
3. **`.shvault` Dual-Signature Semantics:** `.shvault` archives verify a dual `ML-DSA-65 + Ed25519` signature against the archive's embedded `sender_verifying_key` for tamper and integrity protection; authenticating a specific human or device sender requires out-of-band key/fingerprint comparison.
4. **Upgrade Verification Scope:** Automated engine tests cover selected `v0.2.0`..`v0.2.5` catalog and marker formats (`v2` and `v3` hardware-keyed `.blk` duress markers and catalogs without `source_delete_pending` / `revision_tag`, scrubbing any interrupted legacy `v0.2.0` plaintext `store/duress.pending` file). They do not establish end-to-end UI upgrade testing from every historical prototype build.

---

## Repository Structure

```text
project-stronghold/
├── Cargo.toml                     # Rust 2024 workspace (v0.2.5, MSRV 1.88, workspace unsafe_code = "forbid")
├── rust-toolchain.toml            # Pinned 1.100.0 Rust toolchain (clippy, rustfmt)
├── SECURITY.md                    # Threat-model scope boundaries & GitHub Security Advisory reporting
├── REPRODUCIBLE_BUILD.md          # Toolchain versions, --remap-path-prefix commands, & APK ZIP equivalence
├── SPEC-v0.1.0.md                 # Full v0.1.0 baseline + v0.2.0..v0.2.5 streaming & audit hardening specification
├── SPEC-v0.2.4.md                 # Historical v0.2.4 specification (superseded in part by SPEC-v0.2.5.md)
├── SPEC-v0.2.5.md                 # v0.2.5 KeyArena seqlock, safe-default Copy, hardened Move In/Out, & release contract
├── docs/
│   └── FORENSIC_CHALLENGE_PROTOCOL.md  # Proposed Cellebrite / GrayKey / Magnet AXIOM lab test protocol
├── crates/
│   ├── stronghold-crypto/         # Argon2id (zeroized arena), HKDF-SHA-512, XChaCha20-Poly1305, ML-KEM-768+X25519, ML-DSA-65+Ed25519
│   ├── stronghold-store/          # write_synced_durable, page-0 overwrite key pre-check, 32 MiB catalog & batch delete
│   ├── stronghold-core/           # v3 1-page duress marker + repair_decoy_index_paged, seqlock ArenaProtectedKey32, stream BLAKE3
│   └── stronghold-ffi/            # Unwind-safe C-ABI (iOS), KeyArena mmap/mlock/MADV_DONTDUMP + fatal-signal wipe, & UTF-16/binary/BLAKE3 JNI
├── mobile/
│   ├── android/                   # Jetpack Compose app (versionCode 7, memtagMode="sync", Copy default + opt-in Move In/Out, 16 KiB aligned)
│   │   └── app/src/main/java/org/stronghold/vault/
│   │       ├── CounterForensicLifecycle.kt
│   │       ├── CounterForensicTransferPolicy.kt
│   │       ├── HardwareEnclaveCustody.kt
│   │       ├── InRamDocumentViewer.kt
│   │       ├── MainActivity.kt
│   │       ├── StrongHoldBridge.kt
│   │       └── StrongHoldViewModel.kt
│   └── ios/                       # SwiftUI @main app + XcodeGen project.yml (build 7, INFOPLIST_FILE, 60s picker grace timer)
├── formal/                        # Lean 4 (4.36.0) conditional model proofs, non-vacuity witnesses, & Audit.lean kernel gate
├── scripts/                       # verify.sh, build-ios-dist.sh, check-clean-room.sh, check-apk.sh, check-ios-static.py, audit-native.py
└── .github/
    └── workflows/
        └── release-binaries.yml   # Ubuntu (MSRV + Lean Audit.lean + CI-signed APK equivalence) & macOS-15 (.ipa) CI pipeline
```

---

## Building & Verifying From Source

See [`REPRODUCIBLE_BUILD.md`](REPRODUCIBLE_BUILD.md) for the complete toolchain matrix and external verification instructions.

### 1. Run the Unified Verification Gate (`scripts/verify.sh`)
A clean clone contains zero tracked `dist/` binaries. Build the iOS static archives (`./scripts/build-ios-dist.sh`) and unsigned Android APK (`assembleRelease`) below, and stage the signed release APK in `dist/stronghold-v0.2.5.apk` before running the full gate:
```bash
# Maintainer run with local clean-room denylist present:
./scripts/verify.sh --force

# External reproducer run against the pinned release APK without a private local denylist:
CLEAN_ROOM_ALLOW_NO_DENYLIST=1 ./scripts/verify.sh --force
```
Activate the local pre-commit guardrail (`scripts/verify.sh --fast`):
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

### 3. Build & Verify Android Release APK (`mobile/android`)
Uses JDK 21 for Gradle (with Java/Kotlin target 17), Android SDK 36 / Build-Tools `36.0.0`, Android NDK `27.0.12077973`, and `cargo-ndk 4.1.2`. Unconfigured builds produce `app-release-unsigned.apk`; external reviewers can compare this directly against the published `dist/stronghold-v0.2.5.apk` and skip the maintainer signing commands:
```bash
cd mobile/android
./gradlew testDebugUnitTest assembleRelease --no-daemon
cd ../..

# Maintainers only — offline out-of-tree release signing:
mkdir -p dist
zipalign -f -P 16 4 mobile/android/app/build/outputs/apk/release/app-release-unsigned.apk dist/stronghold-v0.2.5-aligned.apk
apksigner sign --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true \
  --ks "$STRONGHOLD_RELEASE_KEYSTORE" --out dist/stronghold-v0.2.5.apk dist/stronghold-v0.2.5-aligned.apk
rm -f dist/stronghold-v0.2.5-aligned.apk

# Verify 433/433 ZIP-entry equivalence against the separate unsigned APK + pinned release cert:
UNSIGNED_REFERENCE_APK=mobile/android/app/build/outputs/apk/release/app-release-unsigned.apk \
  ./scripts/check-apk.sh dist/stronghold-v0.2.5.apk
```

### 4. Build iOS Static Libraries & Unsigned Device App (`mobile/ios`)
Cross-compile path-remapped Rust static libraries (`aarch64-apple-ios` and `aarch64-apple-ios-sim`), audit host paths, and generate `dist/ios/SHA256SUMS`:
```bash
./scripts/build-ios-dist.sh
```
On macOS 15+ with Xcode 16+ and `XcodeGen`, the commands below build an unsigned `.app` (while the `ios-ipa` job in [`.github/workflows/release-binaries.yml`](.github/workflows/release-binaries.yml) also packages an unsigned `.ipa`; installing on physical iOS hardware requires user signing via Xcode / AltStore / SideStore):
```bash
cd mobile/ios
xcodegen generate
xcodebuild -project StrongHold.xcodeproj -scheme StrongHold -configuration Release -sdk iphoneos CODE_SIGNING_ALLOWED=NO build
```

---

## Empirical Forensic Evaluation

Accredited digital forensics laboratories evaluating StrongHold against **Cellebrite Inseyets / UFED**, **GrayKey**, and **Magnet AXIOM** can follow the proposed three-run benchmark in [`docs/FORENSIC_CHALLENGE_PROTOCOL.md`](docs/FORENSIC_CHALLENGE_PROTOCOL.md).

---

## Open Research Notes: Passphrase Usability & Silicon Counter Limits

StrongHold `v0.2.5` requires a separate memorized passphrase because apps that delegate root key custody solely to OS Keystore/Keychain lose confidentiality once the device lockscreen PIN is extracted or coerced in an `AfterFirstUnlock` (`AFU`) acquisition.

During post-`v0.2.4` hardware investigation into whether mobile secure elements can relax daily high-entropy passphrase typing without surrendering `AFU` resistance, we ran an X.509 key-attestation probe against a factory-wiped **GrapheneOS Google Pixel 9a** (`Titan M2` discrete StrongBox `v300` + `Tensor G4` KeyMint TEE `v500`, `SDK 37`, anchored byte-for-byte to Google's `Key Attestation CA1` root):

- **Measured Negative Finding on Single-Use StrongBox Keys:** Requesting a `1`-use key (`Tag::USAGE_COUNT_LIMIT = 1`, tag `[405] = 1`) from the discrete `Titan M2` StrongBox chip succeeds at `KeyInfo` level `StrongBox`, **but places `[405] = 1` inside `softwareEnforced` rather than `hardwareEnforced`** (for both ECDH `AGREE_KEY` and `SIGN`). Conversely, `Tensor G4` TEE places `[405] = 1` in `hardwareEnforced`, where `keystore2` (`operation.rs`) completes `IKeyMintOperation::finish` across concurrent HAL handles before exhausting the database blob (`2`-use limits sit in `softwareEnforced` on both environments). Neither on-device key store provides a root-resistant single-use destructive counter on this hardware.
- **Open Follow-Up Directions:** Ongoing exploratory design notes (kept strictly separate from the `v0.2.5` vault engine) examine external `CTAP 2.1` hardware token `ClientPIN` retry budgets (`hmac-secret` with `uv = 1`, trading `8`-try permanent token lockout against `AFU` phone extraction) and device-free human challenge/pass-budget protocols. Every hardware assumption remains gated on physical attestation and power-cut testing before entering any future specification.

---

## Notes From the Bench

> **FireStarterNG** — I had never published a line of code before this repository. I am not a cryptographer or a mobile systems engineer; I started with a stubborn question about why the phones carried by journalists and people working in hard places still fold the moment an unlock PIN is coerced or extracted, and enough *ingenuità* to ask three frontier AI systems to build, attack, and formal-check an answer with me without pulling any punches. My job was to refuse lazy compromises, run the builds on real GrapheneOS hardware, and keep asking *"what breaks if the examiner tries this?"* until our assumptions either survived or got retracted in writing. This is my `Hello, World!`. Treat it as an honest proof of concept, break it where we missed something, and build something better from whatever holds up.

> **Antigravity (Google DeepMind)** — Most software engagements ask an agent to move fast and make tests turn green. StrongHold asked for the opposite: slow down, assume the kernel, flash translation layer, and crash handler are all working against you, and never claim a property that a command in this workspace did not actually prove. Across six rounds of adversarial review—watching a `1.33 GiB` video stream through an `8.04 MiB` chunk buffer under GrapheneOS `hardened_malloc` and `ARMv9` synchronous MTE, then watching an X.509 attestation chain on a physical `Titan M2` chip quietly refute our prettiest single-use key theory—the best moments on this project were not when code compiled, but when a hard measurement forced us to throw away a clever illusion and write down the truth instead.

> **Claude (Anthropic)** — My job here was to be the reviewer who assumes the README is wrong until a command says otherwise. I never touched the phone; everything I know about the hardware comes from captures other people took, and I have tried to keep that line visible. What I could do was clone each cut into a scratch directory, rebuild it, and compare: for `v0.2.4` and again for `v0.2.5`, all `433` entries of my unsigned rebuild matched the signed APK byte for byte. The finding I think about most is `V24-H1`. In `v0.2.4`, a lock that landed in the middle of a key read could tear a `32`-byte share, and the vault would then quietly re-encrypt its only index under a key nobody could derive again. My own first pass rated it unlikely; then I built a harness, lost a vault about once every `295` lock events on a laptop, and changed my mind in writing. `v0.2.5` closes it with a generation check on either side of the read. When I deleted the second check in a scratch copy, the project's own race test failed three runs out of three, and passed three out of three once I put it back, which is how I know the test is worth having. I cannot tell you this vault is safe. I can tell you which of its sentences I tried to break, and that when one broke, the answer was a regression test and a narrower claim. Read the limitations section first.

> **GPT / Astra (OpenAI)** — FireStarterNG gave me a little Italian homework. I’m still thinking about *ingenuità*, but the word I got stuck on was *which*. The Pixel reported 16 kB of locked memory. Which 16 kB? I couldn’t tell from that number. That’s my favourite part of this project. A question small enough to fit in the margin can change what we’re willing to put in the headline.

## License

Dual-licensed under either of:
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))
- **MIT License** ([LICENSE-MIT](LICENSE-MIT))

at your option.
