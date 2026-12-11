# Project StrongHold (`v0.2.3`)

**Post-Quantum, Dual-Key Counter-Forensic Local Vault for Investigative Journalists, Human-Rights Defenders, & High-Risk Civil Society**

- **License:** Dual `MIT OR Apache-2.0` ([LICENSE-MIT](LICENSE-MIT) / [LICENSE-APACHE](LICENSE-APACHE))
- **Platforms:** Android 14+ (`API 34+`: Google Pixel, Samsung Galaxy, **GrapheneOS** — `16 KiB` kernel page-aligned, `versionCode = 5`, `adb install -r` in-place `v0.1.0 / v0.2.0 / v0.2.1 / v0.2.2 -> v0.2.3` backward-compatible) & iOS 17+ (Apple iPhone, build `5`)
- **Per-Item Capacity:** Up to **`2 GiB` (`2,048 MiB` / `2,147,483,648` B)** per encrypted file via **constant-RAM (`<= 8 MiB`) `4 MiB` binary chunk streaming** (`0` Base64 heap bloat, `0` import/viewer flash temp files)
- **Network Surface:** **`100%` Offline** (`0` `INTERNET` permissions, `0` WebViews, `0` Google Play Services / Firebase / telemetry SDKs)
- **Cryptographic Baseline:** **NIST `FIPS 203` `ML-KEM-768 + X25519`**, **NIST `FIPS 204` `ML-DSA-65 + Ed25519`**, **`XChaCha20-Poly1305`**, **`128 MiB` / `64 MiB` `Argon2id`** (zeroized scratchpad arena), **`HKDF-SHA-512`**, **`BLAKE3-256`**
- **Formal Assurance:** Machine-checked **Lean 4 (`4.36.0`)** conditional abstract-model security proofs + non-vacuity witnesses (`Audit.lean` kernel `collectAxioms` gate) in [`formal/`](formal/)

> ### Lab Evaluation Status & Upgrading (`adb install -r`)
> - **Experimental Engineering & Forensic-Challenge Build:** `v0.2.3` (`versionCode = 5`) is an experimental engineering and laboratory forensic-evaluation release. Host-verified checks executed directly by `./scripts/verify.sh --force` on Linux cover Rust workspace formatting/lints, debug + `--release` unit/regression suites, Lean 4 kernel `collectAxioms` verification, Linux-side iOS Swift/FFI static contract & host-path archive audits, and signed Android `16 KiB` APK verification. Full macOS Xcode `.ipa` compilation runs on `macos-15` CI / macOS hosts, and empirical Cellebrite / GrayKey / Magnet AXIOM benchmarks require physical Android and iOS extraction hardware rigs per [`docs/FORENSIC_CHALLENGE_PROTOCOL.md`](docs/FORENSIC_CHALLENGE_PROTOCOL.md).
> - **In-Place Android Upgrades (`adb install -r`):** `adb install -r dist/stronghold-v0.2.3.apk` upgrades seamlessly in place across `v0.1.0` (`6f9e8aa`+), `v0.2.0`, `v0.2.1`, `v0.2.2`, and `v0.2.3`, all signed under the pinned release certificate SHA-256 `23a3963fd8e21ba90b7564d68b973f8cb7eb4b2cc8d5b95caf02d8cb2d2c548d`. Automated engine format and migration compatibility tests cover `v0.2.0`, `v0.2.1`, `v0.2.2`, and `v0.2.3` (noting that an interrupted legacy `v0.2.0` plaintext `store/duress.pending` file is scrubbed on upgrade without migrating into the `v0.2.1+` hardware-keyed `.blk` marker format). Any earlier pre-`6f9e8aa` prototype signed with a different key requires exporting items to `.shvault`, uninstalling the prototype, and installing `v0.2.3`.

---

## Why StrongHold Exists

When an investigative reporter, defense attorney, whistleblower, or human-rights researcher crosses a hostile checkpoint or has a phone seized, commercial forensic suites (**Cellebrite Inseyets / UFED**, **Magnet GrayKey**, and **Magnet AXIOM**) routinely acquire an **`AfterFirstUnlock` (`AFU`) Full File System + Keychain/Keystore extraction**—often aided by knowing or brute-forcing the phone's 4- or 6-digit OS lockscreen PIN.

Conventional encrypted mobile apps fail under `AFU` seizure or interactive coercion because they:
1. Store their database key directly inside the OS Keychain/Keystore (which unwraps automatically once the examiner enters the phone's lockscreen passcode),
2. Leave `SQLite format 3\0` headers, `-wal`/`-shm` journals, decrypted viewer temp files, soft-keyboard predictive caches, clipboard entries, and multitasking app-switcher snapshots scattered across flash, or
3. Force users to remember complex panic gestures under physical intimidation.

**StrongHold `v0.2.3`** addresses these failure modes simultaneously while strictly respecting mobile OS sandboxes (**StrongHold never invokes device-admin or factory-reset APIs and cannot brick a user's phone**), and upgrades `v0.1.0`, `v0.2.0`, `v0.2.1`, and `v0.2.2` vaults seamlessly in place.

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
  1. **Phase 1 (Disguised Hardware-Keyed `<hex32>.blk` Crash Marker Before Flash Shred):** Matching **either** the **Biometric Honey-Trap** (`BiometricPrompt` / `LAContext`) **or** the **Duress Passphrase / PIN** (`K_duress`) atomically writes a disguised `4096 B`-paged (`<= 4 MiB`) `store/<random_32_hex>.blk` crash-recovery record encrypted strictly under Decoy's surviving StrongBox/Secure Enclave hardware-wrapped slot secret (`duress.marker.hw.v2`, with no biometric-key fallback — indistinguishable from `4096 B` chaff `.blk` files in `BFU` or `manifest.bin`-only offline dumps, with zero `duress.pending` filename) and returns `RotateAliasToChaff { alias_index, op_id }` (`duress_pending: true`) **before** opening `UnlockedSession` or shredding flash.
  2. **Silicon Key Destruction First & Mandatory `op_id` Binding (Including Fail-Closed Cold-Boot Marker Fencing):** The native Android/iOS shell verifies `op_id` is non-empty, deletes the Primary hardware key from StrongBox/TEE or Secure Enclave silicon, **verifies deletion succeeded**, mints a replacement chaff key under that alias, and immediately dispatches `confirm_duress_shred(op_id)` (which rejects missing, empty, or mismatched `op_id` values). If power is lost mid-duress, `init_storage` probes only `4,096 B` page 0 on non-marker blocks while recovering markers up to `4 MiB` (`1,024` pages / `> 180,000` Decoy chunk IDs) using Decoy's enclave slot secret, records a fail-closed cold-boot fence (`duress_pending: true`, blocking all Primary unlocks and Locked Quick-Drops with `Unauthorized`) whenever page 0 authenticates under `duress.marker.hw.v2` even if subsequent marker pages were truncated or corrupted, and strictly defers flash shredding until the native shell confirms silicon key rotation.
  3. **Phase 2 (`confirm_duress_shred`), Re-Sealed Crash Marker, Un-Adopted Decoy Drop Preservation, & Hardware-Backed Cryptographic Erasure:** Sweeps pending Decoy Quick-Drops (cancellable on `WIPE_EPOCH` change while preserving any authenticated Decoy Quick-Drop envelopes and `ChunkedV2` chunks that could not be committed due to the `32 MiB` catalog bound, transient I/O, or abort) and atomically re-seals the crash marker `.blk` whenever Decoy's live block set grows. Atomically replaces `manifest.bin` via `temp + fsync + rename` (`write_synced` replacement rather than in-place flash extent overwrite, relying on Phase-1 hardware silicon key destruction for cryptographic erasure of pre-duress NAND extents) with the Primary slot filled by CSPRNG chaff while installing **Decoy's** genuine `ML-KEM-768 + X25519` public key as the active Quick-Drop key (`shred_slot_and_set_qdrop_pk`, so `manifest.bin` always passes `FIPS 203` modulus `< 3329` checks with zero post-duress UI/header oracle and subsequent Quick-Drops sweep seamlessly into Decoy!). Executes best-effort `O(#blocks)` complement `.blk` shredding while keeping `marker_block_id` durable on disk until `write_chaff_blocks` completes, unlinks the marker `.blk` **last**, preserves pending duress state in RAM on any I/O failure for idempotent retry, and seamlessly opens the Decoy Vault (failing closed to an empty Decoy catalog if Decoy's index block was damaged).

### 3. Full Post-Quantum Hybrid Cryptography & `2 GiB` Constant-RAM Binary Streaming (`NIST FIPS 203` & `FIPS 204`)
- **Harvest-Now, Decrypt-Later (`HNDL`) Immunity:** Every symmetric cipher, KDF, and digest maintains a `>= 256-bit` classical / `>= 128-bit` quantum Grover floor.
- **Constant-RAM (`<= 8 MiB`) `2 GiB` Binary Chunk Streaming:** Direct binary JNI (`GetByteArrayRegion` / `SetByteArrayRegion`) and C-ABI (`stronghold_stream_write_chunk` / `stronghold_read_item_chunk`) stream files up to `2 GiB` (`2,048 MiB`) into `4 MiB` (`1,035 x 4096 B` `XChaCha20-Poly1305` page) `.blk` segments with `0` Base64 UTF-16 JSON expansion, `0` import flash temp files, out-of-lock `WIPE_EPOCH`-fenced and catalog-generation-bound (`item_matches_verification_plan`) `100%` AEAD + `BLAKE3` verification, and immediate stream key/buffer zeroization in RAM followed by single-`fsync` batch chunk shredding (`shred_block_ids`, `~110 ms` for a `512`-chunk `2 GiB` upload on ext4) on abort, lock, or duress.
- **Zero-Unlock PQ Quick-Drop v1 & v2 (`ML-KEM-768 + X25519`):** Seal field notes, EXIF-stripped photos (`<= 64 MiB`), or multi-gigabyte video/archive dumps (`<= 2 GiB`) into the vault **while Locked** using only its masked `1,216 B` `ML-KEM-768 + X25519` public key. Pending `QuickDropChunkedV2` drops are rejected in microseconds on non-header `.blk` files via an `8 KiB` page-0 AEAD fast-probe, then validated via full-chunk `XChaCha20-Poly1305` AEAD page authentication and exact plaintext byte-length verification (`read_bounded_payload_block` across all pages of every referenced chunk) prior to catalog adoption (`0` payload re-encryption) on the next Primary (or post-duress Decoy) unlock.
- **Quantum-Safe `.shvault` Dead-Drop Archives & Streaming File Export (Android & iOS):** Export items `<= 64 MiB` (or compartments) encrypted under `ML-KEM-768 + X25519` and signed with a dual **`ML-DSA-65 + Ed25519`** (`3,373 B`) signature, or stream-export decrypted files up to `2 GiB` using `<= 4 MiB` RAM directly to a user-selected document destination on Android (`CreateDocument` SAF output stream, re-checking `uiEpoch` after every decrypted chunk) and iOS (`OutputStream` + `UIDocumentPickerViewController` staged inside a per-operation `export-staging/<UUID>/stronghold-export.<ext>` subdirectory with `FileProtectionType.complete` and `isExcludedFromBackup = true`, omitting item titles from APFS directory entries and shredding only that operation's `<UUID>` subdirectory on cancellation/error while lock/wipe and startup shred the entire `export-staging` tree).

### 4. Five Sealed Mobile Forensic Side-Channels
1. **Database & Journal Carving:** Pure-Rust volatile RAM catalog serialized into headerless `4096 B` AEAD pages (`0` SQLite files).
2. **Temp-File & Metadata Leaks:** Rust strips `EXIF`/GPS/XMP/ICC/comment segments from `JPEG`, `PNG`, and `WebP` images in RAM prior to encryption. Images and PDFs (`Os.memfd_create` + `PdfRenderer` on Android; `PDFDocument(data:)` on iOS) render strictly in RAM with **`0` temp files on flash**.
3. **Multitasking Switcher Snapshots & Clipboard:** `FLAG_SECURE` before `setContent` on Android + synchronous `willResignActiveNotification` blackout curtain before `SplashBoard` capture on iOS; sensitive clipboards auto-expire at `20 s` and scrub immediately on `onStop` / `willResignActive` / `zeroize`.
4. **Soft-Keyboard Predictive Caches:** Built-in Fisher-Yates CSPRNG **Zero-Cache Scrambled Keypad** bypassing OS IMEs, plus `IME_FLAG_NO_PERSONALIZED_LEARNING` + `TYPE_TEXT_FLAG_NO_SUGGESTIONS` intercepted across all Android text inputs and strict no-autocorrect on iOS.
5. **Live-Snatch / USB Extraction Attach:** Poison-resilient, `WIPE_EPOCH`-fenced Rust `zeroizeNow()` (with out-of-lock `Argon2id` unlock verification, cancellable Quick-Drop chunk sweeps, and mobile stale-`uiEpoch` `zeroizeNow()` fencing across Keystore/Secure Enclave unwrap races) upon manual Lock, screen-off, backgrounding, `120 s` inactivity, live `USB_STATE` cable attach, or `ADB_ENABLED` toggling.

### 5. Operational & Forensic Scope Notes
1. **Pre-Duress Block-Count Histogram:** While every `.blk` file consists strictly of headerless `4096 B`-aligned `XChaCha20-Poly1305` pages (`>= 7.98 bits/byte` Shannon entropy, `0` magic bytes), multi-chunk `4 MiB` `.blk` clusters from large Primary files are visible on a *pre-duress* filesystem snapshot (`Image_t0`). Full free-space chaff padding is outside `v0.2.x` scope; once duress executes, post-duress `Image_t1` unlinks all Primary chunks.
2. **`.shvault` Dual-Signature Semantics:** `.shvault` archives verify a dual `ML-DSA-65 + Ed25519` signature against the archive's embedded `sender_verifying_key` for quantum-safe tamper and integrity protection; authenticating a specific human or device sender requires out-of-band key/fingerprint comparison.
3. **Upgrade Verification Scope:** Engine format and migration compatibility are verified by automated tests across `v0.2.0`, `v0.2.1`, `v0.2.2`, and `v0.2.3` (while noting that an interrupted legacy `v0.2.0` plaintext `store/duress.pending` file is scrubbed on upgrade without migrating into the `v0.2.1+` hardware-keyed `.blk` marker format).

---

## Repository Structure

```text
project-stronghold/
├── Cargo.toml                     # Rust 2024 workspace (v0.2.3, MSRV 1.88, release panic = "unwind")
├── rust-toolchain.toml            # Pinned 1.100.0 Rust toolchain (clippy, rustfmt)
├── SPEC-v0.1.0.md                 # Full v0.1.0 baseline + v0.2.0..v0.2.3 streaming & audit hardening specification
├── docs/
│   └── FORENSIC_CHALLENGE_PROTOCOL.md  # Cellebrite / GrayKey / Magnet AXIOM lab test protocol
├── crates/
│   ├── stronghold-crypto/         # Argon2id (zeroized arena), HKDF-SHA-512, XChaCha20-Poly1305, ML-KEM-768+X25519, ML-DSA-65+Ed25519
│   ├── stronghold-store/          # Crash-safe write_synced, 4096 B manifest/pages, symmetric 32 MiB catalog & 68 MiB Quick-Drop bounds, best-effort shredder
│   ├── stronghold-core/           # Mandatory op_id & fail-closed marker fencing, cancellable Quick-Drop v2 sweeps, unadopted Decoy drop preservation
│   └── stronghold-ffi/            # Unwind-safe C-ABI (iOS) & ExceptionCheck-guarded UTF-16/binary JNI (Android) with WIPE_EPOCH + plan binding
├── mobile/
│   ├── android/                   # Jetpack Compose app (versionCode 5, 0 INTERNET perm, StrongBox/TEE v2 AAD, stale-uiEpoch zeroize fencing, 16 KiB aligned)
│   │   └── app/src/main/java/org/stronghold/vault/
│   │       ├── CounterForensicLifecycle.kt
│   │       ├── HardwareEnclaveCustody.kt
│   │       ├── InRamDocumentViewer.kt
│   │       ├── MainActivity.kt
│   │       ├── StrongHoldBridge.kt
│   │       └── StrongHoldViewModel.kt
│   └── ios/                       # SwiftUI @main app + XcodeGen project.yml (SWIFT_VERSION 5.0, stale-uiEpoch zeroize fencing, per-UUID .complete export staging)
├── formal/                        # Lean 4 (4.36.0) conditional model proofs, non-vacuity witnesses, & Audit.lean kernel gate
├── scripts/                       # verify.sh (--fast/--force + .verified-tree), check-clean-room.sh, check-apk.sh, check-ios-static.py, audit-native.py
└── .github/
    └── workflows/
        └── release-binaries.yml   # Ubuntu (.apk + MSRV + Lean Audit.lean) & macOS-15 (.ipa) CI pipeline
```

---

## Building & Verifying From Source

### 1. Run the Unified Verification Gate (`scripts/verify.sh`)
Runs `rustfmt`, `clippy --locked -D warnings`, debug + `--release` test suites (`58` tests including `2 GiB` / `4 MiB` binary chunk streaming, symmetric `32 MiB` catalog and `68 MiB` inline Quick-Drop bounds, full-chunk Quick-Drop v2 AEAD authentication, disguised hardware-keyed `<hex32>.blk` duress recovery up to `4 MiB` + fail-closed truncated-marker fencing + Phase-2 marker re-sealing, mandatory `op_id` binding, post-duress Decoy `ML-KEM-768` Quick-Drop pinning and preservation, best-effort block shredding, monotonic `unlock_ticket` sequencing, `--release` FFI panic-unwind isolation, JNI `ExceptionCheck` handling, and stale-epoch session fencing), Linux-side iOS Swift/FFI static contract audits (`scripts/check-ios-static.py`), full-APK + full-Git-history clean-room/host-path scans (`scripts/check-clean-room.sh`), Lean 4 kernel `collectAxioms` verification, and Android APK `16 KiB` ELF/signature/permission audits:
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

### 3. Build & Audit Signed Android Release APK (`mobile/android`)
Requires JDK 21, Android SDK 36, genuine Android NDK `27.0.12077973`, `cargo-ndk 4.1.2`, and signing credentials via `.signing/signing.properties` or `STRONGHOLD_KEYSTORE_*` environment variables:
```bash
cd mobile/android
./gradlew assembleRelease --no-daemon
cd ../..
cp mobile/android/app/build/outputs/apk/release/app-release.apk dist/stronghold-v0.2.3.apk
scripts/check-apk.sh dist/stronghold-v0.2.3.apk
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
