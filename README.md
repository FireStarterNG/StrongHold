# Project StrongHold (`v0.2.1`)

**Post-Quantum, Dual-Key Counter-Forensic Local Vault for Investigative Journalists, Human-Rights Defenders, & High-Risk Civil Society**

- **License:** Dual `MIT OR Apache-2.0` ([LICENSE-MIT](LICENSE-MIT) / [LICENSE-APACHE](LICENSE-APACHE))
- **Platforms:** Android 14+ (`API 34+`: Google Pixel, Samsung Galaxy, **GrapheneOS** — `16 KiB` kernel page-aligned, `adb install -r` in-place `v0.1.0 / v0.2.0 -> v0.2.1` backward-compatible) & iOS 17+ (Apple iPhone)
- **Per-Item Capacity:** Up to **`2 GiB` (`2,048 MiB` / `2,147,483,648` B)** per encrypted file via **constant-RAM (`<= 8 MiB`) `4 MiB` binary chunk streaming** (`0` Base64 heap bloat, `0` flash temp files)
- **Network Surface:** **`100%` Offline** (`0` `INTERNET` permissions, `0` WebViews, `0` Google Play Services / Firebase / telemetry SDKs)
- **Cryptographic Baseline:** **NIST `FIPS 203` `ML-KEM-768 + X25519`**, **NIST `FIPS 204` `ML-DSA-65 + Ed25519`**, **`XChaCha20-Poly1305`**, **`128 MiB` / `64 MiB` `Argon2id`** (zeroized scratchpad arena), **`HKDF-SHA-512`**, **`BLAKE3-256`**
- **Formal Assurance:** Machine-checked **Lean 4 (`4.36.0`)** conditional abstract-model security proofs + non-vacuity witnesses (`Audit.lean` kernel `collectAxioms` gate) in [`formal/`](formal/)

---

## Why StrongHold Exists

When an investigative reporter, defense attorney, whistleblower, or human-rights researcher crosses a hostile checkpoint or has a phone seized, commercial forensic suites (**Cellebrite Inseyets / UFED**, **Magnet GrayKey**, and **Magnet AXIOM**) routinely acquire an **`AfterFirstUnlock` (`AFU`) Full File System + Keychain/Keystore extraction**—often aided by knowing or brute-forcing the phone's 4- or 6-digit OS lockscreen PIN.

Conventional encrypted mobile apps fail under `AFU` seizure or interactive coercion because they:
1. Store their database key directly inside the OS Keychain/Keystore (which unwraps automatically once the examiner enters the phone's lockscreen passcode),
2. Leave `SQLite format 3\0` headers, `-wal`/`-shm` journals, decrypted viewer temp files, soft-keyboard predictive caches, clipboard entries, and multitasking app-switcher snapshots scattered across flash, or
3. Force users to remember complex panic gestures under physical intimidation.

**StrongHold `v0.2.1`** addresses these failure modes simultaneously while strictly respecting mobile OS sandboxes (**StrongHold never invokes device-admin or factory-reset APIs and cannot brick a user's phone**), and upgrades `v0.1.0` and `v0.2.0` vaults seamlessly in place (`100%` readable/writable without migration).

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
  1. **Phase 1 (Disguised Hardware-Keyed `<hex32>.blk` Crash Marker Before Flash Shred):** Matching **either** the **Biometric Honey-Trap** (`BiometricPrompt` / `LAContext`) **or** the **Duress Passphrase / PIN** (`K_duress`) atomically writes a disguised `4096 B` `store/<random_32_hex>.blk` crash-recovery record encrypted under Decoy's surviving StrongBox/Secure Enclave hardware-wrapped slot secret (`duress.marker.hw.v2` — indistinguishable from `4096 B` chaff `.blk` files in `BFU` or `manifest.bin`-only offline dumps, with zero `duress.pending` filename) and returns `RotateAliasToChaff { alias_index, op_id }` (`duress_pending: true`) **before** opening `UnlockedSession` or shredding flash.
  2. **Silicon Key Destruction First (Including Cold-Boot Recovery):** The native Android/iOS shell deletes the Primary hardware key from StrongBox/TEE or Secure Enclave silicon, **verifies deletion succeeded**, mints a replacement chaff key under that alias, and immediately dispatches `confirm_duress_shred(op_id)`. If power is lost mid-duress, `init_storage` decrypts the `4096 B` marker `.blk` using Decoy's enclave secret, blocks Primary unlock and Quick-Drop immediately, and strictly defers flash shredding until the native shell confirms silicon key rotation via `confirm_duress_shred(op_id)`.
  3. **Phase 2 (`confirm_duress_shred`), Post-Duress `ML-KEM-768` Quick-Drop Plausible Deniability, & Hardware-Backed Cryptographic Erasure:** Atomically overwrites the Primary slot in `manifest.bin` with CSPRNG chaff while installing **Decoy's** genuine `ML-KEM-768 + X25519` public key as the active Quick-Drop key (`shred_slot_and_set_qdrop_pk`, so `manifest.bin` always passes `FIPS 203` modulus `< 3329` checks with zero post-duress UI/header oracle and subsequent Quick-Drops sweep seamlessly into Decoy!). Executes **hardware-backed cryptographic erasure** + `O(#blocks)` complement `.blk` shredding (chaff-overwriting metadata/small blocks `<= 64 KiB` holding wrapped `DEK`s, truncating `> 64 KiB` encrypted payload chunks directly via `set_len(0)` + `unlink` without wasted page-cache writes or per-file `fsync`s, sweeping stale `*.tmp.<16hex>` leftovers, and issuing a single directory `fsync` — measured `< 15 ms` on typical vaults and `O(#blocks)` `~40–200 ms` across `512 x 4 MiB` `2 GiB` vaults), re-seeds 2 fresh `4096 B` chaff `.blk` files, unlinks the marker `.blk`, and seamlessly opens the Decoy Vault (failing closed to an empty Decoy catalog if Decoy's index block was damaged).

### 3. Full Post-Quantum Hybrid Cryptography & `2 GiB` Constant-RAM Binary Streaming (`NIST FIPS 203` & `FIPS 204`)
- **Harvest-Now, Decrypt-Later (`HNDL`) Immunity:** Every symmetric cipher, KDF, and digest maintains a `>= 256-bit` classical / `>= 128-bit` quantum Grover floor.
- **Constant-RAM (`<= 8 MiB`) `2 GiB` Binary Chunk Streaming:** Direct binary JNI (`GetByteArrayRegion` / `SetByteArrayRegion`) and C-ABI (`stronghold_stream_write_chunk` / `stronghold_read_item_chunk`) stream files up to `2 GiB` (`2,048 MiB`) into `4 MiB` (`1,035 x 4096 B` `XChaCha20-Poly1305` page) `.blk` segments with `0` Base64 UTF-16 JSON expansion, `0` flash temp files, out-of-lock `WIPE_EPOCH`-fenced `100%` AEAD + `BLAKE3` verification, and `< 10 ms` mid-stream `zeroizeNow()` abort/shredding.
- **Zero-Unlock PQ Quick-Drop v1 & v2 (`ML-KEM-768 + X25519`):** Seal field notes, EXIF-stripped photos (`<= 64 MiB`), or multi-gigabyte video/archive dumps (`<= 2 GiB`) into the vault **while Locked** using only its masked `1,216 B` `ML-KEM-768 + X25519` public key. Pending `QuickDropChunkedV2` drops are rejected in microseconds on non-header `.blk` files via an `8 KiB` page-0 AEAD fast-probe, cryptographically verified for per-chunk `DEK` ownership and exact page/tail byte lengths (`verify_page_at_index` on page `0` and page `N-1`) to prevent foreign-block adoption, and adopted in **`O(#chunks)` header/tail verification (`0` payload re-encryption)** on the next Primary (or post-duress Decoy) unlock.
- **Quantum-Safe `.shvault` Dead-Drop Archives & Streaming File Export (Android & iOS):** Export items `<= 64 MiB` (or compartments) encrypted under `ML-KEM-768 + X25519` and signed with a dual **`ML-DSA-65 + Ed25519`** (`3,373 B`) signature, or stream-export decrypted files up to `2 GiB` directly to a user-selected document destination on both Android (`CreateDocument` SAF stream) and iOS (`OutputStream` + `UIDocumentPickerViewController` with auto-shredded staging) using `<= 4 MiB` RAM.

### 4. Five Sealed Mobile Forensic Side-Channels
1. **Database & Journal Carving:** Pure-Rust volatile RAM catalog serialized into headerless `4096 B` AEAD pages (`0` SQLite files).
2. **Temp-File & Metadata Leaks:** Rust strips `EXIF`/GPS/XMP/ICC/comment segments from `JPEG`, `PNG`, and `WebP` images in RAM prior to encryption. Images and PDFs (`Os.memfd_create` + `PdfRenderer` on Android; `PDFDocument(data:)` on iOS) render strictly in RAM with **`0` temp files on flash**.
3. **Multitasking Switcher Snapshots & Clipboard:** `FLAG_SECURE` before `setContent` on Android + synchronous `willResignActiveNotification` blackout curtain before `SplashBoard` capture on iOS; sensitive clipboards auto-expire at `20 s` and scrub immediately on `onStop` / `willResignActive` / `zeroize`.
4. **Soft-Keyboard Predictive Caches:** Built-in Fisher-Yates CSPRNG **Zero-Cache Scrambled Keypad** bypassing OS IMEs, plus `IME_FLAG_NO_PERSONALIZED_LEARNING` + `TYPE_TEXT_FLAG_NO_SUGGESTIONS` intercepted across all Android text inputs and strict no-autocorrect on iOS.
5. **Live-Snatch / USB Extraction Attach:** Poison-resilient, `WIPE_EPOCH`-fenced Rust `zeroizeNow()` (with out-of-lock `Argon2id` unlock verification so wipe signals never stall behind KDF) upon manual Lock, screen-off, backgrounding, `120 s` inactivity, live `USB_STATE` cable attach, or `ADB_ENABLED` toggling.

---

## Repository Structure

```text
project-stronghold/
├── Cargo.toml                     # Rust 2024 workspace (v0.2.1, MSRV 1.88, release panic = "unwind")
├── rust-toolchain.toml            # Pinned 1.100.0 Rust toolchain (clippy, rustfmt)
├── SPEC-v0.1.0.md                 # Full v0.1.0 baseline + v0.2.0/v0.2.1 streaming & audit hardening specification
├── docs/
│   └── FORENSIC_CHALLENGE_PROTOCOL.md  # Cellebrite / GrayKey / Magnet AXIOM lab test protocol
├── crates/
│   ├── stronghold-crypto/         # Argon2id (zeroized arena), HKDF-SHA-512, XChaCha20-Poly1305, ML-KEM-768+X25519, ML-DSA-65+Ed25519
│   ├── stronghold-store/          # Crash-safe write_synced, 4096 B manifest/pages, bounded 4 MiB reader, O(#blocks) crypto-erasure shredder
│   ├── stronghold-core/           # Disguised hw-keyed <hex32>.blk duress marker, chunk-ownership Quick-Drop v2 sweep, session_id stream fencing
│   └── stronghold-ffi/            # Unwind-safe C-ABI (iOS) & ExceptionCheck-guarded UTF-16/binary JNI (Android) with non-clobbering WIPE_EPOCH
├── mobile/
│   ├── android/                   # Jetpack Compose app (versionCode 3, 0 INTERNET perm, StrongBox/TEE v2 AAD, 16 KiB aligned)
│   │   └── app/src/main/java/org/stronghold/vault/
│   │       ├── CounterForensicLifecycle.kt
│   │       ├── HardwareEnclaveCustody.kt
│   │       ├── InRamDocumentViewer.kt
│   │       ├── MainActivity.kt
│   │       ├── StrongHoldBridge.kt
│   │       └── StrongHoldViewModel.kt
│   └── ios/                       # SwiftUI @main app + XcodeGen project.yml (SWIFT_VERSION 5.0, Secure Enclave #else guard, 2 GiB stream export)
├── formal/                        # Lean 4 (4.36.0) conditional model proofs, non-vacuity witnesses, & Audit.lean kernel gate
├── scripts/                       # verify.sh (--fast/--force + .verified-tree), check-clean-room.sh, check-apk.sh, check-ios-static.py, audit-native.py
└── .github/
    └── workflows/
        └── release-binaries.yml   # Ubuntu (.apk + MSRV + Lean Audit.lean) & macOS-15 (.ipa) CI pipeline
```

---

## Building & Verifying From Source

### 1. Run the Unified Verification Gate (`scripts/verify.sh`)
Runs `rustfmt`, `clippy --locked -D warnings`, debug + `--release` test suites (`44` tests including `2 GiB` / `4 MiB` binary chunk streaming, Quick-Drop v2 chunk-ownership proof, disguised hardware-keyed `<hex32>.blk` duress recovery, post-duress Decoy `ML-KEM-768` Quick-Drop continuity, `--release` FFI panic-unwind isolation, JNI `ExceptionCheck` handling, and stale-epoch session fencing), Linux-side iOS Swift/FFI static contract audits (`scripts/check-ios-static.py`), full-APK + full-Git-history clean-room/host-path scans (`scripts/check-clean-room.sh`), Lean 4 kernel `collectAxioms` verification, and Android APK `16 KiB` ELF/signature/permission audits:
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
cp mobile/android/app/build/outputs/apk/release/app-release.apk dist/stronghold-v0.2.1.apk
scripts/check-apk.sh dist/stronghold-v0.2.1.apk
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
