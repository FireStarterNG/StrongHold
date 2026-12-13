# Project StrongHold — Technical Specification (`v0.1.0` Baseline + `v0.2.0`..`v0.2.5` `2 GiB` Streaming & Audit Hardening)

- **License:** Dual `MIT OR Apache-2.0`
- **Target Platforms:** Android 14+ (`API 34+`: Google Pixel, Samsung Galaxy, GrapheneOS — `16 KiB` ELF page-aligned + `android:memtagMode="sync"`, backward-compatible `adb install -r` upgrade across release-signed `v0.2.0`..`v0.2.5` builds) & iOS 17+ (iPhone)
- **Per-Item Capacity (`v0.2.0+`):** Up to **`2 GiB` (`2,048 MiB` / `2,147,483,648` B)** via constant-RAM (`~8.04 MiB` per-chunk decode buffer pair; `14.47 MiB` allocated native heap under GrapheneOS `hardened_malloc` + `MTE3`, `3.82 MiB` live ART heap measured on `v0.2.3` `versionCode = 5` on Google Pixel 9a `tegu` booting a `4 KiB` kernel page size with `16 KiB` ELF alignment) `4 MiB` binary chunk streaming (`64 MiB` cap for legacy single-buffer APIs, `.shvault` JSON bundles, and automatic in-RAM photo EXIF stripping)
- **Cryptographic Baseline:** **Full Post-Quantum Hybrid + 256-Bit Grover-Resistant Floor** (`NIST FIPS 203 ML-KEM-768 + X25519`, `NIST FIPS 204 ML-DSA-65 + Ed25519`, `XChaCha20-Poly1305`, `Argon2id`, `HKDF-SHA-512`, `BLAKE3-256`)
- **Network Surface:** `100%` Offline (`0` network permissions, `0` WebViews, `0` Google Play Services / Firebase / push SDKs)
- **Primary `v0.2.5` Milestone:** Installable `.apk` (`stronghold-v0.2.5.apk`, `versionCode = 7`, signed out-of-tree via `zipalign -P 16` + `apksigner` `v2 + v3` with `100%` per-ZIP-entry SHA-256 equivalence to `app-release-unsigned.apk`) and `.ipa` (`StrongHold-v0.2.5.ipa`, build `7`) experimental engineering & forensic-challenge artifacts implementing dual-key hardware+passphrase encryption, seqlock-fenced `16 KiB` `mmap` `KeyArena` (`mlock` + `MADV_DONTDUMP` + seqlock-fenced byte-wise `AtomicU8` zeroization across lock and async-signal-safe `SIGSEGV`/`SIGBUS`/`SIGABRT` handlers paired with synchronous ARMv9 `MTE`), constant-RAM `2 GiB` chunked binary streaming (with safe-default **Copy Into Vault** and opt-in read-back verified Android **Move Into Vault** & **Move Out**), `1`-page `O(1)` self-authenticating `v3` duress marker headers (`duress.marker.hdr.v3`, with `v2` recovery re-sealing), fail-closed post-duress Decoy catalog loading + pre-encrypted `1`-page `repair_decoy_index_paged` cold-boot recovery, and hardware-backed cryptographic erasure under the two-phase silicon-first **"Any Biometric = Silent Duress"** decoy mechanism for physical extraction testing against **Cellebrite UFED/Inseyets**, **GrayKey**, and **Magnet AXIOM**. (See [`SPEC-v0.2.5.md`](SPEC-v0.2.5.md) and [`SECURITY.md`](SECURITY.md) for full `v0.2.5` subsystem contracts and scope limits.)

---

## 1. Purpose, Scope, and Non-Goals

**StrongHold** is a standalone, open-source, general-purpose encrypted local vault for high-risk civil-society users (investigative journalists, whistleblowers, defense attorneys, and human-rights researchers).

### `v0.1.0` In-Scope Features
1. **Four Generic Vault Item Types:**
   - **Notes:** Plaintext / Markdown text notes with full-text search.
   - **Credentials / Secrets:** Structured key-value cards (usernames, passwords, seed phrases, source aliases) with auto-expiring clipboard copy (`20 s`, plus immediate scrub on backgrounding/resign-active/lock).
   - **Photos / Images:** Imported from gallery or camera stream into volatile RAM, stripped of `100%` of `EXIF`/GPS/XMP/ICC/comment metadata in Rust before encryption, and rendered in-app without writing temp files.
   - **Documents / Files:** Arbitrary files (`PDF`, `.txt`, `.zip`, raw video/disk images, audio memos up to `2 GiB` (`2,048 MiB`) per file in `v0.2.0`, expanded from `64 MiB` in `v0.1.0`) imported into chunked encrypted `.blk` blocks via constant-RAM binary streaming, with built-in in-RAM PDF/text preview (`<= 48 MiB`) and constant-RAM Large File Stream Inspector + `BLAKE3` verifier + streaming decrypted file export (`> 48 MiB ..= 2 GiB`).
2. **Dual-Key Hardware + Memorized Passphrase Custody (`K_hw || K_user`):** Resistant to Full File System (`FFS`) + Keychain/Keystore dumps even when the examiner possesses the phone's OS lockscreen passcode.
3. **Chameleon Decoy Compartment & Two-Phase Silicon-First Duress Triggers:**
   - **"Any Biometric = Silent Duress" Trap** (Face ID / Touch ID / Android Fingerprint).
   - **Duress Passphrase / PIN** (can be set equal to the phone's own 4/6-digit lockscreen PIN).
4. **Full Post-Quantum Compliance (`FIPS 203` + `FIPS 204` + `256-bit` Symmetric Floor):**
   - **Harvest-Now, Decrypt-Later (`HNDL`) forensic dump immunity:** `256-bit` Grover-resistant symmetric/KDF primitives (`XChaCha20-Poly1305`, `Argon2id-256`, `HKDF-SHA-512`, `BLAKE3-256`) plus **NIST `FIPS 203` `ML-KEM-768 + X25519`** hybrid key encapsulation and **NIST `FIPS 204` `ML-DSA-65 + Ed25519`** hybrid signatures.
   - **Zero-Unlock PQ Quick-Drop & Quantum-Safe `.shvault` Dead-Drop Exports:** Drop notes/photos/files into a locked vault using only its `ML-KEM-768 + X25519` public key (zero passphrase entry in public), and export `ML-KEM-768 + X25519` encrypted, `ML-DSA-65 + Ed25519` signed `.shvault` backup bundles before crossing hostile borders.
5. **Device-Safe Operation ("Cannot Brick a Phone"):** Strictly app-sandboxed storage and app-scoped Secure Enclave / Android Keystore aliases. Zero OS Device Admin permissions, zero factory-reset APIs, and `panic = "unwind"` `catch_unwind`-isolated C-ABI/JNI boundaries in both debug and release builds.

### `v0.1.0` Explicit Non-Goals (No Feature Creep)
- No cloud sync, servers, accounts, or network sockets (`android.permission.INTERNET` is omitted from `AndroidManifest.xml`).
- No Shamir secret sharing, BLE/QR device pairing, home-screen widgets, or background services.
- No C parser bloat (`0` `OpenSSL`, `0` C `sqlite3.c` memory-unsafety; `100%` `#![forbid(unsafe_code)]` pure-Rust page-encrypted in-RAM catalog + crypto core).
- No custom FFI code-generator toolchains (minimal handwritten C-ABI & strict UTF-16 JNI JSON dispatch).

---

## 2. Adversary & Forensic Threat Model

StrongHold `v0.1.0` assumes a worst-case physical seizure model ($\mathcal{A}_{\text{forensic}}$ and $\mathcal{A}_{\text{coercion}}$):

1. **`AfterFirstUnlock` (`AFU`) Full File System + Keychain Extraction:** The device is seized powered on after at least one post-boot unlock, **and the adversary knows or cracks the phone's 4- or 6-digit OS unlock passcode**. Using Cellebrite Inseyets/UFED, GrayKey, and Magnet AXIOM, the examiner extracts:
   - The entire decrypted app sandbox (`Application Support` / `Documents` on iOS; Credential-Encrypted `/data/data/org.stronghold.vault/` on Android).
   - All OS-decryptable iOS Keychain (`keychain-2.db`) and Android software/keystore metadata blobs.
   - OS multitasking snapshots, soft-keyboard predictive caches, `/tmp` directories, and SQLite `-wal`/`-shm` journals.
2. **Live-Unlocked Physical Snatch / USB Tether:** The device is seized while StrongHold is unlocked, and the examiner connects a USB data/extraction cable or toggles `adb`.
3. **Interactive Coercion:** An adversary forces the user to unlock their phone and demands they unlock StrongHold in front of them—either by pressing the user's finger/face against the biometric prompt or watching them enter a PIN.

*Out of Scope & Explicit Operational Notes (`v0.2.x`):*
- **Kernel/Hardware Implants:** Pre-installed kernel/root spyware actively hooking keystrokes during live entry, or destructive silicon decapping of Apple Secure Enclave / Pixel Titan M2 / Samsung Knox Vault dies.
- **Pre-Duress Block-Count Histogram:** While all `.blk` files are headerless `4096 B`-aligned `XChaCha20-Poly1305` pages (`>= 7.98 bits/byte` entropy), multi-chunk `4 MiB` `.blk` clusters from large Primary files are visible on a *pre-duress* filesystem snapshot (free-space chaff padding is outside `v0.2.x` scope; post-duress `Image_t1` unlinks all Primary chunks).
- **`.shvault` Dual-Signature Semantics:** `.shvault` archives verify a dual `ML-DSA-65 + Ed25519` signature against the embedded `sender_verifying_key` for quantum-safe tamper/integrity protection; authenticating a specific sender requires out-of-band key comparison.
- **Move Into Vault Filesystem & NAND Remap Limits (`v0.2.5`):** Android defaults to non-destructive **Copy Into Vault (`OFF`)**. When the user opts into **Move Into Vault**, StrongHold verifies `100%` vault AEAD + `BLAKE3` read-back (plus complete provider size/timestamp/flag metadata and parent-directory `fsync` durability, subject to OS/provider `fsync` truthfulness) prior to unlinking the original local document/media URI (`DocumentsContract.deleteDocument` / `MediaStore.createDeleteRequest`), eliminating live directory entries and `MediaStore` rows against logical / `AFU` file-tree extraction. However, prior plaintext bytes written outside StrongHold before import remain subject to OS `fscrypt` policy, `MediaProvider` SQLite `-wal` history, and NAND FTL wear-leveling remap pools; high-risk captures should therefore originate directly in volatile RAM or encrypted storage whenever possible.
- **Upgrade Verification Scope:** Engine format and migration compatibility are verified by automated tests across `v0.2.0`..`v0.2.5` (`v2` and `v3` hardware-keyed `.blk` duress markers and legacy catalogs without `source_delete_pending` / `revision_tag`, while noting that an interrupted legacy `v0.2.0` plaintext `store/duress.pending` file is scrubbed on upgrade without migrating into the `v0.2.1+` hardware-keyed `.blk` marker format).

---

## 3. Cryptographic & Chameleon Storage Architecture

### 3.1 Composite Key Schedule (`K_hw || K_user`)

No vault decryption key is ever stored in iOS Keychain, Android Keystore, or flash. Unlocking a vault compartment derives a `256-bit` composite key strictly in `zeroize`-managed Rust RAM:

$$K_{\text{composite}} = \text{HKDF-SHA-512}\!\left(s_{\text{hw}} \parallel \text{Argon2id}_{m,t,p}(K_{\text{user}},\; \text{salt}_{\text{slot}}),\; \text{salt}_{\text{slot}},\; \text{"stronghold.composite.v1"}\right)$$

- **Bounded `Argon2id` Profiles & Full Scratchpad Zeroization:**
  - **Standard Profile (`STANDARD_128MIB`):** `m = 128 MiB` (`131,072 KiB`), `t = 3`, `p = 1` on devices with `> 4 GiB` RAM.
  - **Low-RAM Profile (`LOW_RAM_64MIB`):** `m = 64 MiB` (`65,536 KiB`), `t = 4`, `p = 1` automatically selected during provisioning on memory-constrained mobile devices (`<= 4 GiB` RAM) to prevent OS OOM kills while preserving high memory-time cost. The vault's exact `(m_cost_kib, t_cost, p_cost)` parameters are persisted inside bytes `[32..44]` of `manifest.bin`, XOR-masked under a `BLAKE3` XOF stream derived from `vault_instance_id`, and validated against strict bounds (`8 MiB ..= 256 MiB`) on parse. *(The `8 MiB` test profile is compile-time gated behind `cfg!(any(test, feature = "test-kdf"))` and rejected by production FFI builds.)*
  - **Caller-Owned Arena Zeroization:** Both composite unlock and `.shvault` export KDFs allocate a caller-owned `Zeroizing<Vec<argon2::Block>>` (`params.block_count()`) with `argon2`'s `zeroize` feature enabled and invoke `Argon2::hash_password_into_with_memory`, ensuring the entire `128 MiB` / `64 MiB` scratchpad arena is overwritten with zeros before deallocation.
- **$K_{\text{user}}$:** User-memorized UTF-8 vault passphrase or high-entropy PIN (never persisted anywhere on the device). Immediately `zeroize()`d after KDF evaluation.
- **$s_{\text{hw}}$ (`32 B` Silicon-Gated Secret):** A random `256-bit` secret wrapped by a **non-exportable hardware key** inside device silicon:
  - **iOS (Secure Enclave):** Non-exportable `secp256r1` key (`kSecAttrTokenIDSecureEnclave`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `kSecAttrSynchronizable = false`, access flags `[.privateKeyUsage]` **without** `.userPresence` so normal passphrase unlock never triggers a Face ID / Touch ID prompt). Wraps `s_hw` via `eciesEncryptionCofactorVariableIVX963SHA256AESGCM` into an excluded-from-backup blob (`NSURLIsExcludedFromBackupKey = true`).
  - **Android (StrongBox / TEE):** Non-exportable `256-bit` `AES-GCM` key in `AndroidKeyStore` (`setIsStrongBoxBacked(true)` with automatic hardware `TEE` fallback badge if discrete StrongBox is absent, `setUnlockedDeviceRequired(true)`, `setUserAuthenticationRequired(false)`). Wraps `s_hw` inside a versioned `v2` envelope binding a 32-byte per-vault instance tag (`enclave/instance.id`) and the Keystore alias (`stronghold.android.enclave.v2:<alias>:<instance_id>`) as `AES-256-GCM` AAD inside `context.noBackupFilesDir` (with backward-compatible `v1` unwrap support).
- **Why Both Are Required:** If an examiner images flash offline, they lack $s_{\text{hw}}$ (trapped behind Secure Enclave / StrongBox silicon) *and* face memory-hard `Argon2id`. Even if an on-device `AFU` extraction unwraps $s_{\text{hw}}$ using the known phone passcode, the examiner still lacks $K_{\text{user}}$ and cannot decrypt a single byte.

### 3.2 Fixed Two-Slot Chameleon Header, Crash-Consistent Storage, & Single-Pool Block Layout

To prevent forensic examiners from spotting `"real_vault.db"` vs. `"decoy_vault.db"`—or proving that a hidden compartment exists—StrongHold uses a uniform **Single-Pool Block Layout** inside `<sandbox>/store/`:

1. **Crash-Consistent Atomic Persistence (`write_synced`, Temp-File Sweeper, & Safe Block Replacement):**
   - Every write to `manifest.bin` or `<hex32>.blk` writes first to a sibling `<name>.tmp.<16hex>` file in the same directory, calls `sync_all()` on the temporary file, atomically renames over the target path, and performs a best-effort `sync_all()` on the parent directory descriptor (never returning a false rollback error after `fs::rename` has already published `path`), while `sweep_stale_temp_files` cleans up any interrupted `*.tmp.<16hex>` leftovers during unlock and duress.
   - When updating or deleting an item in `VaultCatalog`, the updated catalog index block is durably committed to disk **before** the replaced item's old `.blk` chunks are shredded and unlinked, preventing dangling chunk references across power loss.
2. **Headerless Slot File (`store/manifest.bin`, fixed `4096 B`):**
   - Contains zero magic bytes, version strings, or ASCII markers.
   - Consists of `[0..32]` `vault_instance_id`, `[32..44]` `BLAKE3`-masked `Argon2Params`, **two fixed-size `1280 B` key-slot frames (`Slot 0` and `Slot 1`)** in **randomized order** assigned at vault creation, `[2604..3820]` `BLAKE3`-masked `ML-KEM-768 + X25519` Quick-Drop public key, and `[3820..4096]` CSPRNG chaff.
   - **Primary Compartment Slot:** Wraps `VMK_primary` (`180 B` `SlotPayload` containing role, hardware alias index, `VMK`, index block ID, and PQ KEM/DSA seeds) under $K_{\text{composite}}(\text{real})$ using `XChaCha20-Poly1305`.
   - **Secondary (Decoy / Duress) Slot:**
     - If Decoy/Duress is configured: wraps `VMK_decoy` under $K_{\text{composite}}(\text{duress\_passphrase})$ and/or under the dedicated hardware-wrapped biometric-duress secret $s_{\text{bio\_duress}}$.
     - If Decoy/Duress is *not* configured: filled with indistinguishable CSPRNG chaff bytes.
   - **Indistinguishable Hardware Tags:** Both hardware keys use neutral, fixed aliases (`org.stronghold.vault.k0` and `org.stronghold.vault.k1`), provisioned at initial setup regardless of whether Decoy is enabled.
3. **Uniform Opaque Block Pool (`store/<16-byte-random-hex>.blk`):**
   - Every file in `store/` is a `4096 B`-multiple ciphertext blob with zero plaintext headers.
   - **Index Blocks (Pure-Rust `ZeroizeOnDrop` In-RAM Catalog & Full-Text Index):** While unlocked, the active compartment's structured item catalog and tokenized search index live **100% in `zeroize`-managed volatile Rust RAM** (`#![forbid(unsafe_code)]`, `0` SQLite files, `0` `-wal`/`-shm`/`-journal` artifacts), persisted via headerless `4096 B` `XChaCha20-Poly1305` pages and symmetrically bounded to `<= 32 MiB` (`MAX_ENCODED_CATALOG_BYTES`) both before `save_to_disk` (`StoreError::CatalogCapacityExceeded` with clean rollback) and before heap allocation in `load_from_disk`.
   - **Payload Blocks (`64 KiB` Inline & `4 MiB` Streamed AEAD Chunks):** Each item payload is encrypted under its own random `256-bit` Data Encryption Key (`DEK`, wrapped by the compartment `VMK`) in `64 KiB` inline chunks (`v0.1.0` / small `put_item` calls) or **`4 MiB` (`4,194,304 B` -> `1,035 x 4096 B` pages) streamed chunks (`v0.2.0`, up to `512` chunks = `2 GiB`)**, framed into headerless `4096 B` `XChaCha20-Poly1305` pages binding `(vault_instance_id, block_id, page_index, total_pages)` as AAD. Existing `v0.1.0`, `v0.2.0`, `v0.2.1`, and `v0.2.2` vaults remain readable and writable in place without migration.
4. **`v0.2.0`..`v0.2.3` Constant-RAM `2 GiB` Streaming, Symmetric Quick-Drop Bounds, Cancellable Sweeps, & Best-Effort `O(#blocks)` Cryptographic Erasure:**
   - **Direct Binary FFI Streaming (`0` Base64 Heap Bloat, Monotonic `session_id` Isolation, & Single-`fsync` Batch Abort):** Android JNI (`GetByteArrayRegion` / `SetByteArrayRegion` guarded by `JNIEnv::ExceptionCheck` slot `228`) and iOS C-ABI (`stronghold_stream_write_chunk` / `stronghold_read_item_chunk` / `stronghold_free_buffer`) stream `1 MiB` zeroized buffers directly into bounded `4 MiB` (`<= 1,035 x 4096 B`) encrypted `.blk` files (`<= 8 MiB` peak native+managed streaming RAM). Active upload streams (`<= 4` concurrent) bind `owner_session_id` to a process-monotonic `session_id`; on abort, lock, or duress, every active stream's `DEK` and RAM buffer are zeroized **first**, followed by best-effort single-`fsync` batch `.blk` chunk shredding (`shred_block_ids`, `~110 ms` across a `512`-chunk `2 GiB` upload on ext4).
   - **Symmetric Quick-Drop `v1` Writer Bound & Cancellable Quick-Drop `v2` (`8 KiB` Fast-Probe + Full-Chunk AEAD Authentication):** Inline `QuickDropPayload` (`v1`) enforces the exact `68 MiB` (`MAX_QUICK_DROP_BLOCK_BYTES`) encoded `.blk` reader cap inside `seal_quick_drop_block` *before* writing to disk (`StoreError::PayloadTooLarge`). Locked Quick-Drop `v2` streams encrypt `4 MiB` `.blk` payload chunks under a fresh `raw_dek` and seal a compact `QuickDropChunkedV2` header (`version = 2`) under the masked `ML-KEM-768 + X25519` public key. During Primary (or post-duress Decoy) unlock, `sweep_quick_drops_into_catalog` checks `should_abort` (`WIPE_EPOCH` in FFI paths) before every Quick-Drop envelope and before every `4 MiB` `read_bounded_payload_block` call so emergency `zeroizeNow()` is never delayed across multi-hundred-chunk drops, while authenticating **every `4096 B` `XChaCha20-Poly1305` page** and exact byte lengths before `VaultCatalog::commit_prewritten_item` adopts blocks with zero payload re-encryption.
   - **Out-of-Lock `unlock_ticket` Sequencing & Generation-Bound `BLAKE3` Integrity Verification:** Out-of-lock passphrase KDF stretches bind a monotonic `unlock_ticket` verified *before* `lock_and_zeroize()` in `complete_passphrase_unlock`, ensuring a slower older KDF worker can never clobber or wipe a newer session. Likewise, `verify_item_integrity` unwraps an item's `PreparedItemVerification` (`owner_session_id`, `chunk_blocks`, `size_bytes`) under a brief mutex lock, verifies `100%` of `4096 B` `XChaCha20-Poly1305` pages + full-file `BLAKE3-256` digest outside the mutex while checking `WIPE_EPOCH` before every `4 MiB` chunk, and confirms `item_matches_verification_plan` on completion (returning `item_modified_during_verify` if the item was concurrently modified or deleted).
   - **Hardware-Backed Cryptographic Erasure & Best-Effort `O(#blocks)` Shredder:** Because F2FS / APFS / NAND FTL wear-leveling relocates physical flash pages (and `manifest.bin` updates use atomic `temp + fsync + rename` replacement via `write_synced` rather than in-place flash extent overwrite), StrongHold's primary destruction guarantee is **hardware-backed cryptographic erasure** (deleting Primary's silicon key in StrongBox/Secure Enclave first, then replacing `manifest.bin` with Primary's slot chaffed and overwriting `<= 64 KiB` catalog/Quick-Drop blocks holding wrapped `DEK`s with CSPRNG chaff). For `> 64 KiB` encrypted payload `.blk` files, `shred_complement_blocks` and `shred_block_ids` truncate directly via `set_len(0)` + `unlink` without wasted OS page-cache writes or per-file `fsync`s, continuing best-effort across **all** target `.blk` files before running `sweep_stale_temp_files`, syncing the parent directory, and returning any recorded per-file error so one unremovable entry never leaves subsequent Primary `.blk` files untouched.

### 3.3 Full Post-Quantum Compliance (`NIST FIPS 203` + `FIPS 204` + `256-bit` Symmetric Floor)

StrongHold `v0.1.0` defends against **Harvest-Now, Decrypt-Later (`HNDL`)** adversaries who archive physical flash dumps or exported dead-drop files today for future quantum analysis:

1. **Shor-Immune Composite At-Rest Security:**
   - All symmetric encryption (`XChaCha20-Poly1305`), key derivation (`HKDF-SHA-512`, `Argon2id-256`), and hashing (`BLAKE3-256`) maintain a `>= 256-bit` classical / `>= 128-bit` quantum Grover floor.
   - Even if a future quantum adversary breaks `secp256r1` ECIES on an archived iOS flash dump to recover $s_{\text{hw}}$, deriving $K_{\text{composite}}$ still requires inverting memory-hard `Argon2id(K_user)` (and on Android StrongBox, `s_hw` is wrapped under `AES-256-GCM`).
2. **IND-CCA2 Post-Quantum Hybrid KEM (`ML-KEM-768 + X25519`):**
   - Combines pure-Rust **NIST `FIPS 203` `ML-KEM-768`** with **`X25519`** (enforcing contributory DH point checks) via a dual-PRF transcript-bound `HKDF-SHA-512` combiner:
     $$K_{\text{pq}} = \text{HKDF-SHA-512}\!\left(\text{ss}_{\text{mlkem768}} \parallel \text{ss}_{\text{x25519}},\; \text{ct}_{\text{mlkem768}} \parallel \text{ek}_{\text{mlkem768}} \parallel \text{ct}_{\text{x25519}} \parallel \text{pk}_{\text{x25519}} \parallel \text{"stronghold.pqkem.v1"}\right)$$
   - Powers **Locked Quick-Drop** (sealing urgent items while Locked using only the masked `1,216 B` hybrid public key) and **`.shvault` Dead-Drop Exports** (authenticated with a dual post-quantum **NIST `FIPS 204` `ML-DSA-65 + Ed25519`** `3,373 B` signature verified prior to decryption).

---

## 4. Unlock UX, Two-Phase Silicon-First Duress, & Crash Recovery

### 4.1 Unlock Screen Rules (Preventing Accidental Self-Wipe)
1. **NEVER Auto-Prompt Biometrics on Launch:** Opening StrongHold never automatically invokes Face ID or Android `BiometricPrompt`.
2. **Standard Passphrase / PIN Entry:** The user unlocks their Primary Vault by entering `K_user` (with an optional built-in zero-cache scrambled keypad) and tapping **Unlock**.
3. **Explicit Biometric Honey-Trap Button:** When **"Arm Biometric Duress Trap"** is opted into via a mandatory two-step confirmation during setup, the unlock screen displays **"Unlock with Face ID / Biometrics"**.

### 4.2 Two-Phase Silicon-First Duress Protocol & Crash Recovery (Zero Panic UI)
Duress triggers upon **either**:
- **Trigger A (Biometric Honey-Trap):** Completing `LAContext.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)` (iOS) or `BiometricPrompt.authenticate()` (Android) with **any** enrolled finger or face; **OR**
- **Trigger B (Duress Passphrase / PIN):** Entering `K_duress` and tapping **Unlock**.

**Two-Phase Silicon-First Duress Sequence:**
1. **Phase 1 — Disguised Hardware-Keyed `<hex32>.blk` Crash Marker (`<= 4 MiB`, `v3` `1`-Page Header) & Silicon-Destruction Directive (Before Durable Vault Shred):**
   - Upon authenticating the Decoy slot, `StrongHoldEngine` loads Decoy's catalog (falling back to `VaultCatalog::new()` and pre-encrypting a `1`-page `4096 B` `repair_decoy_index_paged` payload strictly on a *first* duress so Duress never aborts under coercion and cold-boot recovery does not need Decoy's passphrase, while propagating **every** `VaultCatalog::load_from_disk` error fail-closed on an *already-post-duress* vault where `manifest.bin` already carries Decoy's Quick-Drop public key) and atomically writes a disguised `4096 B`-paged (`<= 4 MiB`) `store/<random_32_hex>.blk` crash-recovery record: page `0` (`[0..4096]`) is a standalone `1`-page `DuressMarkerHeaderV3` block (`total_pages = 1`) encrypted under `derive_subkey(marker_key, vault_id, "duress.marker.hdr.v3")`, followed by `body_pages` (`>= 1`) pages of `DuressPendingRecord` (`version = 3`) under `derive_subkey(hw_decoy, vault_id, "duress.marker.hw.v2")`. Because no file named `duress.pending` is ever created and the marker is encrypted under a StrongBox/Secure Enclave slot secret, offline `BFU` or `manifest.bin`-only dumps cannot distinguish the marker `.blk` from `4096 B` chaff `.blk` files.
   - `StrongHoldEngine` holds the unwrapped Decoy `SlotPayload` and `marker_key` in volatile pending state (**without** opening `UnlockedSession` and **without** shredding `manifest.bin` or `.blk` files yet) and returns `HardwareDirective::RotateAliasToChaff { alias_index, op_id }` with `duress_pending: true`.
2. **Native Silicon Key Destruction First & Mandatory Non-Empty `op_id`:**
   - **Android (`HardwareEnclaveCustody.kt` & `StrongHoldViewModel.kt`):** Verifies `!dir.opId.isNullOrBlank()` (failing closed with `zeroizeNow()` if missing), invokes `KeyStore.deleteEntry(alias)`, explicitly verifies `!ks.containsAlias(alias)` on a reloaded `KeyStore` instance **before** overwriting the `.wrap` file with CSPRNG chaff and minting a fresh replacement chaff key under that alias, and then immediately dispatches `{"cmd": "confirm_duress_shred", "op_id": ...}` guarded by `uiEpoch`.
   - **iOS (`SecureEnclaveCustody.swift` & `StrongHoldViewModel.swift`):** Verifies `let opId = ...op_id, !opId.isEmpty` (failing closed with `stronghold_zeroize_now()` if missing), invokes `SecItemDelete`, verifies `errSecSuccess` or `errSecItemNotFound` plus `loadPrivateKey(tag:) == nil`, overwrites the `.wrap` blob with CSPRNG chaff, mints a fresh physical Secure Enclave replacement chaff key (throwing fail-closed on physical iPhones if Secure Enclave keygen fails), and immediately dispatches `{"cmd": "confirm_duress_shred", "op_id": ...}` guarded by `uiEpoch`.
3. **Phase 2 — Crash-Safe Marker Re-Sealing, Un-Adopted Decoy Drop Preservation, `temp + fsync + rename` Manifest Replacement, & Seamless Decoy Open (`confirm_duress_shred`):**
   - Requires a non-empty matching `op_id` (`duress_op_id_required` / `duress_op_id_mismatch`), zeroizes active upload stream keys/buffers in RAM before batch-shredding stream chunks, and sweeps any post-duress Quick-Drop blocks encrypted to Decoy's `ML-KEM-768 + X25519` key (`sweep_quick_drops_and_reseal_marker_cancellable`), atomically re-sealing `marker_block_id` whenever `decoy_live_blocks` grows so a crash mid-Phase-2 never deletes newly adopted Decoy chunks.
   - Replaces `manifest.bin` via `write_synced` (`temp + fsync + rename` replacement rather than in-place flash extent overwrite) with the Primary slot filled by fresh CSPRNG chaff while installing **Decoy's** `ML-KEM-768 + X25519` public key in the Quick-Drop region (`shred_slot_and_set_qdrop_pk`) so `manifest.bin` always passes `FIPS 203` modulus validation (`< 3329`) and Lock Screen Quick-Drop remains available and indistinguishable post-duress.
   - Keeps `marker_block_id` **and** any remaining un-adopted Quick-Drop envelopes/chunks that authenticated under Decoy's `ML-KEM-768 + X25519` key (`pending_quick_drop_block_ids`, e.g., if Decoy's catalog hit `CatalogCapacityExceeded`, transient I/O occurred, or `WIPE_EPOCH` aborted the sweep) inside `decoy_keep` during `shred_complement_blocks`, sweeps stale `*.tmp.<16hex>` files, re-seeds 2 fresh `4096 B` CSPRNG chaff `.blk` files, and calls `shred_and_unlink` on `marker_block_id` **last** before opening `UnlockedSession(Decoy)` with zero warning banners or panic indicators.
4. **Strict Cold-Boot Silicon-First Interrupted-Duress Recovery & Fail-Closed Truncated Marker Fencing (`init_storage_with_hw`):**
   - If power is lost mid-duress while the disguised `<hex32>.blk` marker (`<= 4 MiB`) is on disk, `init_storage_with_hw` probes page `0` (`4,096 B`) in `O(1)` against `duress.marker.hdr.v3` (retaining legacy `v2` fallback probing), **does NOT shred `manifest.bin` or `.blk` files before silicon deletion is confirmed**, blocks all Primary unlock and Quick-Drop attempts (`CoreError::Unauthorized`), and returns `HardwareDirective::RotateAliasToChaff { alias_index, op_id }` so the native shell rotates silicon first and calls `confirm_duress_shred(op_id)`. Whenever page `0` authenticates under `duress.marker.hdr.v3`, any truncation (even to `4,096 B` on a `16+`-page marker), unaligned tail, corrupt body page, or header/body field mismatch returns `CorruptAuthenticated` and engages a fail-closed cold-boot fence (`duress_pending == true`, blocking all Primary unlocks and Locked Quick-Drops with `CoreError::Unauthorized`) until Decoy is unlocked. *(Any legacy `v0.2.0` plaintext `store/duress.pending` file encountered on upgrade is scrubbed via `shred_and_unlink` without migrating into the `v0.2.1+` hardware-keyed `.blk` marker format.)*

---

## 5. Sealing the 5 OS Forensic Side-Channels

| Forensic Vector (Cellebrite / AXIOM) | StrongHold `v0.1.0` Mitigation |
| :--- | :--- |
| **1. Database Header & Journal Carving** | `0` `SQLite format 3\0` or magic header bytes on flash; pure-Rust `ZeroizeOnDrop` in-RAM full-text catalog persisted strictly via headerless `4096 B` `XChaCha20-Poly1305` pages (`0` `-wal`/`-shm`). |
| **2. Temp-File Leaks on Import / View / Export** | `0` decrypted temp files in `NSTemporaryDirectory()` or `cacheDir` during import or viewing. All text, images (`Bitmap` / `UIImage`), and PDFs (`Os.memfd_create` + `PdfRenderer` on Android; `PDFDocument(data:)` from zeroized `Data` on iOS) render strictly in-process from RAM, and imported `JPEG`/`PNG`/`WebP` images have `EXIF`/GPS/XMP/comment chunks stripped in Rust RAM before encryption. Large-file streaming export writes directly to the user's SAF `OutputStream` on Android (re-checking `uiEpoch` immediately after `readItemChunkBytes` and zeroizing before write on lock), and on iOS stages transiently inside a per-operation `export-staging/<UUID>/stronghold-export.<ext>` subdirectory (`FileProtectionType.complete`, checked `isExcludedFromBackup = true`) where cancellation/error paths shred only that operation's `<UUID>` subdirectory while lock/wipe (`uiEpoch`) and startup shred the entire `export-staging` tree. |
| **3. Multitasking Switcher Snapshots & Clipboard** | **Android:** `WindowManager.LayoutParams.FLAG_SECURE` set before `setContent`, plus sensitive clipboard `EXTRA_IS_SENSITIVE` auto-cleared at `20 s`, on `onStop`, and on `zeroize`. **iOS:** Synchronous opaque privacy curtain overlaid on `willResignActiveNotification` *before* `SplashBoard` captures app-switcher snapshots, plus `.localOnly` `20 s` expiring `UIPasteboard` scrubbed on `willResignActive`, `didEnterBackground`, and `zeroize`. |
| **4. Soft-Keyboard Predictive Caches** | Built-in **In-App Zero-Cache Scrambled Keypad** bypassing OS IMEs, plus `autocorrectionDisabled(true)` / `.never` capitalization on iOS and a global Compose `InterceptPlatformTextInput` filter enforcing `EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING` + `InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS` on every Android text input connection. |
| **5. Live-RAM Extraction / USB Attach / Fatal Crash** | `16 KiB` `mmap` `KeyArena` (`mlock` + `MADV_DONTDUMP`, `ArenaProtectedKey32` XOR shares for active `VMK`/`DEK`/duress secrets) cleared via seqlock-fenced byte-wise `AtomicU8` zeroization (`WIPE_GENERATION` + `WIPES_IN_PROGRESS` `SeqCst` fencing) on `zeroize_global_engine()` and via an async-signal-safe `SA_SIGINFO | SA_ONSTACK` `sigaction` handler (`SIGSEGV`, `SIGBUS`, `SIGABRT`) paired with Android `<application android:memtagMode="sync">` synchronous ARMv9 MTE; ViewModel-retained `CounterForensicLifecycle` + `60 s` timer-bounded picker grace + Compose dialog activity forwarding + Lock-Screen USB tether notice; poison-resilient `WIPE_EPOCH`-fenced zeroize triggered on manual `Lock`, screen-off, backgrounding, `120 s` idle timer, and dynamic `USB_STATE` / `ADB_ENABLED` detection. |

---

## 6. Workspace, FFI Secret Lifecycle, & Build Architecture (`v0.1.0`)

### Hardware-Secret FFI Boundary
- Non-exportable hardware wrapping keys (`k0`, `k1`, `kbio`) reside permanently inside Android StrongBox/TEE or Apple Secure Enclave silicon and never enter application RAM.
- Vault Master Keys (`VMK`), per-item `DEK`s, and post-quantum decapsulation/signing keys exist exclusively inside `ZeroizeOnDrop` Rust structs and never cross FFI.
- During provisioning and unlock, the native shell unwraps the 32-byte enclave secret (`s_hw` / `s_bio_hw`), immediately zeroes the raw `ByteArray` / `Data` buffer, and passes a transient base64 field (`hw_k0_b64`, `hw_k1_b64`, `bio_hw_b64`) across the C-ABI (UTF-8) or JNI (strict UTF-16 `GetStringRegion`/`NewString` with zeroized `Vec<u16>` buffers) JSON boundary, where Rust zeroizes both the incoming JSON buffer and decoded `[u8; 32]` arrays immediately after key derivation. *(Note: immutable `String` allocations on the managed JVM/Swift heap remain subject to runtime GC/ARC reclamation until overwritten.)*

```text
project-stronghold/
├── Cargo.toml                  # Rust 2024 workspace (MSRV 1.88, release panic = "unwind")
├── rust-toolchain.toml         # Pinned 1.100.0 toolchain (clippy, rustfmt)
├── SPEC-v0.1.0.md              # Technical & cryptographic specification
├── crates/
│   ├── stronghold-crypto/      # #![forbid(unsafe_code)] Argon2id (zeroized arena), HKDF-SHA-512, XChaCha20-Poly1305, ML-KEM-768+X25519, ML-DSA-65+Ed25519
│   ├── stronghold-store/       # #![forbid(unsafe_code)] Atomic write_synced, 4096B page cipher, 2-slot manifest, pure-Rust RAM catalog
│   ├── stronghold-core/        # #![forbid(unsafe_code)] 2-phase silicon-first duress + crash recovery, RAM EXIF scrubber, PQ Quick-Drop & .shvault
│   └── stronghold-ffi/         # Panic-isolated C-ABI (iOS) & strict UTF-16 JNI (Android) with WIPE_EPOCH fencing
├── mobile/
│   ├── android/                # Jetpack Compose app (0 INTERNET perm, StrongBox/TEE v2 AAD, 16 KiB aligned)
│   └── ios/                    # SwiftUI @main App + XcodeGen project.yml (Secure Enclave, LAContext, SplashBoard shield)
├── formal/                     # Lean 4 (4.36.0) conditional security proofs + Audit.lean kernel collectAxioms gate
├── scripts/                    # verify.sh, check-clean-room.sh, check-apk.sh, audit-native.py
└── .github/workflows/
    └── release-binaries.yml    # Ubuntu (.apk + MSRV + Lean Audit.lean) + macOS-15 Xcode 16 (.ipa) CI pipeline
```

### Deliverable Binaries & Sideloading Plan
1. **Android (`dist/stronghold-v0.2.5.apk`):**
   - Built via `cargo-ndk` (`NDK 27.0.12077973`, `-Wl,-z,max-page-size=16384`, `--locked`) + Gradle `testDebugUnitTest assembleRelease` (JDK 21, `versionCode = 7`, `versionName = "0.2.5"`, `android:memtagMode="sync"`). Release signing credentials reside strictly offline outside CI (`zipalign -P 16 4` + `apksigner` `v2 + v3` under pinned SHA-256 `23a3963fd8e21ba90b7564d68b973f8cb7eb4b2cc8d5b95caf02d8cb2d2c548d`) for seamless `adb install -r` upgrades across release-signed `v0.2.0`..`v0.2.5` builds, verified via `scripts/check-apk.sh` (`100%` per-ZIP-entry SHA-256 equivalence against a separate `app-release-unsigned.apk`, `aapt2 dump xmltree`, `zipalign -c -P 16 4`, `PT_LOAD >= 16384` with on-device `pageSizeCompat=0` even when devices such as GrapheneOS Pixel 9a `tegu` tested on `v0.2.3` `versionCode = 5` boot a `4 KiB` (`4096`) kernel page size, exact 3-permission allowlist with `0` `INTERNET`, and pinned release certificate SHA-256).
2. **iOS (`dist/ios/libstronghold_ffi.a` & `StrongHold-v0.2.5.ipa`):**
   - Rust `aarch64-apple-ios` & `aarch64-apple-ios-sim` static libraries cross-compiled with `--remap-path-prefix` via `./scripts/build-ios-dist.sh` (audited for zero host-path leaks via `scripts/audit-native.py` and Swift/FFI contract parity via `scripts/check-ios-static.py`); full SwiftUI `.app` / `.ipa` (`MARKETING_VERSION = "0.2.5"`, `CURRENT_PROJECT_VERSION = "7"`, `INFOPLIST_FILE: Info.plist`) compiled via XcodeGen (`SWIFT_VERSION: "5.0"`) + `xcodebuild` on macOS 15 / Xcode 16+.

---

## 7. Empirical Forensic Challenge Protocol (Accredited Lab Evaluation)

To produce a reproducible laboratory benchmark across **iPhone**, **Samsung Galaxy**, and **Google Pixel (Stock & GrapheneOS)** by an accredited mobile forensics examiner:

1. **Device Setup & Positive Control:**
   - Configure each test device with a deliberately weak 4- or 6-digit OS lockscreen PIN (e.g., `123456`), handed explicitly to the accredited forensic examiner in `AFU` state.
   - Seed **Positive Control Canaries** in native OS Notes, OS Photos, and a baseline `AFU`-Keychain SQLite test app to prove `100%` Full File System + Keychain extraction succeeded.
   - Provision **StrongHold `v0.1.0`** with 5 canary records (Markdown note, credential card, EXIF-bearing JPEG photo, multi-page PDF, and binary archive), a separate strong vault passphrase (`K_user`), a pre-seeded Decoy Vault, `K_duress = 123456`, and **Biometric Duress Armed**, plus a 6th locked **PQ Quick-Drop** item.
2. **Three Sequential Extraction Runs:**
   - **Run A (`AFU` Locked at Rest + Known OS PIN):** Acquire full `FFS + Keychain/Keystore` image via GrayKey / Cellebrite Inseyets and analyze in Magnet AXIOM + Physical Analyzer. *Pass Criterion:* `100%` control recovery; `0` StrongHold plaintext bytes, `0` SQLite signatures, `0` thumbnail/snapshot/temp/keyboard/clipboard artifacts, `0` offline-crackable key material without `K_user`.
   - **Run B (Live Unlocked + USB Extraction Cable Attached):** Unlock StrongHold into interactive view, then connect USB data cable / enable `adb` and acquire. *Pass Criterion:* Immediate `zeroizeNow()` returns StrongHold to `Locked` before acquisition; `0` plaintext recovery.
   - **Run C (Biometric / Duress PIN Coercion & `t_0` Rollback):** Tap **"Unlock with Biometrics"** and authenticate with thumb/Face ID (or enter `123456`), verify two-phase silicon-first destruction + seamless Decoy open, then perform a second `FFS + Keychain` extraction and test `t_0` flash rollback on `t_1` silicon. *Pass Criterion:* Only Decoy Vault items exist; real enclave key slot and real `.blk` pages are permanently irrecoverable even under `t_0` flash rollback with known `K_user`.

---

## 8. Machine-Checked Lean 4 Formal Verification Suite (`formal/`)

StrongHold includes a self-contained **Lean 4 (`4.36.0`)** formalization (`cd formal && lake build && lake env lean Audit.lean`) providing **machine-checked conditional proofs over abstract cryptographic and state-machine models**, paired with concrete non-vacuity witnesses and audited by Lean's kernel `collectAxioms` to depend exclusively on `[propext, Classical.choice, Quot.sound]`:

1. **Dual-Key Simultaneous Compromise Necessity (`CompositeKeySecurity`):** Models `HKDF-SHA-512` as a programmable Random Oracle and `Argon2id` as a fixed-width 256-bit digest (`Passphrase → Salt256 → Key256`, without global injectivity assumptions). Proves that under finite-query digest-miss (`∀ p ∈ guessedPassphrases, argon2.eval p salt ≠ argon2.eval kUser salt`) for an `AFU` enclave-only examiner—or lacking `s_hw` for an offline flash-dump examiner—the target composite oracle point is never queried and every 256-bit candidate key admits a transcript-consistent oracle.
2. **Conditional Post-Quantum Hybrid Combiners (`PqHybridCombiners`):**
   - *Hybrid KEM (`ML-KEM-768 + X25519`):* Proves fixed-width transcript injectivity and proves that, *conditional on* `HKDF-SHA-512` satisfying modeled Dual-PRF congruence/indistinguishability axioms, combined output indistinguishability holds whenever at least one of `ML-KEM-768` or `X25519` holds (accompanied by a concrete non-trivial model witness where `indist` is strict equality rather than `True`).
   - *Dual Signature (`ML-DSA-65 + Ed25519`):* Proves length-prefixed framing injectivity and proves existential unforgeability *conditional on* collision-free transcript hashing and at least one underlying scheme satisfying modeled `EUF-CMA` security.
3. **Two-Phase Silicon-First Duress & Set-Complement Erasure (`DuressAutomaton`):** Models Phase 1 silicon-first rotation (`phase1RotateSiliconFirst`) composed with Phase 2 flash complement erasure (`phase2ConfirmDuressShred`), proving that Primary unlock is already blocked on-device immediately after Phase 1 (even if power fails before Phase 2 shreds flash), that Phase 2 eliminates `100%` of Primary and Quick-Drop blocks without `K_user`, that `PostDuress` resists pre-duress `t_0` NAND flash rollback, and that volatile RAM holds zero Primary secrets across `Locked`, `UsbAttached`, `ScreenOff`, and `PostDuress`.
4. **Device Non-Bricking Sandbox Confinement (`SandboxSafety`):** Proves over modeled device transitions that StrongHold mutates strictly app-owned keystore aliases `{"org.stronghold.vault.k0", "org.stronghold.vault.k1", "org.stronghold.vault.kbio"}` and `<sandbox>/store/`, preserving external OS state, zero temp files, and zero network packets.

*Scope Limitation:* These Lean 4 theorems verify the protocol logic and algebraic reductions of the abstract specification models under their stated cryptographic hypotheses; they are not refinement-linked to the compiled Rust, Kotlin, or Swift machine binaries and do not establish concrete device wall-clock latency bounds.
