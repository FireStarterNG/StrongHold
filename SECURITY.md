# Security Policy & Threat-Model Disclosure (`v0.2.5`)

## Project Status

> **Experimental Research PoC — Use Synthetic Test Data Only.** Do **not** rely on StrongHold for personal safety or to hold the only copy of irreplaceable files. No independent commercial cryptographic audit or accredited physical forensic-extraction benchmark has been completed.

**Project StrongHold `v0.2.5` (`versionCode = 7`)** is an open-source **experimental counter-forensic engineering and laboratory evaluation release** dual-licensed under `MIT OR Apache-2.0` ([`LICENSE-MIT`](LICENSE-MIT) / [`LICENSE-APACHE`](LICENSE-APACHE)). The standardized replication benchmark in [`docs/FORENSIC_CHALLENGE_PROTOCOL.md`](docs/FORENSIC_CHALLENGE_PROTOCOL.md) defines proposed laboratory evaluation procedures for accredited examiners.

## Supported Versions

| Version | Build / `versionCode` | Status |
| :--- | :--- | :--- |
| **`0.2.5`** | `7` | Experimental research candidate (automated engine format-migration tests cover selected `v0.2.0`..`v0.2.5` layouts; same release signing certificate supports `adb install -r` over prior release-signed builds) |
| `<= 0.2.4` | `<= 6` | Superseded by `0.2.5` (contains pre-seqlock `KeyArena` tear window `V24-H1` and `v0.2.4` SAF/lifecycle edge cases fixed in `0.2.5`) |

## What Is Machine-Checked & Host-Tested

Every release cut must pass `./scripts/verify.sh --force` (and reproducible clean-room verification documented in [`REPRODUCIBLE_BUILD.md`](REPRODUCIBLE_BUILD.md)):

1. **Memory-Safe Rust Core & Audited FFI Leaf:**
   - `stronghold-crypto`, `stronghold-store`, and `stronghold-core` enforce `unsafe_code = "forbid"` via `[workspace.lints.rust]` and crate-root `#![forbid(unsafe_code)]`.
   - `stronghold-ffi` (`#![deny(unsafe_code)]`) isolates C-ABI, JNI, `mmap` / best-effort `mlock` / `MADV_DONTDUMP`, and async-signal-safe `SA_SIGINFO | SA_ONSTACK` fatal-signal (`SIGSEGV`, `SIGBUS`, `SIGABRT`) key-share zeroization, guarded by seqlock-fenced byte-wise `AtomicU8` zeroization (`WIPE_GENERATION` + `WIPES_IN_PROGRESS` `SeqCst` fencing) and `WIPE_EPOCH` mutation guards.
2. **Host Unit, Concurrency, & Crash-Recovery Regressions (`cargo test --workspace --locked` & `--release`):**
   - Multi-threaded `KeyArena` wipe-vs-catalog-save concurrency soak tests, `4096 B` AEAD page authentication, `<= 32 MiB` symmetric catalog bounds, `2 GiB` (`4 MiB` chunk) streaming `BLAKE3-256` integrity, `v3` `1`-page duress marker truncation fencing (`duress.marker.hdr.v3`), pre-encrypted `1`-page empty Decoy catalog cold-boot recovery (`repair_decoy_index_paged`), fail-closed post-duress Decoy catalog loading, and `--release` FFI `catch_unwind` isolation.
3. **Lean `4.36.0` Abstract-Model Proofs (`formal/Audit.lean`):**
   - Machine-checked conditional reductions (`CompositeKeySecurity`, `PqHybridCombiners`, `DuressAutomaton`, `SandboxSafety`) plus non-vacuity witnesses audited via `collectAxioms` to depend strictly on `[propext, Classical.choice, Quot.sound]`. These proofs check abstract specification models under stated hypotheses and are not formally refinement-linked to compiled Rust/Kotlin/Swift machine code.
4. **Mobile & Binary Hygiene Gates:**
   - Android checks cover JVM transfer-policy unit tests (`CounterForensicTransferPolicyTest`), APK permission allowlist (`0` `android.permission.INTERNET`) and manifest hardening flags (`debuggable` absent/`false`, `testOnly` absent/`false`, `android:memtagMode="sync"`), `16 KiB` ELF `PT_LOAD` and ZIP alignment, pinned release signer verification, and `100%` per-ZIP-entry SHA-256 equivalence against a separately built `app-release-unsigned.apk` (`scripts/check-apk.sh`). Manifest inspection alone does not audit third-party document providers or iOS OS-level network behavior.
   - Linux-side iOS Swift/FFI static contract & concurrency audit (`python3 -I -B scripts/check-ios-static.py`) and compiled native archive host-path hygiene checks (`python3 -I -B scripts/audit-native.py`, `scripts/check-clean-room.sh`). The iOS app has not yet been executed on a physical iPhone.

## What Remains Outside Software Guarantees

No user-space mobile application can eliminate hardware, kernel, or pre-import OS storage physics. Specifically:

1. **Live Kernel, Root, or Debugger Compromise During Unlock:** If an adversary already holds kernel/root execution, persistent implant hooks, or active debugger attachment on the device *while* the user enters `K_user` or views decrypted items, plaintext and derived session secrets are exposed.
2. **NAND Flash Translation Layer (`FTL`) & Copy-on-Write Remnants:** Mobile flash controllers (`UFS` / `NVMe`) and copy-on-write filesystems (`F2FS` on Android, `APFS` on iOS) remap physical NAND pages transparently for wear leveling. Userspace file truncation/overwrite cannot scrub retired FTL blocks; StrongHold therefore relies on **hardware-backed cryptographic erasure** (destroying the Primary slot's non-exportable StrongBox / TEE / Secure Enclave key first, then replacing `manifest.bin` and unlinking ciphertext `.blk` chunks) rather than ineffective multi-gigabyte `"rw"` userspace stream overwrites.
3. **External Provider & Pre-Import Storage Limits (`Copy` Default, `Move Into Vault` Off):** Android imports default to **Copy** (**Move Into Vault** starts **off** until opted in). When opted in on eligible local providers with complete metadata and confirmed `catalogDurable == true`, StrongHold verifies `100%` vault AEAD + `BLAKE3-256` read-back before requesting source deletion (subject to OS/provider `fsync` truthfulness). Provider deletion is provider-dependent and **cannot erase** prior plaintext extents, `fscrypt` filename caches, thumbnails, cloud backups, or `MediaProvider` `SQLite` `-wal` journal frames created outside StrongHold.
4. **Managed Heap Strings, Half-Share RAM Residency, & OS `fsync` Truthfulness:** While `KeyArena` pins one `32 B` XOR share per active session secret inside `16 KiB` best-effort `mlock` + `MADV_DONTDUMP` memory, its companion `32 B` mask and decrypted item payloads reside in standard process memory, transient UTF-8/UTF-16 `String` objects allocated by Android `ART` or Swift UI controls remain subject to runtime GC/ARC reclamation, and crash durability relies on the host kernel and storage controller honoring `fsync` / `F_FULLFSYNC`.
5. **Pending Third-Party Physical Extraction Bench Runs:** Commercial Cellebrite / GrayKey / Magnet AXIOM hardware benchmarks across the four-device matrix (`D1..D4` in [`docs/FORENSIC_CHALLENGE_PROTOCOL.md`](docs/FORENSIC_CHALLENGE_PROTOCOL.md)) remain open for independent laboratory replication.

## Reporting a Vulnerability

Please report suspected security vulnerabilities, cryptographic flaws, counter-forensic bypasses, or race conditions privately through **GitHub Security Advisories (Private Vulnerability Reporting)** on this repository:

1. Navigate to the repository's **Security** tab on GitHub.
2. Click **Report a vulnerability** to open a private advisory draft directly with the maintainers (`0` personal email addresses are used for intake).
3. Include the affected commit or release tag (`v0.2.5`), target platform/OS version, reproduction harness or proof-of-concept test, and concrete threat-model impact.

Please allow reasonable time for triage, regression-test authoring, and coordinated release before public disclosure.
