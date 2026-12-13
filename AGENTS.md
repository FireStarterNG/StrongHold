# Project StrongHold — Agent Navigation Map

Use `rg -n` and ranged `read_file` (`StartLine`/`EndLine`) on target symbols rather than reading full files up front.

## Crate Safety & Module Map
- Workspace lints (`Cargo.toml` `[workspace.lints.rust]` + crate roots) enforce `unsafe_code = "forbid"` across all pure-Rust crates; only `crates/stronghold-ffi` overrides with `#![deny(unsafe_code)]`.
- `crates/stronghold-crypto` (`#![forbid(unsafe_code)]`): `Argon2id` arena KDF (`kdf.rs`), `XChaCha20-Poly1305` (`aead.rs`), `ML-KEM-768 + X25519` (`pq_kem.rs`), `ML-DSA-65 + Ed25519` (`pq_sig.rs`).
- `crates/stronghold-store` (`#![forbid(unsafe_code)]`): `4096 B` Chameleon `manifest.bin` (`manifest.rs`), `4096 B` AEAD pages (`pages.rs`), `<= 32 MiB` catalog + `4 MiB` streamed `.blk` chunks (`index.rs`), Quick-Drop `v1`/`v2` (`quick_drop.rs`).
- `crates/stronghold-core` (`#![forbid(unsafe_code)]`): `StrongHoldEngine`, two-phase silicon-first duress & `v3` `1`-page marker header, seqlock-fenced `KeyArenaProvider` trait + `ArenaProtectedKey32` wrapper (`key_arena.rs`), `EXIF` stripper (`exif.rs`), `.shvault` archives (`shvault.rs`).
- `crates/stronghold-ffi` (`#![deny(unsafe_code)]`, audited FFI leaf): C-ABI (`src/lib.rs`), UTF-16 JNI + streaming `BLAKE3` (`src/jni_bridge.rs`), `WIPE_EPOCH`-fenced JSON dispatcher (`src/dispatch.rs`), Unix `mmap`/`mlock`/`MADV_DONTDUMP` + fatal-signal `KeyArena` (`src/key_arena.rs`).
- `formal/`: Lean `4.36.0` proofs (`StrongHoldFormal/*.lean`) + axiom gate (`Audit.lean`).

## Mobile & Canonical Packaging Entrypoints
- **Android (`mobile/android/app/`):** `build.gradle.kts` (`buildRustFfi` task hooked into `preBuild` compiles `cargo ndk` into `build/generated/jniLibs` — do not create `src/main/jniLibs`). Test & package via `(cd mobile/android && ./gradlew testDebugUnitTest assembleRelease --no-daemon)`.
- **iOS (`mobile/ios/`):** Tracked C header lives at `mobile/ios/Sources/CStrongHoldFfi/include/stronghold_ffi.h` (`project.yml` sets `INFOPLIST_FILE: Info.plist`). Package `dist/ios/` via `./scripts/build-ios-dist.sh`.
- **Specifications & Docs:** Baseline architecture in `SPEC-v0.1.0.md`; `v0.2.4` historical contract in `SPEC-v0.2.4.md`; `v0.2.5` public-release contract in `SPEC-v0.2.5.md`; threat boundaries in `SECURITY.md`; build verification in `REPRODUCIBLE_BUILD.md`; lab protocol in `docs/FORENSIC_CHALLENGE_PROTOCOL.md`.

## Verification & Commit Gate
- Enable hooks once per clone: `git config core.hooksPath .githooks`.
- Full gate: `./scripts/verify.sh --force` (use `VERIFY_ALLOW_NOT_RUN=apk,android-unit,ios-lib` only when cross-target SDKs or signed APKs are absent).
- Pre-commit hook (`.githooks/pre-commit`): runs `./scripts/verify.sh --fast` (code-subtree `.git/.verified-fast-tree` stamp + `scripts/check-clean-room.sh`). Always invoke Python with `python3 -I -B` and commit fast-forward with `TZ=UTC` (`+0000`).
