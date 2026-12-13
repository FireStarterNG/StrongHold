# Reproducible & Verifiable Build Guide (`v0.2.5`)

This guide documents the toolchain versions, path-remapped compilation commands, offline out-of-tree Android release signing workflow, and separate-unsigned-reference per-ZIP-entry equivalence checks used to build and audit **Project StrongHold `v0.2.5` (`versionCode = 7`)**.

## 1. Toolchain Versions

| Component | Version | Source / Enforcement |
| :--- | :--- | :--- |
| **Rust Toolchain** | **`1.100.0`** (`clippy`, `rustfmt`) | [`rust-toolchain.toml`](rust-toolchain.toml) (`--locked` against [`Cargo.lock`](Cargo.lock)) |
| **Rust MSRV** | **`1.88.0`** (Edition `2024`) | [`Cargo.toml`](Cargo.toml) (`rust-version = "1.88"`) |
| **Lean 4 Prover** | **`4.36.0`** (`leanprover/lean4:v4.36.0`) | [`formal/lean-toolchain`](formal/lean-toolchain) + [`formal/Audit.lean`](formal/Audit.lean) |
| **Gradle Runtime / Compiler Targets** | **`JDK 21`** for Gradle, Java & Kotlin bytecode target **`17`** | [`.github/workflows/release-binaries.yml`](.github/workflows/release-binaries.yml) & [`mobile/android/app/build.gradle.kts`](mobile/android/app/build.gradle.kts) |
| **Android SDK** | **`compileSdk = 36`** (`targetSdk = 36`, `minSdk = 34`) | [`mobile/android/app/build.gradle.kts`](mobile/android/app/build.gradle.kts) |
| **Android Build-Tools** | **`36.0.0`** (`zipalign`, `apksigner`, `aapt2`) | Android SDK `build-tools;36.0.0` |
| **Android NDK** | **`27.0.12077973`** (`16 KiB` ELF max-page-size) | Enforced against NDK `source.properties` (`Pkg.Revision`) in `build.gradle.kts` |
| **`cargo-ndk`** | **`4.1.2`** | Invoked by Gradle `buildRustFfi` task (`arm64-v8a`, `x86_64`) |
| **Gradle Wrapper** | **`8.10.2`** | [`mobile/android/gradle/wrapper/gradle-wrapper.properties`](mobile/android/gradle/wrapper/gradle-wrapper.properties) (`distributionSha256Sum=31c55713e40233a8303827ceb42ca48a47267a0ad4bab9177123121e71524c26`) |
| **Python (Audit Scripts)** | **Python `3.10+`** (`python3 -I -B`) | Isolated mode (`-I`) + zero bytecode cache (`-B`) across all verification scripts |
| **iOS `.ipa` Packaging** | **macOS `15+`**, **Xcode `16+`**, **`XcodeGen`** | [`mobile/ios/project.yml`](mobile/ios/project.yml) (`SWIFT_VERSION: "5.0"`, `INFOPLIST_FILE: Info.plist`) |

Required Rust cross-compilation targets:

```bash
rustup target add \
  aarch64-linux-android \
  x86_64-linux-android \
  aarch64-apple-ios \
  aarch64-apple-ios-sim
```

---

## 2. Clean-Room Path Remapping (`--remap-path-prefix`)

To prevent build-machine usernames or workspace directories from leaking into DWARF/panic strings inside compiled `.so` and `.a` binaries, every native release target is compiled with `CARGO_ENCODED_RUSTFLAGS` using ASCII `0x1f` unit separators:

```bash
SEP="$(printf '\x1f')"
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${PWD}=/stronghold${SEP}--remap-path-prefix=${HOME}/.cargo=/cargo${SEP}--remap-path-prefix=${HOME}/.rustup=/rustup"
```

- **Android (`mobile/android/app/build.gradle.kts`):** `buildRustFfi` injects these `--remap-path-prefix` flags alongside `-C link-arg=-Wl,-z,max-page-size=16384` for `aarch64-linux-android` (`arm64-v8a`) and `x86_64-linux-android` (`x86_64`), outputting directly into `mobile/android/app/build/generated/jniLibs`.
- **iOS (`scripts/build-ios-dist.sh`):** Cross-compiles `aarch64-apple-ios` and `aarch64-apple-ios-sim` `libstronghold_ffi.a` archives with the same `--remap-path-prefix` flags, audits every archive via `python3 -I -B scripts/audit-native.py`, copies `stronghold_ffi.h`, and writes `dist/ios/SHA256SUMS`:
  ```bash
  ./scripts/build-ios-dist.sh
  (cd dist/ios && sha256sum -c SHA256SUMS)
  ```

---

## 3. Building & Verifying the Android APK (`100%` ZIP-Entry Equivalence)

### Step 3.1: Compile Unsigned Release APK & Run JVM Unit Tests

```bash
(
  cd mobile/android
  ./gradlew testDebugUnitTest assembleRelease --no-daemon
)
```

This produces `mobile/android/app/build/outputs/apk/release/app-release-unsigned.apk` (`versionName = "0.2.5"`, `versionCode = 7`).

### Step 3.2: Offline Out-of-Tree `16 KiB` Alignment & Release Signing (Maintainers Only)

Production release signing keys are **never** stored in GitHub Secrets or unattended CI environments (CI builds `app-release-unsigned.apk` and validates packaging using a throwaway ephemeral test key). External reviewers verifying a published release APK should skip local signing, place the published `stronghold-v0.2.5.apk` into `dist/stronghold-v0.2.5.apk`, keep the freshly built `app-release-unsigned.apk` from Step 3.1, and proceed directly to Step 3.3:

```bash
mkdir -p dist
zipalign -f -P 16 4 \
  mobile/android/app/build/outputs/apk/release/app-release-unsigned.apk \
  dist/stronghold-v0.2.5-aligned.apk

apksigner sign \
  --v1-signing-enabled false \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --ks "$STRONGHOLD_RELEASE_KEYSTORE" \
  --out dist/stronghold-v0.2.5.apk \
  dist/stronghold-v0.2.5-aligned.apk

rm -f dist/stronghold-v0.2.5-aligned.apk
```

### Step 3.3: Verify `100%` Per-ZIP-Entry SHA-256 Equivalence & Manifest Hardening (`scripts/check-apk.sh`)

Because Android APK Signature Scheme `v2 + v3` stores its cryptographic signature inside the **APK Signing Block** immediately before the ZIP Central Directory—without modifying any packaged file entry or adding legacy `META-INF/*.SF` JAR files—every single ZIP entry inside `dist/stronghold-v0.2.5.apk` is byte-for-byte identical to the unsigned Gradle output `app-release-unsigned.apk` (`zipalign -P 16` adjusts only uncompressed local-header alignment padding outside entry payloads).

Run `scripts/check-apk.sh` against the signed APK and the **separate** unsigned reference APK (`check-apk.sh` rejects self-copies and signed reference APKs):

```bash
UNSIGNED_REFERENCE_APK=mobile/android/app/build/outputs/apk/release/app-release-unsigned.apk \
  ./scripts/check-apk.sh dist/stronghold-v0.2.5.apk
```

`scripts/check-apk.sh` verifies:
1. **`100%` Per-ZIP-Entry Equivalence (`python3 -I -B`):** Rejects self-copies or already-signed references, then confirms `dist/stronghold-v0.2.5.apk` and `app-release-unsigned.apk` have the **exact same ZIP entry set, uncompressed byte lengths, compression types, and per-entry SHA-256 digests** across all `433` packaged entries (`classes*.dex`, `AndroidManifest.xml`, `resources.arsc`, `res/**`, and `lib/{arm64-v8a,x86_64}/libstronghold_ffi.so`).
2. **ZIP & `16 KiB` ELF Alignment:** Verifies `zipalign -c -P 16 4` and `PT_LOAD` `p_align >= 16384` (`0x4000`) + host-path cleanliness (`python3 -I -B scripts/audit-native.py`) on every packaged `.so`. *(Runtime `pageSizeCompat=0` is read separately from an installed device via `dumpsys package`.)*
3. **Manifest Security & Permission Allowlist:** Inspects `aapt2 dump xmltree` and `aapt2 dump permissions` to assert `versionName = 0.2.5`, `versionCode = 7`, `debuggable` absent/`false`, `testOnly` absent/`false`, `android:memtagMode="sync"`, and `0` permissions outside `{USE_BIOMETRIC, USE_FINGERPRINT, DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION}` (`0` `android.permission.INTERNET`).
4. **Release Certificate Pin:** Runs `apksigner verify` for the APK's `minSdk = 34` SDK range and checks the pinned release signer SHA-256 digest in `.release-cert.sha256` (`23a3963fd8e21ba90b7564d68b973f8cb7eb4b2cc8d5b95caf02d8cb2d2c548d`, enabled by default via `CHECK_RELEASE_CERT=1`; CI ephemeral test builds pass `CHECK_RELEASE_CERT=0` and do not attest the release signer).

---

## 4. Unified Repository Verification Gate (`scripts/verify.sh`)

Enable the repository's UTC/clean-room pre-commit hook once per clone:

```bash
git config --local core.hooksPath .githooks
```

A clean Git clone contains zero tracked `dist/` binaries. Before running the full gate, run Step 2 (`./scripts/build-ios-dist.sh`) and Step 3.1 (`assembleRelease` to produce `app-release-unsigned.apk`), and stage the signed release APK at `dist/stronghold-v0.2.5.apk`. On macOS hosts, the local Xcode check builds the `arm64` simulator target, while `.github/workflows/release-binaries.yml` (`ios-ipa`) packages the unsigned device `.ipa` separately:

```bash
# Maintainer run with ~/.config/stronghold/clean-room-denylist present:
./scripts/verify.sh --force

# External verifier run against the pinned release APK without a private local denylist file
# (keeps CHECK_RELEASE_CERT=1 and enforces unsigned-vs-signed 433/433 entry equivalence):
CLEAN_ROOM_ALLOW_NO_DENYLIST=1 ./scripts/verify.sh --force
```
