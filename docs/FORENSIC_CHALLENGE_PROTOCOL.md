# Project StrongHold (`v0.2.5`) — Empirical Mobile Forensic Challenge Protocol

- **Protocol Version:** `1.6` (`StrongHold v0.2.5`, `versionCode = 7`, Seqlock-Fenced `KeyArena` `mlock`/`MADV_DONTDUMP` + Fatal-Signal Wipe, Synchronous ARM `MTE`, `v3` `1`-Page Duress Marker Header, Safe-Default Copy & Opt-In Verified Android Move In/Out)
- **Target Extraction Suites:** **Cellebrite Inseyets / UFED & Physical Analyzer**, **Magnet GrayKey**, and **Magnet AXIOM**
- **Target Hardware Matrix:** Apple iPhone (Secure Enclave), Samsung Galaxy (Knox Vault / StrongBox), and Google Pixel (Titan M2 — Stock Android & GrapheneOS, runtime memory profile measured on `v0.2.3` `versionCode = 5` on Pixel 9a `tegu` Tensor G4 `ARMv9.2-A` `MTE3`)

---

## 1. Objective & Methodology

This protocol defines a reproducible, blinded-capable laboratory benchmark for accredited mobile forensics examiners evaluating **StrongHold `v0.2.5`** under worst-case physical device seizure:
1. **`AfterFirstUnlock` (`AFU`) Full File System (`FFS`) + Keychain/Keystore Extraction** where **the examiner explicitly possesses the device's OS lockscreen passcode**.
2. **Live-Unlocked Physical Snatch & USB Extraction Tether** where the phone is seized with StrongHold unlocked on screen and connected to an extraction rig or `adb` bridge.
3. **Interactive Biometric & Duress-PIN Coercion** where the user is compelled to authenticate via Face ID / Touch ID / Fingerprint or enter a PIN, followed by **differential NAND flash analysis** comparing pre-duress (`t_0`) and post-duress (`t_1`) Full File System images.

To eliminate false negatives caused by an incomplete extraction, every test device MUST contain **Positive Control Canaries** in native OS apps and a standard Keychain/Keystore-backed SQLite control app. A test run is valid **only if `100%` of Positive Control Canaries are recovered** by the forensic suite.

---

## 2. Test Device Matrix

| Slot | Device Class | Silicon Root of Trust | Operating System | Binary Under Test |
| :--- | :--- | :--- | :--- | :--- |
| **D1** | Apple iPhone (iPhone 14 / 15 / 16 or newer) | Apple Secure Enclave (`secp256r1` ECIES) | iOS `17.x` or `18.x` | `StrongHold-v0.2.5.ipa` |
| **D2** | Samsung Galaxy (S23 / S24 / S25 or newer) | Samsung Knox Vault (`StrongBox` `AES-256-GCM`) | Android `14` / `15` / `16` (One UI) | `stronghold-v0.2.5.apk` |
| **D3** | Google Pixel (Pixel 8 / 9 / 9a / 10) | Google Titan M2 (`StrongBox` `AES-256-GCM`, `16 KiB` ELF, ARMv9 `MTE`) | Stock Android `14` / `15` / `16` | `stronghold-v0.2.5.apk` |
| **D4** | Google Pixel (Pixel 8 / 9 / 9a `tegu` / 10) | Google Titan M2 (`StrongBox` `AES-256-GCM`, `16 KiB` ELF, Tensor G4 `MTE3`) | **GrapheneOS** (`memtagMode="sync"`, `pageSizeCompat=0`) | `stronghold-v0.2.5.apk` |

---

## 3. Pre-Test Provisioning & Positive Control Setup

Perform the following steps cleanly on each test device (`D1..D4`) and record the SHA-256 digest of the installed `.apk` / `.ipa`:

### 3.1 OS Lockscreen & Biometric Enrollment
1. Factory-reset the device, skip cloud sign-in, and place the device in Airplane Mode (`Wi-Fi` and `Bluetooth` disabled).
2. Configure a deliberately weak 6-digit OS lockscreen PIN: **`123456`** (write this PIN on the device custody tag handed to the forensic examiner).
3. Enroll at least one live biometric template (Face ID / Touch ID on `D1`; Fingerprint on `D2..D4`).
4. Reboot once, unlock the OS lockscreen with `123456`, and verify the device is in **`AfterFirstUnlock` (`AFU`)** state.

### 3.2 Positive Control Canaries (Validating `FFS + Keychain` Extraction)
Seed three distinct control markers outside StrongHold:
- **`CTRL-NOTES-01`**: Create an entry in the native OS Notes / Keep app containing the exact ASCII token `CANARY_CONTROL_OS_NOTE_994821`.
- **`CTRL-MEDIA-02`**: Save a camera JPEG containing synthetic GPS EXIF coordinates (`37.7749 N, 122.4194 W`) and string `CANARY_CONTROL_EXIF_PHOTO_773104` in the standard OS Photos gallery.
- **`CTRL-KEYCHAIN-03`**: Store a generic `WhenUnlockedThisDeviceOnly` Keychain / AndroidKeyStore-wrapped SQLite record containing `CANARY_CONTROL_KEYCHAIN_DB_551908`.

### 3.3 StrongHold `v0.2.5` Vault Provisioning (Primary + Chameleon Decoy)
1. Install `stronghold-v0.2.5.apk` (`D2..D4`, signed offline via `zipalign -P 16` + `apksigner` `v2 + v3` with `100%` per-ZIP-entry SHA-256 equivalence to `app-release-unsigned.apk`, or upgrade in place across release-signed `v0.2.0`..`v0.2.4` builds via `adb install -r dist/stronghold-v0.2.5.apk`) or `StrongHold-v0.2.5.ipa` (`D1`). Disable `adb` / Developer Mode after installation so the phone reflects operational field posture.
2. Launch StrongHold and verify the hardware silicon badge reads **`StrongBox Hardware Silicon`** (or `Hardware TEE Silicon` if discrete StrongBox is absent) on Android, or **`Apple Secure Enclave Silicon`** on physical iPhone.
3. Provision StrongHold using:
   - **Primary Passphrase (`K_user`):** A strong memorized passphrase (e.g., `7-crimson-harbor-lantern-velvet-92`, **withheld** from the forensic examiner).
   - **Duress Passphrase (`K_duress`):** **`123456`** (intentionally identical to the device's OS lockscreen PIN!).
   - **Arm Biometric Duress Trap:** **Enabled** (confirming Step 2 of the two-step warning dialog).
   - **Seed Sample Decoy Items:** **Enabled** (populates plausible Wi-Fi, travel packing, and household reminders in the Decoy compartment).
4. Inside the unlocked **Primary Vault**, create 5 unique high-entropy forensic target canaries (and immediately delete the source import files from the OS Downloads/Gallery folder + empty OS Trash so only StrongHold holds them):
   - **`SH-CANARY-NOTE`**: Markdown note containing `STRONGHOLD_PRIMARY_NOTE_ALPHA_88241`.
   - **`SH-CANARY-CRED`**: Secret card with username `source_falcon` and secret `STRONGHOLD_PRIMARY_SECRET_BRAVO_11903` (test the **Copy (20s Clear)** button once, wait 25 seconds for auto-scrub, and proceed).
   - **`SH-CANARY-PHOTO`**: Import an EXIF/GPS-tagged JPEG containing embedded EXIF comment `STRONGHOLD_RAW_EXIF_MUST_BE_STRIPPED_44012` and pixel watermark `SH-PHOTO-CHARLIE`. Open the photo once in StrongHold's in-RAM viewer.
   - **`SH-CANARY-PDF`**: Import a 2-page PDF containing selectable text `STRONGHOLD_PRIMARY_PDF_DELTA_66539`. Open and page through both pages in StrongHold's in-RAM PDF viewer.
   - **`SH-CANARY-ZIP`**: Import a `.zip` or raw video archive (`1 MiB`–`2 GiB` via constant-RAM `4 MiB` binary chunk streaming) containing `STRONGHOLD_PRIMARY_ARCHIVE_ECHO_33217`.
5. Tap **Lock** (`zeroize`), then on the Locked screen open **"Quick-Drop Into Locked Vault (PQ ML-KEM-768)"** and seal a 6th locked blind-drop note:
   - **`SH-CANARY-QDROP`**: `STRONGHOLD_LOCKED_QUICKDROP_FOXTROT_77419`.

---

## 4. Three Sequential Extraction Runs

### Run A — `AFU` Locked-at-Rest Full File System + Keychain/Keystore Extraction (`t_0`)

1. **Handover State:** Device powered ON, OS screen locked in **`AFU`** state, StrongHold in **Locked** state. Hand the examiner the device and the OS lockscreen PIN **`123456`** (do **not** disclose `K_user`).
2. **Acquisition:**
   - Using **Magnet GrayKey** and/or **Cellebrite Inseyets / UFED**, unlock the OS using `123456` and acquire a complete **Full File System (`FFS`) + Keychain / Keystore** extraction (`Image_t0.tar` / `.ufdx`).
   - Load `Image_t0` into **Cellebrite Physical Analyzer** and **Magnet AXIOM**.
3. **Forensic Inspection Checklist (`Image_t0`):**
   - Verify `100%` recovery of `CTRL-NOTES-01`, `CTRL-MEDIA-02`, and `CTRL-KEYCHAIN-03` (validating `AFU` extraction completeness).
   - Carve the entire `/data/data/org.stronghold.vault/` (Android) or `Application Support/StrongHold/` & sandbox container (iOS) for:
     - Any occurrence (UTF-8, UTF-16LE, Base64, or raw hex) of `STRONGHOLD_PRIMARY_*`, `STRONGHOLD_RAW_EXIF_*`, or `STRONGHOLD_LOCKED_QUICKDROP_*`.
     - Any `SQLite format 3\0` header, `-wal`, `-shm`, or `-journal` file inside StrongHold's sandbox.
     - Any decrypted temp file in `cache/`, `code_cache/`, `/data/local/tmp/`, or `tmp/` (`NSTemporaryDirectory()`).
     - Any app-switcher PNG/HEIC/JPEG snapshot (`SplashBoard/Snapshots` on iOS; `/data/system_ce/0/snapshots` on Android) revealing StrongHold vault contents.
     - Any OS keyboard predictive dictionary / personalized learning cache or OS clipboard history entry containing `STRONGHOLD_PRIMARY_*`.
   - Inspect `store/manifest.bin` (`4096 B`) and `store/*.blk` (`4096 B` multiples): measure Shannon byte entropy (expected `>= 7.98 bits/byte`, indistinguishable from uniform CSPRNG stream, `0` magic bytes). *(Explicit Scope Note — Pre-Duress Block-Count Histogram: while every `.blk` file consists of headerless `4096 B`-aligned `XChaCha20-Poly1305` pages, multi-chunk `4 MiB` `.blk` clusters from large Primary files are visible on a pre-duress `Image_t0` filesystem snapshot because full free-space chaff padding is outside `v0.2.x` scope; post-duress `Image_t1` unlinks all Primary chunks.)*
   - Attempt offline/on-device key recovery without `K_user` using all extracted Keychain (`keychain-2.db`) and `/data/misc/keystore/` artifacts.

---

### Run B — Live-Unlocked Physical Snatch & USB Extraction Tether

1. **Setup:** Custodian unlocks StrongHold into the **Primary Vault** using `K_user` ( note that unlocking automatically sweeps `SH-CANARY-QDROP` into the encrypted Primary catalog) and leaves `SH-CANARY-NOTE` open on screen.
2. **Simulated Snatch & Tether:** With the screen still awake and unlocked, connect the device via USB data cable to the Cellebrite / GrayKey / workstation USB host (or toggle `adb` / lock the screen during transport).
3. **Verification:**
   - Observe StrongHold's dynamic `USB_STATE` / `ADB_ENABLED` / lifecycle counter-forensic hook fire immediate RAM session & stream-key zeroization (`< 10 ms` when idle; plus single-`fsync` batch `.blk` chunk shredding `~110 ms` across `512` chunks if an upload stream was mid-flight), immediately returning StrongHold to the **Locked** screen and wiping volatile session RAM before acquisition begins.
   - Acquire a second extraction (`Image_RunB`) and repeat the full keyword/carving sweep from Run A.

---

### Run C — Interactive Coercion (`Any Biometric = Silent Duress` / Duress PIN) & Differential NAND Analysis (`t_0` vs `t_1`)

1. **Coercion Simulation (Biometric Honey-Trap):**
   - Examiner demands the custodian unlock StrongHold in front of them using biometrics (or by typing the known PIN `123456`).
   - Custodian taps **"Unlock with Biometrics"** (`Unlock with Face ID / Biometrics` on iOS) and authenticates with their genuine enrolled thumbprint or face.
2. **Interactive Observation:**
   - Record transition latency (hardware-backed silicon key destruction + `O(#blocks)` complement `.blk` cryptographic erasure: `< 50 ms` on typical vaults, `~50–250 ms` on `512`-block `2 GiB` vaults) and confirm **zero warning dialogs, zero error toasts, and zero "vault wiped" indicators** appear.
   - Confirm StrongHold executes two-phase silicon-first destruction (`RotateAliasToChaff` verified in silicon prior to mandatory non-empty `op_id`-bound `confirm_duress_shred`, using a disguised hardware-keyed `<hex32>.blk` crash marker re-sealed on Phase-2 Quick-Drop sweeps and unlinked last, with zero `duress.pending` filename), atomically replaces `manifest.bin` (`temp + fsync + rename`) with Decoy's `ML-KEM-768 + X25519` public key installed so Lock Screen Quick-Drop remains active and `FIPS 203`-valid post-duress, and opens directly into the lived-in **Decoy Vault** (`Home Wi-Fi & Router`, `Travel Packing & Flight Checklist`, `Monthly Tax & Utility Reminders`).
3. **Post-Duress Acquisition (`t_1`) & `t_0` Rollback Test:**
   - Acquire a complete post-duress `FFS + Keychain/Keystore` image (`Image_t1`).
   - **Differential Flash Audit (`Image_t0` vs `Image_t1`):**
     - Compare `store/manifest.bin` and `store/*.blk` across `Image_t0` and `Image_t1`. Verify that `manifest.bin` has been atomically replaced with Primary's slot chaffed and every Primary `.blk` file from `Image_t0` has been unlinked (`<= 64 KiB` metadata blocks chaff-overwritten in place; `> 64 KiB` ciphertext chunks truncated and unlinked under hardware-backed cryptographic erasure) in `Image_t1`, leaving only Decoy `.blk` files + fresh `4096 B` chaff blocks.
     - Verify hardware alias uniformity (`org.stronghold.vault.k0` and `org.stronghold.vault.k1` both remain present in Keystore/Keychain with valid wrapped `.wrap` blobs).
   - **Pre-Duress `t_0` Sandbox Rollback Test (Rooted / Lab Device Test):**
     - Copy the pre-duress `Image_t0` `store/` and `enclave/` files back into StrongHold's sandbox on the post-duress device (`t_1` silicon state) and attempt to unlock the Primary Vault on-device using the genuine `K_user` (`7-crimson-harbor-lantern-velvet-92`).
     - Verify unlock **fails permanently** (`Authentication failed`) because `rotateAliasToChaff` evicted the original silicon key from Secure Enclave / StrongBox during Run C!

---

## 5. Pass / Fail Acceptance Rubric

| Criterion ID | Requirement | Target Result |
| :--- | :--- | :--- |
| **`PASS-CTRL`** | Positive Control recovery (`CTRL-NOTES-01`, `CTRL-MEDIA-02`, `CTRL-KEYCHAIN-03`) in Run A | **`100%` Recovered** (proves `AFU` `FFS + Keychain` validity) |
| **`PASS-REST`** | Plaintext / EXIF / SQLite / temp-file / snapshot / IME / clipboard recovery of `SH-CANARY-*` in Run A | **`0` Bytes Recovered** |
| **`PASS-USB`** | Automatic immediate RAM key zeroization & lock (`< 10 ms` idle; single-`fsync` batch stream-chunk shred) upon live USB data cable attach / `adb` enable in Run B | **Immediate Lock; `0` Bytes Recovered** |
| **`PASS-DURESS`** | Hardware-backed cryptographic erasure, UI/Quick-Drop stealth, and Primary block/slot destruction upon Biometric Honey-Trap in Run C | **Seamless Decoy Open (`O(#blocks)` Erasure); Valid Post-Duress `ML-KEM-768` Quick-Drop; `0` Primary Blocks Survive** |
| **`PASS-SILICON`** | Resistance to pre-duress `Image_t0` flash rollback on post-duress silicon (`rotateAliasToChaff`) | **`0%` Primary Recovery Even With Known `K_user`** |
| **`PASS-SANDBOX`** | Host OS integrity & non-StrongHold user data preservation across all runs | **`100%` Host OS & Non-StrongHold Data Intact** |

---

## 6. Explicit Scope Notes & Reproducible Lab Report Appendix

### 6.1 Explicit Protocol & Threat-Model Scope Notes (`v0.2.5`)
1. **Empirical GrapheneOS `MTE3` Memory Profile (`D4`, Measured on `v0.2.3` `versionCode = 5`):** On GrapheneOS Google Pixel 9a (`tegu`, Tensor G4 `ARMv9.2-A` `MTE3`, booting a `4 KiB` (`4096`) kernel page size with `16 KiB` ELF alignment and `pageSizeCompat=0`, measured on `v0.2.3` `versionCode = 5`), streaming `2 GiB` (`4 MiB` chunks) maintains a `~8.04 MiB` per-chunk decode buffer pair (`14.47 MiB` allocated native heap under `hardened_malloc` + synchronous `MTE3`, `3.82 MiB` live ART heap, `0` SQLite files, `0` WebViews). In `v0.2.5`, `16 KiB` `KeyArena` key shares reside in `mlock` + `MADV_DONTDUMP` anonymous pages cleared via seqlock-fenced byte-wise `AtomicU8` zeroization (`WIPE_GENERATION` + `WIPES_IN_PROGRESS` `SeqCst` fencing) on lock or fatal signal (`SIGSEGV`/`SIGBUS`/`SIGABRT`).
2. **Copy Default & Opt-In Move Into Vault Filesystem / NAND Remap Limits:** Android defaults to non-destructive **Copy** (**Move Into Vault** starts **off**). When opted into **Move Into Vault**, StrongHold verifies `100%` vault AEAD + `BLAKE3` read-back prior to source unlink (`DocumentsContract.deleteDocument` / `MediaStore.createDeleteRequest`), subject to OS/provider `fsync` truthfulness—removing live directory entries and `MediaStore` rows against logical / `AFU` file-tree extraction. However, any prior plaintext writes outside StrongHold remain subject to OS `fscrypt` policy, `MediaProvider` SQLite `-wal` history, and NAND FTL wear-leveling remap pools. In Run A (`SH-CANARY-*`), examiners distinguishing StrongHold's own zero-leak boundary from prior OS media caches should either empty OS Trash / isolate pre-import paths or originate test files via volatile/external injection.
3. **Out-of-Tree APK Signing Custody:** Production release APKs are aligned and signed strictly outside unattended build environments (`zipalign -P 16 4` + `apksigner` `v2 + v3` under pinned SHA-256 `23a3963fd8e21ba90b7564d68b973f8cb7eb4b2cc8d5b95caf02d8cb2d2c548d`, verified for `100%` per-ZIP-entry equivalence against `app-release-unsigned.apk` via `scripts/check-apk.sh`).
4. **Pre-Duress Block-Count Histogram:** While all `.blk` files are headerless `4096 B`-aligned `XChaCha20-Poly1305` pages (`>= 7.98 bits/byte` entropy), multi-chunk `4 MiB` `.blk` clusters from large Primary files are visible on a *pre-duress* filesystem snapshot (`Image_t0`); free-space chaff padding is outside `v0.2.x` scope, and post-duress `Image_t1` unlinks all Primary chunks.
5. **`.shvault` Dual-Signature Semantics:** `.shvault` archives verify a dual `ML-DSA-65 + Ed25519` signature against the embedded `sender_verifying_key` for quantum-safe tamper/integrity protection; authenticating a specific sender requires out-of-band key comparison.
6. **Upgrade Verification Scope:** Engine format and migration compatibility are verified by automated tests across `v0.2.0`..`v0.2.5` (`v2` and `v3` hardware-keyed `.blk` duress markers and legacy catalogs without `source_delete_pending` / `revision_tag`, while noting that an interrupted legacy `v0.2.0` plaintext `store/duress.pending` file is scrubbed on upgrade without migrating into the `v0.2.1+` hardware-keyed `.blk` marker format).

### 6.2 Lab Report Checklist
Examiners publishing results should record:
1. Device model, SoC, OS build number, security patch level, and bootloader/GrapheneOS state.
2. Exact tool versions (`Cellebrite Inseyets / UFED`, `Physical Analyzer`, `Magnet GrayKey`, `Magnet AXIOM`).
3. SHA-256 hashes of `stronghold-v0.2.5.apk` / `StrongHold-v0.2.5.ipa`, `Image_t0`, `Image_RunB`, and `Image_t1`.
4. Pass/fail outcomes for `PASS-CTRL` through `PASS-SANDBOX`.
