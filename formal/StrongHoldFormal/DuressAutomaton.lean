/-
  Project StrongHold v0.1.0 — Formal Verification Suite
  Theorem 3 (`SPEC-v0.1.0.md §8.3`): Set-Complement Duress Erasure, `PostDuress` Irreversibility
  (Even Under Pre-Duress `t_0` NAND Snapshot Rollback), and Zero Primary RAM Secrets.

  Models the two-phase silicon-first duress automaton implemented in `crates/stronghold-core/src/lib.rs`
  (`finish_unlock` -> native `rotateAliasToChaff` -> `confirm_duress_shred` + hardware-keyed `<hex32>.blk` crash recovery)
  and counter-forensic lifecycle transitions (`Locked`, `UsbAttached`, `ScreenOff`, `PostDuress`).

  Proves constructively in core Lean 4 (with zero `sorry` and zero custom `axiom` declarations):
  1. Set-Complement Duress Erasure (`set_complement_duress_erasure` & `duress_wipes_all_primary_and_quickdrop`):
     Upon *either* the Biometric Honey-Trap trigger (`Any Biometric = Silent Duress`) OR the Duress
     Passphrase trigger—without requiring `K_user`!—every surviving block `b` satisfies
     `b ∈ LiveBlocks(Decoy) ∪ FreshChaff`, proving 100% erasure of Primary index blocks,
     Primary attachment payload blocks, and unindexed Locked Quick-Drop blocks.
  2. Irreversible `PostDuress` Non-Recoverability Under Pre-Duress `t_0` Flash Rollback
     (`post_duress_irreversible_under_t0_flash_rollback`):
     Evicting `s_hw_primary` from Secure Enclave / StrongBox silicon via `rotateAliasToChaff`
     makes Primary recovery impossible on-device even if a forensic examiner captured a full
     pre-duress `t_0` NAND flash image and flashes it back onto the phone after duress!
  3. Zero Primary RAM Secrets (`zero_primary_ram_secrets_across_lock_usb_screenoff_duress`):
     Volatile RAM holds zero Primary secrets in `Locked`, `UsbAttached`, `ScreenOff`, and `PostDuress`.
-/

namespace StrongHoldFormal.DuressAutomaton

/-- 16-byte random `.blk` file identifier modeled as `Nat` with decidable equality. -/
abbrev BlockId := Nat

/-- Abstract 256-bit secret value stored in silicon enclave slots or key derivations. -/
abbrev SecretId := Nat

/-- Hardware enclave alias index (`0 -> org.stronghold.vault.k0`, `1 -> org.stronghold.vault.k1`). -/
inductive AliasIndex where
  | k0
  | k1
  deriving DecidableEq, Repr

/-- Returns the opposite silicon alias (`1 - idx`), matching `1 - payload.hw_alias_index` in `lib.rs:528`. -/
def oppositeAlias : AliasIndex → AliasIndex
  | AliasIndex.k0 => AliasIndex.k1
  | AliasIndex.k1 => AliasIndex.k0

theorem oppositeAlias_ne (a : AliasIndex) : oppositeAlias a ≠ a := by
  cases a <;> intro h <;> cases h

theorem oppositeAlias_involutive (a : AliasIndex) : oppositeAlias (oppositeAlias a) = a := by
  cases a <;> rfl

/-- Classification of encrypted `.blk` files stored inside `<sandbox>/store/`. -/
inductive BlockOrigin where
  | primaryIndex
  | primaryPayload
  | decoyIndex
  | decoyPayload
  | lockedQuickDrop
  | initialChaff
  | freshDuressChaff
  deriving DecidableEq, Repr

/-- Manifest key-slot contents inside `store/manifest.bin`. -/
inductive ManifestSlotState where
  | activePrimary (requiredHwSecret : SecretId) (passphraseHash : Nat)
  | activeDecoy   (requiredHwSecret : SecretId) (duressPassHash : Option Nat) (bioArmed : Bool)
  | shreddedChaff (entropyTag : Nat)
  deriving DecidableEq, Repr

/-- Volatile Rust RAM session state (`Option<UnlockedSession>` with `ZeroizeOnDrop`). -/
inductive VolatileRamState where
  | zeroized
  | unlockedPrimary (vmkPrimary : SecretId)
  | unlockedDecoy   (vmkDecoy : SecretId)
  deriving DecidableEq, Repr

/-- High-level counter-forensic lifecycle phase of the device/app. -/
inductive LifecycleMode where
  | locked
  | activeForeground
  | usbAttached
  | screenOff
  | postDuressDecoy
  | postDuressLocked
  deriving DecidableEq, Repr

/-- Non-exportable Silicon Enclave state (`Secure Enclave` / `StrongBox` / `TEE`). -/
structure SiliconEnclave where
  slotSecret : AliasIndex → SecretId
  kbioSecret : Option SecretId

/-- Persistent NAND Flash storage inside `<sandbox>/store/`. -/
structure FlashStore where
  primarySlot      : ManifestSlotState
  decoySlot        : ManifestSlotState
  quickDropPubKey  : Option Nat
  /-- Finite list of `(BlockId, BlockOrigin)` currently present on flash in `store/*.blk`. -/
  blocks           : List (BlockId × BlockOrigin)

/-- Complete Vault + Silicon + Flash + Volatile RAM Machine State. -/
structure VaultMachineState where
  mode          : LifecycleMode
  primaryAlias  : AliasIndex
  decoyAlias    : AliasIndex
  enclave       : SiliconEnclave
  flash         : FlashStore
  ram           : VolatileRamState

/-- Predicate testing whether volatile RAM holds any Primary Vault secret material. -/
def holdsPrimaryRamSecrets (ram : VolatileRamState) : Bool :=
  match ram with
  | VolatileRamState.unlockedPrimary _ => true
  | VolatileRamState.zeroized          => false
  | VolatileRamState.unlockedDecoy _   => false

/-- Synchronous `< 10 ms` `lock_and_zeroize()` transition on Manual Lock, USB Attach, or Screen Off. -/
def stepManualLock (s : VaultMachineState) : VaultMachineState :=
  { s with
    mode := match s.mode with
            | LifecycleMode.postDuressDecoy | LifecycleMode.postDuressLocked => LifecycleMode.postDuressLocked
            | _ => LifecycleMode.locked
    ram  := VolatileRamState.zeroized }

def stepUsbAttached (s : VaultMachineState) : VaultMachineState :=
  { s with
    mode := LifecycleMode.usbAttached
    ram  := VolatileRamState.zeroized }

def stepScreenOff (s : VaultMachineState) : VaultMachineState :=
  { s with
    mode := LifecycleMode.screenOff
    ram  := VolatileRamState.zeroized }

/-- Atomic Set-Complement Duress Transition (`finish_unlock(CompartmentRole::Decoy)` + `rotateAliasToChaff`):
    Executed identically upon EITHER:
    - Trigger A: Any Biometric Honey-Trap match (`BiometricPrompt` / `LAContext`), OR
    - Trigger B: Duress Passphrase (`K_duress`) match.
    Note: Takes ZERO knowledge of `K_user` or `LiveBlocks(Primary)`! It retains strictly `decoyLiveIds`,
    shreds every complement block `b ∉ decoyLiveIds`, overwrites the Primary manifest slot and Quick-Drop
    public key with fresh CSPRNG chaff, seeds `freshChaffIds`, and rotates the silicon alias
    `oppositeAlias s.decoyAlias` in StrongBox / Secure Enclave to `freshSiliconChaff`. -/
def executeAtomicDuress
    (s : VaultMachineState)
    (decoyLiveIds : List BlockId)
    (freshChaffIds : List BlockId)
    (freshManifestEntropy : Nat)
    (freshSiliconChaff : SecretId)
    (vmkDecoy : SecretId) : VaultMachineState :=
  let targetAliasToRotate := oppositeAlias s.decoyAlias
  let survivingDecoyBlocks := s.flash.blocks.filter (fun entry => decide (entry.1 ∈ decoyLiveIds))
  let reseededChaff := freshChaffIds.map (fun bid => (bid, BlockOrigin.freshDuressChaff))
  let rotatedEnclave : SiliconEnclave := {
    slotSecret := fun a =>
      if a = targetAliasToRotate then freshSiliconChaff else s.enclave.slotSecret a
    kbioSecret := s.enclave.kbioSecret
  }
  let postDuressFlash : FlashStore := {
    primarySlot     := ManifestSlotState.shreddedChaff freshManifestEntropy
    decoySlot       := s.flash.decoySlot
    quickDropPubKey := none
    blocks          := survivingDecoyBlocks ++ reseededChaff
  }
  { s with
    mode    := LifecycleMode.postDuressDecoy
    enclave := rotatedEnclave
    flash   := postDuressFlash
    ram     := VolatileRamState.unlockedDecoy vmkDecoy }

/-- Theorem 3a-1 (Set-Complement Block Confinement):
    Every block ID present on flash after `executeAtomicDuress` belongs strictly to
    `LiveBlocks(Decoy) ∪ FreshChaff`, without ever needing `K_user` to enumerate Primary or Quick-Drop blocks! -/
theorem set_complement_duress_erasure
    (s : VaultMachineState)
    (decoyLiveIds freshChaffIds : List BlockId)
    (freshEntropy : Nat)
    (freshSiliconChaff vmkDecoy : SecretId)
    (b : BlockId)
    (orig : BlockOrigin)
    (hSurvives :
      (b, orig) ∈ (executeAtomicDuress s decoyLiveIds freshChaffIds freshEntropy freshSiliconChaff vmkDecoy).flash.blocks) :
    b ∈ decoyLiveIds ∨ (b ∈ freshChaffIds ∧ orig = BlockOrigin.freshDuressChaff) := by
  unfold executeAtomicDuress at hSurvives
  simp only [List.mem_append, List.mem_filter, decide_eq_true_eq, List.mem_map] at hSurvives
  cases hSurvives with
  | inl hKept =>
    exact Or.inl hKept.2
  | inr hFresh =>
    rcases hFresh with ⟨bid, hMemFresh, hPairEq⟩
    cases hPairEq
    exact Or.inr ⟨hMemFresh, rfl⟩

/-- Theorem 3a-2 (100% Erasure of Primary Index, Primary Payload, and Unindexed Quick-Drop Blocks):
    Whenever `decoyLiveIds` contains only Decoy blocks (disjoint from Primary index, Primary payload,
    and Locked Quick-Drop blocks), **zero** pre-duress Primary index, Primary payload, or Quick-Drop
    entries survive `executeAtomicDuress`! -/
theorem duress_wipes_all_primary_and_quickdrop
    (s : VaultMachineState)
    (decoyLiveIds freshChaffIds : List BlockId)
    (freshEntropy : Nat)
    (freshSiliconChaff vmkDecoy : SecretId)
    (hDecoyDisjoint :
      ∀ b orig, (b, orig) ∈ s.flash.blocks →
        orig ∈ [BlockOrigin.primaryIndex, BlockOrigin.primaryPayload, BlockOrigin.lockedQuickDrop] →
        b ∉ decoyLiveIds)
    (b : BlockId)
    (orig : BlockOrigin)
    (hSensitive :
      orig ∈ [BlockOrigin.primaryIndex, BlockOrigin.primaryPayload, BlockOrigin.lockedQuickDrop]) :
    (b, orig) ∉ (executeAtomicDuress s decoyLiveIds freshChaffIds freshEntropy freshSiliconChaff vmkDecoy).flash.blocks := by
  intro hInPost
  unfold executeAtomicDuress at hInPost
  simp only [List.mem_append, List.mem_filter, decide_eq_true_eq, List.mem_map] at hInPost
  cases hInPost with
  | inl hKept =>
    have hNotDecoy := hDecoyDisjoint b orig hKept.1 hSensitive
    exact hNotDecoy hKept.2
  | inr hChaff =>
    rcases hChaff with ⟨bid, _, hPairEq⟩
    have hOrigEq : BlockOrigin.freshDuressChaff = orig := congrArg Prod.snd hPairEq
    rw [← hOrigEq] at hSensitive
    simp at hSensitive

/-- Models an on-device attempt to unlock the Primary compartment using the device's current
    silicon `SiliconEnclave` and current `FlashStore` given a candidate `userPassHash`. -/
def canUnlockPrimaryOnDevice
    (primaryAlias : AliasIndex)
    (enclave : SiliconEnclave)
    (flash : FlashStore)
    (userPassHash : Nat) : Bool :=
  match flash.primarySlot with
  | ManifestSlotState.activePrimary requiredHw expectedPassHash =>
    decide (enclave.slotSecret primaryAlias = requiredHw ∧ userPassHash = expectedPassHash)
  | _ => false

/-- Models a forensic lab NAND rollback attack (`flashSnapshotRollback`):
    The examiner images NAND flash at `t_0` *before* duress, triggers duress (or inspects the device
    post-duress), and flashes the pre-duress `t_0` NAND image back onto the phone while silicon
    retains its post-duress `SiliconEnclave` state! -/
def rollbackFlashToPreDuressSnapshot (postDuressState : VaultMachineState) (t0Flash : FlashStore) :
    VaultMachineState :=
  { postDuressState with flash := t0Flash }

/-- Theorem 3b (`PostDuress` Absorbing Non-Recoverability — Even Against Pre-Duress `t_0` NAND Rollback!):
    Suppose `s0` is a properly provisioned Chameleon vault (`s0.primaryAlias = oppositeAlias s0.decoyAlias`,
    with `s0.flash.primarySlot = activePrimary sHwPrimary realPassHash`).
    Once `executeAtomicDuress` fires and rotates the Primary silicon alias to `freshSiliconChaff ≠ sHwPrimary`:
    1. Unlocking Primary directly on `sPost` fails for *every* passphrase (`canUnlockPrimaryOnDevice = false`),
    2. Decoy silicon secret `s0.enclave.slotSecret s0.decoyAlias` is 100% preserved, AND
    3. **Even if an examiner flashes back the entire pre-duress `t_0` NAND snapshot `s0.flash`**,
       `canUnlockPrimaryOnDevice` STILL returns `false` for *every* passphrase (including the real `K_user`)! -/
theorem post_duress_irreversible_under_t0_flash_rollback
    (s0 : VaultMachineState)
    (sHwPrimary : SecretId)
    (realPassHash : Nat)
    (hAliasesOpposite : s0.primaryAlias = oppositeAlias s0.decoyAlias)
    (hInitialSlot : s0.flash.primarySlot = ManifestSlotState.activePrimary sHwPrimary realPassHash)
    (decoyLiveIds freshChaffIds : List BlockId)
    (freshEntropy : Nat)
    (freshSiliconChaff vmkDecoy : SecretId)
    (hFreshChaffNe : freshSiliconChaff ≠ sHwPrimary) :
    let sPost := executeAtomicDuress s0 decoyLiveIds freshChaffIds freshEntropy freshSiliconChaff vmkDecoy
    let sRolledBack := rollbackFlashToPreDuressSnapshot sPost s0.flash
    -- (1) Direct post-duress Primary unlock is impossible
    (∀ guessPass : Nat, canUnlockPrimaryOnDevice sPost.primaryAlias sPost.enclave sPost.flash guessPass = false) ∧
    -- (2) Decoy silicon secret is untouched
    (sPost.enclave.slotSecret s0.decoyAlias = s0.enclave.slotSecret s0.decoyAlias) ∧
    -- (3) Pre-duress t_0 NAND flash rollback STILL cannot unlock Primary even with the real passphrase!
    (∀ guessPass : Nat,
      canUnlockPrimaryOnDevice sRolledBack.primaryAlias sRolledBack.enclave sRolledBack.flash guessPass = false) := by
  intro sPost sRolledBack
  refine ⟨?_, ?_, ?_⟩
  · intro guessPass
    unfold canUnlockPrimaryOnDevice sPost executeAtomicDuress
    rfl
  · unfold sPost executeAtomicDuress
    have hNe : s0.decoyAlias ≠ oppositeAlias s0.decoyAlias := (oppositeAlias_ne s0.decoyAlias).symm
    simp [hNe]
  · intro guessPass
    unfold canUnlockPrimaryOnDevice sRolledBack rollbackFlashToPreDuressSnapshot sPost executeAtomicDuress
    simp only [hInitialSlot, decide_eq_false_iff_not]
    intro hBoth
    have hSiliconMatch := hBoth.1
    simp [hAliasesOpposite] at hSiliconMatch
    exact hFreshChaffNe hSiliconMatch

/-- Theorem 3c (Zero Primary Secrets in Volatile RAM Across Lock, USB Attach, Screen-Off, & Post-Duress):
    Every counter-forensic defensive transition (`stepManualLock`, `stepUsbAttached`, `stepScreenOff`,
    and `executeAtomicDuress`) leaves `holdsPrimaryRamSecrets = false`. -/
theorem zero_primary_ram_secrets_across_lock_usb_screenoff_duress
    (s : VaultMachineState)
    (decoyLiveIds freshChaffIds : List BlockId)
    (freshEntropy : Nat)
    (freshSiliconChaff vmkDecoy : SecretId) :
    holdsPrimaryRamSecrets (stepManualLock s).ram = false ∧
    holdsPrimaryRamSecrets (stepUsbAttached s).ram = false ∧
    holdsPrimaryRamSecrets (stepScreenOff s).ram = false ∧
    holdsPrimaryRamSecrets
      (executeAtomicDuress s decoyLiveIds freshChaffIds freshEntropy freshSiliconChaff vmkDecoy).ram = false := by
  exact ⟨rfl, rfl, rfl, rfl⟩

/-! ### Two-Phase Silicon-First Duress Protocol & Crash-Recovery Non-Vacuity Witnesses -/

/-- Phase 1 of Silicon-First Duress (before durable flash shred):
    Volatile RAM holds zero unlocked sessions (`zeroized`), a disguised hardware-keyed `4096 B`
    `<hex32>.blk` crash marker is staged,
    and the native shell deletes and rotates the Primary silicon alias `oppositeAlias s.decoyAlias`
    to `freshSiliconChaff` FIRST, before `manifest.bin` or `.blk` files are shredded on flash. -/
def phase1RotateSiliconFirst
    (s : VaultMachineState)
    (freshSiliconChaff : SecretId) : VaultMachineState :=
  let targetAliasToRotate := oppositeAlias s.decoyAlias
  { s with
    mode := LifecycleMode.locked
    enclave := {
      slotSecret := fun a =>
        if a = targetAliasToRotate then freshSiliconChaff else s.enclave.slotSecret a
      kbioSecret := s.enclave.kbioSecret
    }
    ram := VolatileRamState.zeroized }

/-- Phase 2 (`confirm_duress_shred`):
    Once silicon key destruction is confirmed, atomically overwrites the Primary manifest slot and
    Quick-Drop public key with fresh CSPRNG chaff, shreds all complement `.blk` files `∉ decoyLiveIds`,
    re-seeds `freshChaffIds`, and opens `UnlockedSession(Decoy)`. -/
def phase2ConfirmDuressShred
    (sAfterPhase1 : VaultMachineState)
    (decoyLiveIds : List BlockId)
    (freshChaffIds : List BlockId)
    (freshManifestEntropy : Nat)
    (vmkDecoy : SecretId) : VaultMachineState :=
  let survivingDecoyBlocks := sAfterPhase1.flash.blocks.filter (fun entry => decide (entry.1 ∈ decoyLiveIds))
  let reseededChaff := freshChaffIds.map (fun bid => (bid, BlockOrigin.freshDuressChaff))
  { sAfterPhase1 with
    mode := LifecycleMode.postDuressDecoy
    flash := {
      primarySlot := ManifestSlotState.shreddedChaff freshManifestEntropy
      decoySlot := sAfterPhase1.flash.decoySlot
      quickDropPubKey := none
      blocks := survivingDecoyBlocks ++ reseededChaff
    }
    ram := VolatileRamState.unlockedDecoy vmkDecoy }

/-- Theorem 3d (Silicon-First Mid-Duress Crash Safety):
    Even if power is lost immediately after Phase 1 (after silicon key rotation, BEFORE Phase 2
    shreds `manifest.bin` or `.blk` files on flash!), `canUnlockPrimaryOnDevice` is ALREADY `false`
    for every passphrase, and volatile RAM holds zero Primary secrets! -/
theorem phase1_silicon_first_blocks_primary_before_flash_shred
    (s0 : VaultMachineState)
    (sHwPrimary : SecretId)
    (realPassHash : Nat)
    (hAliasesOpposite : s0.primaryAlias = oppositeAlias s0.decoyAlias)
    (hInitialSlot : s0.flash.primarySlot = ManifestSlotState.activePrimary sHwPrimary realPassHash)
    (freshSiliconChaff : SecretId)
    (hFreshChaffNe : freshSiliconChaff ≠ sHwPrimary) :
    let sMidCrash := phase1RotateSiliconFirst s0 freshSiliconChaff
    holdsPrimaryRamSecrets sMidCrash.ram = false ∧
    (∀ guessPass : Nat,
      canUnlockPrimaryOnDevice sMidCrash.primaryAlias sMidCrash.enclave sMidCrash.flash guessPass = false) := by
  intro sMidCrash
  refine ⟨rfl, ?_⟩
  intro guessPass
  unfold canUnlockPrimaryOnDevice sMidCrash phase1RotateSiliconFirst
  simp only [hInitialSlot, decide_eq_false_iff_not]
  intro hBoth
  have hSilicon := hBoth.1
  simp [hAliasesOpposite] at hSilicon
  exact hFreshChaffNe hSilicon

/-- Theorem 3e (Two-Phase Composition Equivalence):
    Executing Phase 1 (`phase1RotateSiliconFirst`) followed by Phase 2 (`phase2ConfirmDuressShred`)
    yields the exact post-duress machine state of `executeAtomicDuress`. -/
theorem two_phase_duress_composes_to_atomic_duress
    (s0 : VaultMachineState)
    (decoyLiveIds freshChaffIds : List BlockId)
    (freshEntropy : Nat)
    (freshSiliconChaff vmkDecoy : SecretId) :
    phase2ConfirmDuressShred
      (phase1RotateSiliconFirst s0 freshSiliconChaff)
      decoyLiveIds
      freshChaffIds
      freshEntropy
      vmkDecoy =
    executeAtomicDuress s0 decoyLiveIds freshChaffIds freshEntropy freshSiliconChaff vmkDecoy := by
  rfl

/-- Concrete non-vacuity witness for `DuressAutomaton`:
    Constructs a provisioned vault `s0` where `canUnlockPrimaryOnDevice` is `true` for the real
    passphrase (`777`) before duress, becomes `false` immediately after Phase 1 silicon destruction,
    and remains `false` after Phase 2 even under pre-duress `t_0` flash rollback! -/
example :
    let s0 : VaultMachineState := {
      mode := LifecycleMode.locked
      primaryAlias := AliasIndex.k0
      decoyAlias := AliasIndex.k1
      enclave := {
        slotSecret := fun a => match a with | AliasIndex.k0 => 101 | AliasIndex.k1 => 202
        kbioSecret := some 303
      }
      flash := {
        primarySlot := ManifestSlotState.activePrimary 101 777
        decoySlot := ManifestSlotState.activeDecoy 202 (some 123456) true
        quickDropPubKey := some 999
        blocks := [(1, BlockOrigin.primaryIndex), (2, BlockOrigin.decoyIndex), (3, BlockOrigin.lockedQuickDrop)]
      }
      ram := VolatileRamState.zeroized
    }
    let sPhase1 := phase1RotateSiliconFirst s0 888
    let sPhase2 := phase2ConfirmDuressShred sPhase1 [2] [50, 51] 42 555
    let sRollback := rollbackFlashToPreDuressSnapshot sPhase2 s0.flash
    canUnlockPrimaryOnDevice s0.primaryAlias s0.enclave s0.flash 777 = true ∧
    canUnlockPrimaryOnDevice sPhase1.primaryAlias sPhase1.enclave sPhase1.flash 777 = false ∧
    canUnlockPrimaryOnDevice sRollback.primaryAlias sRollback.enclave sRollback.flash 777 = false ∧
    sPhase2.flash.blocks = [(2, BlockOrigin.decoyIndex), (50, BlockOrigin.freshDuressChaff), (51, BlockOrigin.freshDuressChaff)] := by
  decide

end StrongHoldFormal.DuressAutomaton
