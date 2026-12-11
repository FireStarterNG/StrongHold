/-
  Project StrongHold v0.1.0 — Formal Verification Suite
  Theorem 1 (`SPEC-v0.1.0.md §8.1`): Dual-Key Composite Simultaneous Compromise Necessity.

  Models:
    K_composite = HKDF-SHA-512(s_hw || Argon2id(K_user, salt), salt, "stronghold.composite.v1")

  Proves constructively in core Lean 4 (with zero `sorry` and zero custom `axiom` declarations,
  audited via `collectAxioms` in `formal/Audit.lean`):
  1. Bitwise 256-bit key mask involution & bijection (`xorKey_involutive`, `xorKey_bijective`).
  2. Domain separation between composite slot unlock, biometric-duress hardware unlock, and
     `.shvault` export KDF (`composite_domain_disjoint_from_bio_duress`).
  3. `AFU` Enclave-Only Finite-Query Consistency (`afu_enclave_only_posterior_uniform`):
     An `AfterFirstUnlock` forensic examiner possessing the phone's OS PIN and hardware unwrap
     oracle (`s_hw` and `salt`), whose finite passphrase guesses miss the target `Argon2id` digest,
     never queries the target Random Oracle point; for every 256-bit candidate key `k_cand`, there
     exists a Random Oracle consistent with the adversary's entire query transcript that maps the
     target slot key to `k_cand`.
  4. Offline NAND Dump Transcript Consistency (`offline_nand_only_posterior_uniform`):
     An offline flash-image examiner lacking silicon Secure Enclave / StrongBox access (`s_hw`),
     even with arbitrary offline passphrase queries, admits the same set of consistent candidate keys:
     for every `k_cand`, a transcript-consistent Random Oracle assigns `K_composite = k_cand`.
  5. Simultaneous Compromise Necessity (`dual_key_simultaneous_compromise_necessary`):
     Querying the target `K_composite` point in the Random Oracle model holds if and only if the
     adversary simultaneously supplies `s_hw` AND evaluates `Argon2id(K_user, salt)`.
-/

namespace StrongHoldFormal.CompositeKeySecurity

/-- Exact 256-bit symmetric key / secret represented as a total function over `Fin 256`. -/
abbrev Key256 := Fin 256 → Bool

/-- 256-bit per-slot CSPRNG salt stored in `manifest.bin`. -/
abbrev Salt256 := Fin 256 → Bool

/-- User-memorized passphrase / high-entropy PIN (`K_user`). -/
abbrev Passphrase := List UInt8

/-- Explicit HKDF-SHA-512 domain-separation tags matching `crates/stronghold-crypto/src/kdf.rs`. -/
inductive HkdfDomain where
  | compositeV1   -- "stronghold.composite.v1"
  | bioDuressV1   -- "stronghold.hw_duress.v1"
  | exportKdfV1   -- "stronghold.export_kdf.v1"
  deriving DecidableEq, Repr

/-- Bitwise XOR over 256-bit keys. -/
def xorKey (a b : Key256) : Key256 :=
  fun i => xor (a i) (b i)

private theorem bool_xor_self_right (x y : Bool) : xor (xor x y) y = x := by
  cases x <;> cases y <;> rfl

/-- Bitwise 256-bit XOR masking is strictly involutive (`(k ⊕ m) ⊕ m = k`). -/
theorem xorKey_involutive (k mask : Key256) :
    xorKey (xorKey k mask) mask = k := by
  funext i
  exact bool_xor_self_right (k i) (mask i)

/-- Bitwise 256-bit XOR with any secret mask is a bijection on `Key256` (one-time-pad uniformity). -/
theorem xorKey_bijective (mask : Key256) :
    (∀ k1 k2 : Key256, xorKey k1 mask = xorKey k2 mask → k1 = k2) ∧
    (∀ target : Key256, ∃ pre : Key256, xorKey pre mask = target) := by
  constructor
  · intro k1 k2 hEq
    have h1 : xorKey (xorKey k1 mask) mask = xorKey (xorKey k2 mask) mask :=
      congrArg (fun x => xorKey x mask) hEq
    rw [xorKey_involutive k1 mask, xorKey_involutive k2 mask] at h1
    exact h1
  · intro target
    refine ⟨xorKey target mask, ?_⟩
    exact xorKey_involutive target mask

/-- Canonical HKDF-SHA-512 Random Oracle input tuple `(s_hw, Argon2id(K_user, salt), salt, domain)`. -/
structure HkdfInput where
  hwSecret     : Key256
  argon2Output : Key256
  slotSalt     : Salt256
  domain       : HkdfDomain

instance : DecidableEq Key256 := by
  intro a b
  -- `Fin 256` is finite; check pointwise equality across all 256 bit indices.
  let rec check (n : Nat) (hn : n ≤ 256) :
      Decidable (∀ (i : Fin 256), i.val < n → a i = b i) :=
    match n with
    | 0 =>
      isTrue (by
        intro i hi
        exact False.elim (Nat.not_lt_zero i.val hi))
    | m + 1 =>
      match check m (Nat.le_of_succ_le hn) with
      | isFalse hNotPrefix =>
        isFalse (by
          intro hAll
          apply hNotPrefix
          intro i hi
          exact hAll i (Nat.lt_succ_of_lt hi))
      | isTrue hPrefix =>
        let idx : Fin 256 := ⟨m, hn⟩
        if hBit : a idx = b idx then
          isTrue (by
            intro i hi
            cases Nat.lt_or_eq_of_le (Nat.le_of_lt_succ hi) with
            | inl hLt => exact hPrefix i hLt
            | inr hEq =>
              have hFin : i = idx := Fin.ext hEq
              rw [hFin]
              exact hBit)
        else
          isFalse (by
            intro hAll
            exact hBit (hAll idx (Nat.lt_succ_self m)))
  match check 256 (Nat.le_refl 256) with
  | isTrue hAll =>
    exact isTrue (funext (fun i => hAll i i.isLt))
  | isFalse hNot =>
    exact isFalse (fun hEq => hNot (fun i _ => congrFun hEq i))

instance : DecidableEq HkdfInput := fun x y =>
  if h1 : x.hwSecret = y.hwSecret then
    if h2 : x.argon2Output = y.argon2Output then
      if h3 : x.slotSalt = y.slotSalt then
        if h4 : x.domain = y.domain then
          isTrue (by
            cases x
            cases y
            simp only at h1 h2 h3 h4
            subst h1 h2 h3 h4
            rfl)
        else
          isFalse (fun h => by cases h; exact h4 rfl)
      else
        isFalse (fun h => by cases h; exact h3 rfl)
    else
      isFalse (fun h => by cases h; exact h2 rfl)
  else
    isFalse (fun h => by cases h; exact h1 rfl)

/-- An abstract memory-hard `Argon2id` function with a fixed 256-bit digest (no global
    injectivity assumption, avoiding any pigeonhole impossibility on unbounded passphrases). -/
structure Argon2idModel where
  eval : Passphrase → Salt256 → Key256

/-- Random Oracle modeling `HKDF-SHA-512` over `(ikm_hw || ikm_user, salt, domain)`. -/
abbrev HkdfRandomOracle := HkdfInput → Key256

/-- Derives `K_composite` strictly from `(s_hw, K_user, salt)` under `(ro, argon2)`. -/
def deriveCompositeKey
    (ro : HkdfRandomOracle)
    (argon2 : Argon2idModel)
    (sHw : Key256)
    (kUser : Passphrase)
    (salt : Salt256) : Key256 :=
  ro {
    hwSecret := sHw
    argon2Output := argon2.eval kUser salt
    slotSalt := salt
    domain := HkdfDomain.compositeV1
  }

/-- Target Random Oracle input point for the Primary vault slot. -/
def targetCompositePoint
    (argon2 : Argon2idModel)
    (sHw : Key256)
    (kUser : Passphrase)
    (salt : Salt256) : HkdfInput :=
  {
    hwSecret := sHw
    argon2Output := argon2.eval kUser salt
    slotSalt := salt
    domain := HkdfDomain.compositeV1
  }

/-- Domain separation guarantees that biometric-duress queries never collide with composite slot queries. -/
theorem composite_domain_disjoint_from_bio_duress
    (sHw dummyUser : Key256)
    (salt : Salt256)
    (argon2 : Argon2idModel)
    (kUser : Passphrase) :
    ({ hwSecret := sHw, argon2Output := dummyUser, slotSalt := salt, domain := HkdfDomain.bioDuressV1 } : HkdfInput) ≠
      targetCompositePoint argon2 sHw kUser salt := by
  intro hEq
  have hDom : HkdfDomain.bioDuressV1 = HkdfDomain.compositeV1 :=
    congrArg HkdfInput.domain hEq
  cases hDom

/-- Reprograms `ro` at a single unqueried point `pt` to `kCand`, preserving every other point identically. -/
def reprogramOracle (ro : HkdfRandomOracle) (pt : HkdfInput) (kCand : Key256) : HkdfRandomOracle :=
  fun q => if q = pt then kCand else ro q

/-- Core Random Oracle Indistinguishability Lemma:
    Whenever `pt ∉ transcript`, `reprogramOracle ro pt kCand` produces the exact same replies on
    every query in `transcript` while mapping `pt` to any arbitrary 256-bit key `kCand`. -/
theorem unqueried_point_uniform_posterior
    (ro : HkdfRandomOracle)
    (transcript : List HkdfInput)
    (pt : HkdfInput)
    (hUnqueried : pt ∉ transcript)
    (kCand : Key256) :
    ∃ ro' : HkdfRandomOracle,
      (∀ q ∈ transcript, ro' q = ro q) ∧ ro' pt = kCand := by
  refine ⟨reprogramOracle ro pt kCand, ?_, ?_⟩
  · intro q hMem
    unfold reprogramOracle
    have hNe : q ≠ pt := by
      intro hEq
      rw [hEq] at hMem
      exact hUnqueried hMem
    simp [hNe]
  · unfold reprogramOracle
    simp

/-- Theorem 1a (`AFU` Enclave-Only Adversary — Known OS PIN + Cellebrite/GrayKey Unwrap Oracle):
    Even when the examiner knows `s_hw` and `salt`, if their finite guessed passphrases
    `guessedPassphrases` do not yield the target `Argon2id` digest (and all HKDF queries use
    `Argon2id` outputs from `guessedPassphrases` or `bioDuressV1` domain), then:
    1. `targetCompositePoint` is never queried, and
    2. Every 256-bit candidate key `kCand` is consistent with the adversary's entire view! -/
theorem afu_enclave_only_posterior_uniform
    (ro : HkdfRandomOracle)
    (argon2 : Argon2idModel)
    (sHw : Key256)
    (kUser : Passphrase)
    (salt : Salt256)
    (guessedPassphrases : List Passphrase)
    (hDigestMiss : ∀ p ∈ guessedPassphrases, argon2.eval p salt ≠ argon2.eval kUser salt)
    (transcript : List HkdfInput)
    (hAfuView :
      ∀ q ∈ transcript,
        q.domain = HkdfDomain.bioDuressV1 ∨
        (∃ p ∈ guessedPassphrases, q.argon2Output = argon2.eval p salt)) :
    targetCompositePoint argon2 sHw kUser salt ∉ transcript ∧
    ∀ kCand : Key256,
      ∃ ro' : HkdfRandomOracle,
        (∀ q ∈ transcript, ro' q = ro q) ∧
        deriveCompositeKey ro' argon2 sHw kUser salt = kCand := by
  have hNotIn : targetCompositePoint argon2 sHw kUser salt ∉ transcript := by
    intro hMem
    cases hAfuView _ hMem with
    | inl hBio =>
      unfold targetCompositePoint at hBio
      cases hBio
    | inr hGuess =>
      rcases hGuess with ⟨p, hpMem, hEvalEq⟩
      unfold targetCompositePoint at hEvalEq
      exact hDigestMiss p hpMem hEvalEq.symm
  refine ⟨hNotIn, ?_⟩
  intro kCand
  exact unqueried_point_uniform_posterior
    ro transcript (targetCompositePoint argon2 sHw kUser salt) hNotIn kCand

/-- Theorem 1b (Offline NAND Flash Dump Adversary — Lacking Silicon Enclave Secret `s_hw`):
    Even if an offline adversary evaluates `Argon2id(kUser, salt)` on arbitrary passphrases,
    without Secure Enclave / StrongBox unwrap access (`∀ q ∈ transcript, q.hwSecret ≠ sHw`),
    `targetCompositePoint` is never queried and every 256-bit `kCand` remains equally consistent
    with the adversary's entire transcript. -/
theorem offline_nand_only_posterior_uniform
    (ro : HkdfRandomOracle)
    (argon2 : Argon2idModel)
    (sHw : Key256)
    (kUser : Passphrase)
    (salt : Salt256)
    (transcript : List HkdfInput)
    (hNoEnclaveUnwrap : ∀ q ∈ transcript, q.hwSecret ≠ sHw) :
    targetCompositePoint argon2 sHw kUser salt ∉ transcript ∧
    ∀ kCand : Key256,
      ∃ ro' : HkdfRandomOracle,
        (∀ q ∈ transcript, ro' q = ro q) ∧
        deriveCompositeKey ro' argon2 sHw kUser salt = kCand := by
  have hNotIn : targetCompositePoint argon2 sHw kUser salt ∉ transcript := by
    intro hMem
    have hNe := hNoEnclaveUnwrap _ hMem
    exact hNe rfl
  refine ⟨hNotIn, ?_⟩
  intro kCand
  exact unqueried_point_uniform_posterior
    ro transcript (targetCompositePoint argon2 sHw kUser salt) hNotIn kCand

/-- Theorem 1c (Simultaneous Dual-Key Compromise Necessity):
    Querying the composite key point in the Random Oracle model holds IF AND ONLY IF
    some query in `transcript` simultaneously supplies BOTH the exact silicon secret `sHw`
    AND the exact memory-hard digest `Argon2id(kUser, salt)` under `compositeV1` on `salt`. -/
theorem dual_key_simultaneous_compromise_necessary
    (argon2 : Argon2idModel)
    (sHw : Key256)
    (kUser : Passphrase)
    (salt : Salt256)
    (transcript : List HkdfInput) :
    targetCompositePoint argon2 sHw kUser salt ∈ transcript ↔
      ∃ q ∈ transcript,
        q.hwSecret = sHw ∧
        q.argon2Output = argon2.eval kUser salt ∧
        q.slotSalt = salt ∧
        q.domain = HkdfDomain.compositeV1 := by
  constructor
  · intro hMem
    refine ⟨targetCompositePoint argon2 sHw kUser salt, hMem, rfl, rfl, rfl, rfl⟩
  · rintro ⟨q, hMem, hHw, hArg, hSalt, hDom⟩
    cases q
    simp only at hHw hArg hSalt hDom
    subst hHw hArg hSalt hDom
    exact hMem

/-- Concrete inhabited `Argon2idModel` witness proving non-vacuity of the fixed-width digest model:
    maps the leading passphrase byte's parity XOR `salt 0` into bit `0` of `Key256`. -/
def concreteArgon2Witness : Argon2idModel where
  eval p salt := fun i =>
    if i.val = 0 then
      match p with
      | [] => salt i
      | b :: _ => xor (b.toNat % 2 == 1) (salt i)
    else
      salt i

/-- Non-vacuity witness for `afu_enclave_only_posterior_uniform`: demonstrates an inhabited
    `Argon2idModel`, non-empty `guessedPassphrases`, and non-empty `transcript` satisfying all
    hypotheses while mapping `deriveCompositeKey` to two distinct candidate keys (`allZero` vs `allOne`). -/
theorem afu_enclave_model_non_vacuous :
    ∃ (ro : HkdfRandomOracle)
      (argon2 : Argon2idModel)
      (sHw : Key256)
      (kUser : Passphrase)
      (salt : Salt256)
      (guesses : List Passphrase)
      (transcript : List HkdfInput),
      guesses ≠ [] ∧
      transcript ≠ [] ∧
      targetCompositePoint argon2 sHw kUser salt ∉ transcript ∧
      (∃ ro0 ro1 : HkdfRandomOracle,
        (∀ q ∈ transcript, ro0 q = ro q) ∧
        (∀ q ∈ transcript, ro1 q = ro q) ∧
        deriveCompositeKey ro0 argon2 sHw kUser salt ≠
          deriveCompositeKey ro1 argon2 sHw kUser salt) := by
  let ro : HkdfRandomOracle := fun _ => fun _ => false
  let argon2 := concreteArgon2Witness
  let sHw : Key256 := fun _ => true
  let salt : Salt256 := fun _ => false
  let pGuess : Passphrase := [0]
  let kUser : Passphrase := [1]
  let guesses : List Passphrase := [pGuess]
  let q0 : HkdfInput := {
    hwSecret := sHw
    argon2Output := argon2.eval pGuess salt
    slotSalt := salt
    domain := HkdfDomain.compositeV1
  }
  let transcript : List HkdfInput := [q0]
  have hMiss : ∀ p ∈ guesses, argon2.eval p salt ≠ argon2.eval kUser salt := by
    intro p hp hEq
    simp [guesses] at hp
    subst hp
    have hBit := congrFun hEq ⟨0, by decide⟩
    simp [argon2, concreteArgon2Witness, pGuess, kUser, salt] at hBit
  have hView :
      ∀ q ∈ transcript,
        q.domain = HkdfDomain.bioDuressV1 ∨
        (∃ p ∈ guesses, q.argon2Output = argon2.eval p salt) := by
    intro q hq
    simp [transcript] at hq
    subst hq
    exact Or.inr ⟨pGuess, by simp [guesses], rfl⟩
  have ⟨hNotIn, hUniform⟩ :=
    afu_enclave_only_posterior_uniform ro argon2 sHw kUser salt guesses hMiss transcript hView
  let kZero : Key256 := fun _ => false
  let kOne : Key256 := fun _ => true
  rcases hUniform kZero with ⟨ro0, hCons0, hVal0⟩
  rcases hUniform kOne with ⟨ro1, hCons1, hVal1⟩
  refine ⟨ro, argon2, sHw, kUser, salt, guesses, transcript, by simp [guesses], by simp [transcript], hNotIn, ?_⟩
  refine ⟨ro0, ro1, hCons0, hCons1, ?_⟩
  rw [hVal0, hVal1]
  intro hSame
  have hBit := congrFun hSame ⟨0, by decide⟩
  cases hBit

/-- Example instantiating `afu_enclave_model_non_vacuous` directly. -/
example : ∃ (argon2 : Argon2idModel) (salt : Salt256),
    argon2.eval [0] salt ≠ argon2.eval [1] salt := by
  refine ⟨concreteArgon2Witness, (fun _ => false), ?_⟩
  intro hEq
  have hBit := congrFun hEq ⟨0, by decide⟩
  simp [concreteArgon2Witness] at hBit

end StrongHoldFormal.CompositeKeySecurity
