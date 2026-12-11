/-
  Project StrongHold v0.1.0 — Formal Verification Suite
  Theorem 2 (`SPEC-v0.1.0.md §8.2`): Post-Quantum Hybrid Combiners (`ML-KEM-768 + X25519`
  and `ML-DSA-65 + Ed25519`).

  Proves constructively in core Lean 4 (with zero `sorry` and zero custom `axiom` declarations,
  conditional on the modeled Dual-PRF and hash-injectivity assumptions):
  1. Fixed-width Hybrid KEM Transcript Injectivity (`kem_transcript_injective`):
     `ct_mlkem768 (1088 B) || ek_mlkem768 (1184 B) || ct_x25519 (32 B) || pk_x25519 (32 B) || domain`
     uniquely binds both ciphertexts and both public keys (`IND-CCA2` transcript robustness).
  2. Hybrid KEM Dual-PRF Quantum/Classical Security (`pq_hybrid_kem_ind_security`):
     Against any adversary `A_crqc` (including a Cryptographically Relevant Quantum Computer
     that breaks `X25519` via Shor's algorithm, or a classical/lattice break of `ML-KEM-768`
     while `X25519` holds), if `HKDF-SHA-512` is a Dual-PRF and *either* `ML-KEM-768` OR `X25519`
     retains shared-secret indistinguishability, the combined StrongHold hybrid shared key is
     indistinguishable from uniform random.
  3. Length-Prefixed Signature Transcript Framing Injectivity (`sig_framing_injective`):
     `context || len32(domain) || domain || len64(msg) || msg` prevents cross-domain message
     confusion (`encodeFramed d1 m1 = encodeFramed d2 m2 → d1 = d2 ∧ m1 = m2`).
  4. Dual Post-Quantum Signature Existential Unforgeability (`pq_dual_signature_euf_cma`):
     Under collision-free transcript hashing, if *either* `ML-DSA-65` OR `Ed25519` is `EUF-CMA`
     unforgeable against `A_crqc`, no adversary can forge a valid StrongHold `.shvault` signature.
-/

namespace StrongHoldFormal.PqHybridCombiners

/-- Byte vector representation used for canonical protocol transcripts. -/
abbrev Bytes := List UInt8

/-- Exact fixed-size byte vector (`{ bs : List UInt8 // bs.length = n }`). -/
structure SizedBytes (n : Nat) where
  data : Bytes
  length_eq : data.length = n
  deriving DecidableEq

/-- NIST FIPS 203 `ML-KEM-768` & `X25519` wire constants matching `crates/stronghold-crypto/src/pq_kem.rs`. -/
def mlKem768EkLen : Nat := 1184
def mlKem768CtLen : Nat := 1088
def x25519Len     : Nat := 32

/-- Structured Hybrid KEM transcript components bound into `HKDF-SHA-512` `info`. -/
structure HybridKemTranscript where
  mlKemCt  : SizedBytes mlKem768CtLen
  mlKemEk  : SizedBytes mlKem768EkLen
  x25519Ct : SizedBytes x25519Len
  x25519Pk : SizedBytes x25519Len
  domain   : Bytes
  deriving DecidableEq

/-- Encodes the Hybrid KEM transcript identically to `combine_hybrid_shared_secret` in `pq_kem.rs`. -/
def encodeKemTranscript (t : HybridKemTranscript) : Bytes :=
  t.mlKemCt.data ++ (t.mlKemEk.data ++ (t.x25519Ct.data ++ (t.x25519Pk.data ++ t.domain)))

private theorem append_eq_of_same_len {α : Type} :
    ∀ (xs1 ys1 xs2 ys2 : List α),
      xs1.length = xs2.length →
      xs1 ++ ys1 = xs2 ++ ys2 →
      xs1 = xs2 ∧ ys1 = ys2
  | [], ys1, [], ys2, _, hEq => ⟨rfl, hEq⟩
  | _ :: _, _, [], _, hLen, _ => by cases hLen
  | [], _, _ :: _, _, hLen, _ => by cases hLen
  | x1 :: xs1, ys1, x2 :: xs2, ys2, hLen, hEq => by
    simp only [List.cons_append, List.cons.injEq] at hEq
    have hSubLen : xs1.length = xs2.length := Nat.succ.inj hLen
    have ih := append_eq_of_same_len xs1 ys1 xs2 ys2 hSubLen hEq.2
    refine ⟨?_, ih.2⟩
    rw [hEq.1, ih.1]

private theorem sized_bytes_ext {n : Nat} (a b : SizedBytes n) (h : a.data = b.data) : a = b := by
  cases a
  cases b
  simp only at h
  subst h
  rfl

/-- Transcript Binding Lemma: Fixed-width concatenation in `combine_hybrid_shared_secret` is
    strictly injective, preventing `IND-CCA2` ciphertext or public-key substitution attacks. -/
theorem kem_transcript_injective (t1 t2 : HybridKemTranscript)
    (hEnc : encodeKemTranscript t1 = encodeKemTranscript t2) :
    t1 = t2 := by
  unfold encodeKemTranscript at hEnc
  have h1 := append_eq_of_same_len
    t1.mlKemCt.data _ t2.mlKemCt.data _
    (by rw [t1.mlKemCt.length_eq, t2.mlKemCt.length_eq]) hEnc
  have h2 := append_eq_of_same_len
    t1.mlKemEk.data _ t2.mlKemEk.data _
    (by rw [t1.mlKemEk.length_eq, t2.mlKemEk.length_eq]) h1.2
  have h3 := append_eq_of_same_len
    t1.x25519Ct.data _ t2.x25519Ct.data _
    (by rw [t1.x25519Ct.length_eq, t2.x25519Ct.length_eq]) h2.2
  have h4 := append_eq_of_same_len
    t1.x25519Pk.data _ t2.x25519Pk.data _
    (by rw [t1.x25519Pk.length_eq, t2.x25519Pk.length_eq]) h3.2
  cases t1
  cases t2
  have e1 := sized_bytes_ext _ _ h1.1
  have e2 := sized_bytes_ext _ _ h2.1
  have e3 := sized_bytes_ext _ _ h3.1
  have e4 := sized_bytes_ext _ _ h4.1
  have e5 := h4.2
  simp only at e1 e2 e3 e4 e5
  subst e1 e2 e3 e4 e5
  rfl

/-- Game-based Computational / Quantum Indistinguishability relation `Indistinguishable Adv X Y`:
    Adversary `Adv` (e.g. a CRQC quantum circuit) cannot distinguish distribution `X` from `Y`
    beyond negligible advantage, forming an equivalence relation closed under deterministic post-processing. -/
structure IndistinguishabilityModel (Dist : Type) (Adv : Type) where
  indist  : Adv → Dist → Dist → Prop
  refl    : ∀ a x, indist a x x
  symm    : ∀ a x y, indist a x y → indist a y x
  trans   : ∀ a x y z, indist a x y → indist a y z → indist a x z

/-- Abstract Dual-PRF Combiner (`HKDF-SHA-512(ss_pq || ss_ecdh, info_transcript)`) over key distributions. -/
structure DualPrfCombiner {KeyDist : Type} {Adv : Type}
    (M : IndistinguishabilityModel KeyDist Adv) where
  uniformKey : KeyDist
  combine    : KeyDist → KeyDist → Bytes → KeyDist
  /-- Left-key congruence: replacing left input with an indistinguishable distribution preserves output indistinguishability. -/
  cong_left  : ∀ a k1 k1' k2 info,
    M.indist a k1 k1' → M.indist a (combine k1 k2 info) (combine k1' k2 info)
  /-- Right-key congruence: replacing right input with an indistinguishable distribution preserves output indistinguishability. -/
  cong_right : ∀ a k1 k2 k2' info,
    M.indist a k2 k2' → M.indist a (combine k1 k2 info) (combine k1 k2' info)
  /-- Left-PRF property: uniform left secret (`ML-KEM-768`) yields uniform output even if right secret (`X25519`) is broken by Shor's algorithm! -/
  prf_left   : ∀ a k2 info,
    M.indist a (combine uniformKey k2 info) uniformKey
  /-- Right-PRF property: uniform right secret (`X25519`) yields uniform output even if left secret (`ML-KEM-768`) fails! -/
  prf_right  : ∀ a k1 info,
    M.indist a (combine k1 uniformKey info) uniformKey

/-- Theorem 2a (Post-Quantum Hybrid KEM `ML-KEM-768 + X25519` IND Security):
    For any quantum or classical adversary `adv` ($\mathcal{A}_{\text{CRQC}}$), if *at least one* of
    `ML-KEM-768` (`M.indist adv ssMlkem uniformKey`) OR `X25519` (`M.indist adv ssX25519 uniformKey`)
    holds, then the combined hybrid shared secret `combine ssMlkem ssX25519 (encodeKemTranscript tr)`
    is indistinguishable from a truly uniform 256-bit key! -/
theorem pq_hybrid_kem_ind_security
    {KeyDist Adv : Type}
    (M : IndistinguishabilityModel KeyDist Adv)
    (C : DualPrfCombiner M)
    (adv : Adv)
    (ssMlkem ssX25519 : KeyDist)
    (tr : HybridKemTranscript)
    (hEitherSecure :
      M.indist adv ssMlkem C.uniformKey ∨ M.indist adv ssX25519 C.uniformKey) :
    M.indist adv (C.combine ssMlkem ssX25519 (encodeKemTranscript tr)) C.uniformKey := by
  cases hEitherSecure with
  | inl hPqSecure =>
    have hStep1 :
        M.indist adv
          (C.combine ssMlkem ssX25519 (encodeKemTranscript tr))
          (C.combine C.uniformKey ssX25519 (encodeKemTranscript tr)) :=
      C.cong_left adv ssMlkem C.uniformKey ssX25519 (encodeKemTranscript tr) hPqSecure
    have hStep2 :
        M.indist adv
          (C.combine C.uniformKey ssX25519 (encodeKemTranscript tr))
          C.uniformKey :=
      C.prf_left adv ssX25519 (encodeKemTranscript tr)
    exact M.trans adv _ _ _ hStep1 hStep2
  | inr hClassicalSecure =>
    have hStep1 :
        M.indist adv
          (C.combine ssMlkem ssX25519 (encodeKemTranscript tr))
          (C.combine ssMlkem C.uniformKey (encodeKemTranscript tr)) :=
      C.cong_right adv ssMlkem ssX25519 C.uniformKey (encodeKemTranscript tr) hClassicalSecure
    have hStep2 :
        M.indist adv
          (C.combine ssMlkem C.uniformKey (encodeKemTranscript tr))
          C.uniformKey :=
      C.prf_right adv ssMlkem (encodeKemTranscript tr)
    exact M.trans adv _ _ _ hStep1 hStep2

/-! ### Part 2: Dual Post-Quantum Signature (`NIST FIPS 204 ML-DSA-65 + Ed25519`) -/

/-- Length-prefixed canonical signature transcript record `(context, domainLen, domain, msgLen, msg)`
    matching `build_transcript` in `crates/stronghold-crypto/src/pq_sig.rs`. -/
inductive FramedToken where
  | tag (len : Nat)
  | byte (b : UInt8)
  deriving DecidableEq, Repr

/-- Length-prefixed token stream encoding `(context || domain.length || domain || msg.length || msg)`. -/
def encodeFramedTranscript (context domain msg : Bytes) : List FramedToken :=
  [FramedToken.tag context.length] ++
  context.map FramedToken.byte ++
  [FramedToken.tag domain.length] ++
  domain.map FramedToken.byte ++
  [FramedToken.tag msg.length] ++
  msg.map FramedToken.byte

private theorem map_byte_injective :
    ∀ (xs ys : Bytes),
      xs.map FramedToken.byte = ys.map FramedToken.byte → xs = ys
  | [], [], _ => rfl
  | _ :: _, [], h => by cases h
  | [], _ :: _, h => by cases h
  | x :: xs, y :: ys, h => by
    simp only [List.map_cons, List.cons.injEq] at h
    have hByte : x = y := FramedToken.byte.inj h.1
    have hTail : xs = ys := map_byte_injective xs ys h.2
    rw [hByte, hTail]

/-- Length-Prefixed Signature Transcript Injectivity:
    For any fixed context `"stronghold.pqsig.v1"`, distinct `(domain, message)` pairs NEVER collide
    in the pre-hash framed transcript. -/
theorem sig_framing_injective (ctx d1 m1 d2 m2 : Bytes)
    (hEq : encodeFramedTranscript ctx d1 m1 = encodeFramedTranscript ctx d2 m2) :
    d1 = d2 ∧ m1 = m2 := by
  unfold encodeFramedTranscript at hEq
  simp only [List.append_assoc, List.cons_append, List.cons.injEq] at hEq
  have hAfterCtx := append_eq_of_same_len
    (ctx.map FramedToken.byte) _ (ctx.map FramedToken.byte) _ rfl hEq.2
  have hRest1 := hAfterCtx.2
  simp only [List.cons.injEq] at hRest1
  have hDomLen : d1.length = d2.length := FramedToken.tag.inj hRest1.1
  have hMapDomLen : (d1.map FramedToken.byte).length = (d2.map FramedToken.byte).length := by
    rw [List.length_map, List.length_map, hDomLen]
  have hSplitDom := append_eq_of_same_len
    (d1.map FramedToken.byte) _ (d2.map FramedToken.byte) _ hMapDomLen hRest1.2
  have hDomEq : d1 = d2 := map_byte_injective d1 d2 hSplitDom.1
  have hRest2 := hSplitDom.2
  simp only [List.cons.injEq] at hRest2
  have hMsgEq : m1 = m2 := map_byte_injective m1 m2 hRest2.2
  exact ⟨hDomEq, hMsgEq⟩

/-- Abstract Single-Algorithm Signature Scheme (`Verify : VK → Digest → Sig → Bool`). -/
structure SignatureScheme (VK : Type) (Digest : Type) (Sig : Type) where
  verify : VK → Digest → Sig → Bool

/-- StrongHold's Dual Post-Quantum Signature (`ML-DSA-65 + Ed25519`), requiring BOTH signatures
    to verify over `hash(encodeFramedTranscript ctx domain message)` (`pq_sig.rs:72-102`). -/
structure DualSignatureVerifier
    {VkPq VkEd Digest SigPq SigEd : Type}
    (mlDsa65 : SignatureScheme VkPq Digest SigPq)
    (ed25519 : SignatureScheme VkEd Digest SigEd) where
  context     : Bytes
  sha512      : List FramedToken → Digest
  hash_inj_on_valid :
    ∀ t1 t2 : List FramedToken, sha512 t1 = sha512 t2 → t1 = t2

/-- Composite verifying key `(vk_mldsa65, vk_ed25519)`. -/
structure DualVerifyingKey (VkPq VkEd : Type) where
  mlDsaPk   : VkPq
  ed25519Pk : VkEd

/-- Composite signature `(sig_mldsa65, sig_ed25519)` (`3,309 + 64 = 3,373` bytes). -/
structure DualSignature (SigPq SigEd : Type) where
  mlDsaSig   : SigPq
  ed25519Sig : SigEd

/-- Evaluates `PqVerifyingKey::verify`: returns `true` iff BOTH `ML-DSA-65` and `Ed25519` accept. -/
def dualVerify
    {VkPq VkEd Digest SigPq SigEd : Type}
    {mlDsa65 : SignatureScheme VkPq Digest SigPq}
    {ed25519 : SignatureScheme VkEd Digest SigEd}
    (V : DualSignatureVerifier mlDsa65 ed25519)
    (vk : DualVerifyingKey VkPq VkEd)
    (domain message : Bytes)
    (sig : DualSignature SigPq SigEd) : Bool :=
  let digest := V.sha512 (encodeFramedTranscript V.context domain message)
  mlDsa65.verify vk.mlDsaPk digest sig.mlDsaSig &&
    ed25519.verify vk.ed25519Pk digest sig.ed25519Sig

/-- `EUF-CMA` Security Predicate for an underlying signature scheme against adversary capabilities:
    Every valid signature `(digest, s)` accepted by `vk` must correspond to a digest that was
    legitimately queried to the signing oracle (`digest ∈ signedDigests`). -/
def IsEufCmaSecure
    {VK Digest Sig : Type}
    (scheme : SignatureScheme VK Digest Sig)
    (vk : VK)
    (signedDigests : List Digest) : Prop :=
  ∀ (d : Digest) (s : Sig), scheme.verify vk d s = true → d ∈ signedDigests

/-- Theorem 2b (Dual Signature `ML-DSA-65 + Ed25519` Existential Unforgeability under Chosen-Message Attack):
    Suppose the legitimate signer has signed `signedMessages : List (Bytes × Bytes)`.
    If **either** `ML-DSA-65` is `EUF-CMA` secure (protecting against a Shor-capable quantum computer
    breaking `Ed25519`) **OR** `Ed25519` is `EUF-CMA` secure (protecting against any unforeseen lattice
    weakness in `ML-DSA-65`), then **no adversary** can produce a valid dual signature `(domain*, msg*, sig*)`
    on any unqueried `(domain*, msg*) ∉ signedMessages`! -/
theorem pq_dual_signature_euf_cma
    {VkPq VkEd Digest SigPq SigEd : Type}
    {mlDsa65 : SignatureScheme VkPq Digest SigPq}
    {ed25519 : SignatureScheme VkEd Digest SigEd}
    (V : DualSignatureVerifier mlDsa65 ed25519)
    (vk : DualVerifyingKey VkPq VkEd)
    (signedMessages : List (Bytes × Bytes))
    (hEitherUnforgeable :
      let digests := signedMessages.map (fun dm => V.sha512 (encodeFramedTranscript V.context dm.1 dm.2))
      IsEufCmaSecure mlDsa65 vk.mlDsaPk digests ∨
      IsEufCmaSecure ed25519 vk.ed25519Pk digests)
    (forgedDomain forgedMessage : Bytes)
    (forgedSig : DualSignature SigPq SigEd)
    (hValidDual : dualVerify V vk forgedDomain forgedMessage forgedSig = true) :
    (forgedDomain, forgedMessage) ∈ signedMessages := by
  unfold dualVerify at hValidDual
  simp only [Bool.and_eq_true] at hValidDual
  let targetDigest := V.sha512 (encodeFramedTranscript V.context forgedDomain forgedMessage)
  let digests := signedMessages.map (fun dm => V.sha512 (encodeFramedTranscript V.context dm.1 dm.2))
  have hDigestIn : targetDigest ∈ digests := by
    cases hEitherUnforgeable with
    | inl hPqEuf =>
      exact hPqEuf targetDigest forgedSig.mlDsaSig hValidDual.1
    | inr hEdEuf =>
      exact hEdEuf targetDigest forgedSig.ed25519Sig hValidDual.2
  rw [List.mem_map] at hDigestIn
  rcases hDigestIn with ⟨⟨dSigned, mSigned⟩, hMemSigned, hHashEq⟩
  have hFramedEq := V.hash_inj_on_valid _ _ hHashEq
  have ⟨hDomEq, hMsgEq⟩ := sig_framing_injective V.context dSigned mSigned forgedDomain forgedMessage hFramedEq
  rw [← hDomEq, ← hMsgEq]
  exact hMemSigned

/-! ### Part 3: Concrete Non-Vacuity Witnesses (Non-Trivial `indist` & Broken-Component Models) -/

/-- Non-trivial `IndistinguishabilityModel` over `Bool` (`true` = uniform/unbroken distribution,
    `false` = broken/distinguishable distribution), where `indist` is strict equality (`≠ True`). -/
def concreteBoolIndistModel : IndistinguishabilityModel Bool Unit where
  indist _ x y := x = y
  refl _ _ := rfl
  symm _ _ _ h := h.symm
  trans _ _ _ _ h1 h2 := Eq.trans h1 h2

/-- Concrete `DualPrfCombiner` over `concreteBoolIndistModel`: combining an unbroken secret (`true`)
    on either side with a broken secret (`false`) yields an unbroken uniform output (`true`). -/
def concreteBoolDualPrf : DualPrfCombiner concreteBoolIndistModel where
  uniformKey := true
  combine k1 k2 _ := k1 || k2
  cong_left _ _ _ _ _ h := by simp [concreteBoolIndistModel] at h ⊢; rw [h]
  cong_right _ _ _ _ _ h := by simp [concreteBoolIndistModel] at h ⊢; rw [h]
  prf_left _ k2 _ := by cases k2 <;> rfl
  prf_right _ k1 _ := by cases k1 <;> rfl

/-- Zero-filled fixed-size byte vector helper for constructing concrete transcripts. -/
def zeroSizedBytes (n : Nat) : SizedBytes n :=
  { data := List.replicate n 0
    length_eq := List.length_replicate }

/-- Non-vacuity witness for `pq_hybrid_kem_ind_security`:
    1. `concreteBoolIndistModel.indist` is NOT universally `True` (`¬ indist () false true`: a
       Shor-broken `X25519` secret `false` is genuinely distinguishable from `uniformKey = true`), AND
    2. When `ML-KEM-768` remains secure (`ssMlkem = true`) while `X25519` is broken (`ssX25519 = false`),
       `pq_hybrid_kem_ind_security` proves the hybrid output is indistinguishable from `uniformKey`. -/
theorem pq_hybrid_kem_non_vacuous :
    (¬ concreteBoolIndistModel.indist () false concreteBoolDualPrf.uniformKey) ∧
    (∀ tr : HybridKemTranscript,
      concreteBoolIndistModel.indist ()
        (concreteBoolDualPrf.combine true false (encodeKemTranscript tr))
        concreteBoolDualPrf.uniformKey) := by
  refine ⟨?_, ?_⟩
  · intro h
    cases h
  · intro tr
    exact pq_hybrid_kem_ind_security
      concreteBoolIndistModel
      concreteBoolDualPrf
      ()
      true
      false
      tr
      (Or.inl rfl)

/-- Concrete non-vacuity `example` instantiating `HybridKemTranscript` at exact FIPS 203 lengths. -/
example :
    let tr : HybridKemTranscript := {
      mlKemCt := zeroSizedBytes mlKem768CtLen
      mlKemEk := zeroSizedBytes mlKem768EkLen
      x25519Ct := zeroSizedBytes x25519Len
      x25519Pk := zeroSizedBytes x25519Len
      domain := [115, 104]
    }
    (¬ concreteBoolIndistModel.indist () false concreteBoolDualPrf.uniformKey) ∧
    concreteBoolIndistModel.indist ()
      (concreteBoolDualPrf.combine true false (encodeKemTranscript tr))
      concreteBoolDualPrf.uniformKey := by
  intro tr
  exact ⟨pq_hybrid_kem_non_vacuous.1, pq_hybrid_kem_non_vacuous.2 tr⟩

/-- Non-vacuity witness for `pq_dual_signature_euf_cma`: models a quantum adversary where `Ed25519`
    is completely broken (`verify = fun _ _ _ => true` accepts every forgery!) while `ML-DSA-65`
    only accepts matching digests, demonstrating that `dualVerify` rejects unqueried messages. -/
example :
    let mlDsa : SignatureScheme Unit (List FramedToken) (List FramedToken) :=
      { verify := fun _ d sig => decide (sig = d) }
    let brokenEd25519 : SignatureScheme Unit (List FramedToken) Unit :=
      { verify := fun _ _ _ => true }
    let V : DualSignatureVerifier mlDsa brokenEd25519 :=
      { context := [1]
        sha512 := id
        hash_inj_on_valid := fun _ _ h => h }
    let vk : DualVerifyingKey Unit Unit := { mlDsaPk := (), ed25519Pk := () }
    let legitimateSig : DualSignature (List FramedToken) Unit :=
      { mlDsaSig := encodeFramedTranscript [1] [10] [20], ed25519Sig := () }
    brokenEd25519.verify () (encodeFramedTranscript [1] [99] [99]) () = true ∧
    dualVerify V vk [10] [20] legitimateSig = true ∧
    dualVerify V vk [99] [99] legitimateSig = false := by
  decide

end StrongHoldFormal.PqHybridCombiners
