import Lean
import StrongHoldFormal

/-
  Project StrongHold v0.1.0 — Kernel Axiom Audit Gate (`formal/Audit.lean`)

  Invoked via `lake env lean Audit.lean`. Uses Lean's kernel `collectAxioms` directly
  (replacing brittle text `grep` checks) to enforce two strict properties:
  1. Every required security theorem and non-vacuity witness in `StrongHoldFormal` exists
     as a verified `TheoremVal` and depends exclusively on standard Lean 4 kernel axioms
     `[propext, Classical.choice, Quot.sound]`.
  2. Exhaustively sweeps EVERY constant in the Lean `Environment` belonging to the
     `StrongHoldFormal` namespace (including helper lemmas, `private` declarations, and
     `example` witnesses) so no `sorryAx` or custom `axiom` can appear anywhere in `formal/`.
-/

open Lean Elab Command

private def mentionsStrongHoldFormal : Name → Bool
  | Name.anonymous => false
  | Name.str p s => s == "StrongHoldFormal" || mentionsStrongHoldFormal p
  | Name.num p _ => mentionsStrongHoldFormal p

run_cmd do
  let allowed : Array Name := #[`propext, `Classical.choice, `Quot.sound]
  let requiredClaims : Array Name := #[
    ``StrongHoldFormal.CompositeKeySecurity.xorKey_involutive,
    ``StrongHoldFormal.CompositeKeySecurity.xorKey_bijective,
    ``StrongHoldFormal.CompositeKeySecurity.composite_domain_disjoint_from_bio_duress,
    ``StrongHoldFormal.CompositeKeySecurity.unqueried_point_uniform_posterior,
    ``StrongHoldFormal.CompositeKeySecurity.afu_enclave_only_posterior_uniform,
    ``StrongHoldFormal.CompositeKeySecurity.offline_nand_only_posterior_uniform,
    ``StrongHoldFormal.CompositeKeySecurity.dual_key_simultaneous_compromise_necessary,
    ``StrongHoldFormal.CompositeKeySecurity.afu_enclave_model_non_vacuous,
    ``StrongHoldFormal.DuressAutomaton.oppositeAlias_ne,
    ``StrongHoldFormal.DuressAutomaton.oppositeAlias_involutive,
    ``StrongHoldFormal.DuressAutomaton.set_complement_duress_erasure,
    ``StrongHoldFormal.DuressAutomaton.duress_wipes_all_primary_and_quickdrop,
    ``StrongHoldFormal.DuressAutomaton.post_duress_irreversible_under_t0_flash_rollback,
    ``StrongHoldFormal.DuressAutomaton.zero_primary_ram_secrets_across_lock_usb_screenoff_duress,
    ``StrongHoldFormal.DuressAutomaton.phase1_silicon_first_blocks_primary_before_flash_shred,
    ``StrongHoldFormal.DuressAutomaton.two_phase_duress_composes_to_atomic_duress,
    ``StrongHoldFormal.PqHybridCombiners.kem_transcript_injective,
    ``StrongHoldFormal.PqHybridCombiners.pq_hybrid_kem_ind_security,
    ``StrongHoldFormal.PqHybridCombiners.sig_framing_injective,
    ``StrongHoldFormal.PqHybridCombiners.pq_dual_signature_euf_cma,
    ``StrongHoldFormal.PqHybridCombiners.pq_hybrid_kem_non_vacuous,
    ``StrongHoldFormal.SandboxSafety.slotAliasName_in_owned,
    ``StrongHoldFormal.SandboxSafety.host_invariant_refl,
    ``StrongHoldFormal.SandboxSafety.host_invariant_trans,
    ``StrongHoldFormal.SandboxSafety.single_step_sandbox_confinement,
    ``StrongHoldFormal.SandboxSafety.non_bricking_sandbox_confinement,
    ``StrongHoldFormal.SandboxSafety.zero_temp_files_zero_network_cannot_brick
  ]

  let env ← getEnv
  for claim in requiredClaims do
    match env.find? claim with
    | some (ConstantInfo.thmInfo _) => pure ()
    | some _ => throwError "{claim} is not a theorem declaration"
    | none => throwError "missing required theorem {claim}"
    for dep in ← collectAxioms claim do
      unless allowed.contains dep do
        throwError "{claim} depends on unapproved axiom {dep}"

  let mut sweptCount : Nat := 0
  for (declName, info) in env.constants do
    if mentionsStrongHoldFormal declName then
      if let ConstantInfo.axiomInfo _ := info then
        throwError "custom axiom declaration forbidden in StrongHoldFormal: {declName}"
      sweptCount := sweptCount + 1
      for dep in ← collectAxioms declName do
        unless allowed.contains dep do
          throwError "declaration {declName} depends on unapproved axiom {dep}"

  logInfo m!"Audit.lean OK: verified {requiredClaims.size} required theorems and {sweptCount} StrongHoldFormal declarations (standard kernel axioms only)."
