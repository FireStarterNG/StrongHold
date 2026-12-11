/-
  Project StrongHold v0.1.0 — Machine-Checked Lean 4 Formal Verification Suite (`SPEC-v0.1.0.md §8`)

  Root entry module importing all four abstract security-model modules. Every theorem and witness
  is machine-checked in Lean 4 without `sorry` or custom `axiom` declarations (enforced by Lean's
  kernel `collectAxioms` gate in `formal/Audit.lean`):
  1. `StrongHoldFormal.CompositeKeySecurity` — Dual-key (`s_hw || Argon2id(K_user)`) simultaneous compromise necessity.
  2. `StrongHoldFormal.PqHybridCombiners`    — Conditional post-quantum `ML-KEM-768 + X25519` & `ML-DSA-65 + Ed25519` combiners.
  3. `StrongHoldFormal.DuressAutomaton`      — Two-phase silicon-first duress, set-complement erasure, & RAM zeroize.
  4. `StrongHoldFormal.SandboxSafety`        — Non-bricking device sandbox confinement, 0 temp files, & 0 network surface.
-/

import StrongHoldFormal.CompositeKeySecurity
import StrongHoldFormal.PqHybridCombiners
import StrongHoldFormal.DuressAutomaton
import StrongHoldFormal.SandboxSafety
