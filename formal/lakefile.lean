import Lake
open Lake DSL

package «stronghold-formal» where
  leanOptions := #[
    ⟨`autoImplicit, false⟩
  ]

@[default_target]
lean_lib «StrongHoldFormal» where
  roots := #[`StrongHoldFormal]
