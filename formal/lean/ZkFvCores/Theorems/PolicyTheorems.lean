-- Unbounded Lean 4 formal proofs for Core 1 (`crates/wallet-core/src/policy.rs`),
-- proved directly against the Charon -> Aeneas extracted definitions in `ZkFvCores.Funs`.
-- Every theorem proves BOTH total panic-freedom / termination (Aeneas `WP.spec` `⦃ ... ⦄`)
-- AND unbounded mathematical correctness over ALL `u64`/`u32`/`[u8; 32]`/enum states.
import ZkFvCores.Types
import ZkFvCores.FunsExternal
import ZkFvCores.Funs

open Aeneas Aeneas.Std Result ControlFlow Error
open zk_fv_cores

namespace ZkFvCores.Theorems.Policy

@[step]
private theorem ghost_lifecycle_eq_spec (a b : policy.GhostLifecycle) :
    policy.GhostLifecycle.Insts.CoreCmpPartialEqGhostLifecycle.eq a b ⦃ r => r ↔ a = b ⦄ := by
  cases a <;> cases b <;>
    unfold policy.GhostLifecycle.Insts.CoreCmpPartialEqGhostLifecycle.eq <;>
    simp [policy.GhostLifecycle.read_discriminant, WP.spec_ok]

@[step]
private theorem option_ok_or_spec {T E : Type _} (o : Option T) (e : E) :
    core.option.Option.ok_or o e ⦃ r =>
      match o with
      | some v => r = .Ok v
      | none => r = .Err e ⦄ := by
  cases o <;> simp [core.option.Option.ok_or, WP.spec_ok]

@[step]
private theorem from_residual_same_spec {T E : Type _} (res : core.result.Result Never E) :
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
      T (core.convert.FromSame E) res ⦃ r =>
      ∃ e, res = .Err e ∧ r = .Err e ⦄ := by
  cases res with
  | Ok n => nomatch n
  | Err e =>
    unfold core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
    simp [core.convert.FromSame.from, WP.spec_ok]

private theorem allM_u8_pairs_eq_spec :
    ∀ (l1 l2 : List Std.U8), l1.length = l2.length →
    WP.spec
      (List.allM (fun (xy : Std.U8 × Std.U8) => do
        let b ← core.cmp.PartialEqU8.ne xy.1 xy.2
        ok (¬ b)) (List.zip l1 l2))
      (fun b => b ↔ l1 = l2) := by
  intro l1
  induction l1 with
  | nil =>
    intro l2 hlen
    cases l2 with
    | nil => simp [pure, WP.spec_ok]
    | cons _ _ => simp at hlen
  | cons x xs ih =>
    intro l2 hlen
    cases l2 with
    | nil => simp at hlen
    | cons y ys =>
      simp only [List.length_cons, Nat.add_right_cancel_iff] at hlen
      simp only [List.zip_cons_cons, List.allM]
      have hstep :
          (do let b ← core.cmp.PartialEqU8.ne x y; ok (decide (¬ b = true)))
          ⦃ r => r = true ↔ x = y ⦄ := by
        step*
      apply WP.spec_bind hstep
      intro r hr
      cases r with
      | true =>
        have hxy : x = y := hr.mp rfl
        subst hxy
        apply WP.spec_mono (ih ys hlen)
        intro b hb
        simp only [List.cons.injEq, true_and]
        exact hb
      | false =>
        simp only [pure, WP.spec_ok]
        have hxy : x ≠ y := by intro h; have := hr.mpr h; simp at this
        simp [hxy]

@[step]
private theorem array_u8_eq_spec {N : Std.Usize} (a b : Array Std.U8 N) :
    core.array.equality.PartialEqArray.eq core.cmp.PartialEqU8 a b ⦃ r => r ↔ a = b ⦄ := by
  unfold core.array.equality.PartialEqArray.eq
  have hlen : a.length = b.length := by simp only [Array.length, a.property, b.property]
  simp only [hlen, ↓reduceIte]
  have hval : a.val.length = b.val.length := by simp only [a.property, b.property]
  apply WP.spec_mono (allM_u8_pairs_eq_spec a.val b.val hval)
  intro r hr
  constructor
  · intro hrt
    rw [Array.eq_iff]
    exact hr.mp hrt
  · intro hab
    exact hr.mpr (by rw [hab])

/-! ### Theorem 1: Ghost Retirement Idempotence & Permanent Lockout -/

/-- Retiring any Ghost always succeeds, sets `Retired`, and is idempotent. -/
theorem retire_ghost_sets_retired_and_idempotent (state : policy.GhostPolicyState) :
    policy.retire_ghost_policy state ⦃ retired =>
      retired.lifecycle = policy.GhostLifecycle.Retired ∧
      policy.retire_ghost_policy retired ⦃ r2 => r2 = retired ⦄ ⦄ := by
  unfold policy.retire_ghost_policy
  simp [WP.spec_ok]

/-- A retired Ghost can NEVER sign any transaction. -/
theorem retired_ghost_cannot_sign (state : policy.GhostPolicyState)
    (hret : state.lifecycle = policy.GhostLifecycle.Retired) :
    policy.check_ghost_sign state ⦃ r => r = .Err policy.PolicyViolation.GhostRetired ⦄ := by
  unfold policy.check_ghost_sign
  rw [hret]
  simp [WP.spec_ok]

/-- A retired Ghost can NEVER receive additional funding (for ANY `u64` amount). -/
theorem retired_ghost_cannot_be_funded (state : policy.GhostPolicyState)
    (additional : Std.U64)
    (hret : state.lifecycle = policy.GhostLifecycle.Retired) :
    policy.apply_ghost_funding state additional ⦃ r =>
      r = .Err policy.PolicyViolation.GhostRetired ⦄ := by
  unfold policy.apply_ghost_funding
  step
  have hb : b = true := by simp_all
  simp [hb, WP.spec_ok]

/-- A retired Ghost can NEVER have its key exported (regardless of terminal warning ack). -/
theorem retired_ghost_cannot_export_key (state : policy.GhostPolicyState)
    (ack : Bool)
    (hret : state.lifecycle = policy.GhostLifecycle.Retired) :
    policy.check_key_export_policy policy.KeyScope.GhostCompartment (some state) ack ⦃ r =>
      r = .Err policy.PolicyViolation.GhostRetired ⦄ := by
  unfold policy.check_key_export_policy
  step*

/-- A retired Ghost can NEVER satisfy origin binding (even for its own previously bound origin). -/
theorem retired_ghost_cannot_bind_origin (state : policy.GhostPolicyState)
    (req_origin : Array Std.U8 32#usize)
    (hret : state.lifecycle = policy.GhostLifecycle.Retired) :
    policy.check_origin_binding state req_origin ⦃ r =>
      r = .Err policy.PolicyViolation.GhostRetired ⦄ := by
  unfold policy.check_origin_binding
  step
  have hb : b = true := by simp_all
  simp [hb, WP.spec_ok]

/-! ### Theorem 2: Master Vault, Shielded Keys, Ledger Cold, & Stealth Keys NEVER Exportable -/

/-- For EVERY non-Ghost `KeyScope`, key export is unconditionally forbidden. -/
theorem non_ghost_keys_never_exportable
    (scope : policy.KeyScope)
    (ghost_state : Option policy.GhostPolicyState)
    (ack : Bool)
    (hscope : scope ≠ policy.KeyScope.GhostCompartment) :
    policy.check_key_export_policy scope ghost_state ack ⦃ r =>
      r = .Err policy.PolicyViolation.MasterOrColdKeyExportForbidden ⦄ := by
  cases scope <;> simp_all [policy.check_key_export_policy, WP.spec_ok]

/-! ### Theorem 3: Ghost Funding Cap & Overflow-Free Monotonicity -/

/-- `apply_ghost_funding` never panics for ANY `GhostPolicyState` and ANY `u64`, and whenever it
    returns `Ok next`, the Ghost is Active, funding increases by exact mathematical addition
    (zero wraparound), and `next.total_funded_lamports ≤ funding_cap_lamports`. -/
@[step]
theorem ghost_funding_strictly_bounded_and_monotonic
    (state : policy.GhostPolicyState) (additional : Std.U64) :
    policy.apply_ghost_funding state additional ⦃ r =>
      ∀ next, r = .Ok next →
        state.lifecycle = policy.GhostLifecycle.Active ∧
        next.lifecycle = policy.GhostLifecycle.Active ∧
        0 < state.funding_cap_lamports.val ∧
        0 < additional.val ∧
        next.total_funded_lamports.val = state.total_funded_lamports.val + additional.val ∧
        next.total_funded_lamports.val ≤ state.funding_cap_lamports.val ∧
        next.funding_cap_lamports = state.funding_cap_lamports ∧
        next.key_exported = state.key_exported ∧
        next.bound_origin_hash = state.bound_origin_hash ⦄ := by
  unfold policy.apply_ghost_funding
  step*
  intro next h
  cases h
  have hact : state.lifecycle = policy.GhostLifecycle.Active := by
    cases hlc : state.lifecycle <;> simp_all
  have hval_eq : val.val = state.total_funded_lamports.val + additional.val := by
    cases o <;> simp_all
  refine ⟨hact, rfl, by scalar_tac, by scalar_tac, hval_eq, by scalar_tac, rfl, rfl, rfl⟩

/-! ### Theorem 4: Strict Per-Origin Binding -/

/-- `check_origin_binding` never panics and succeeds IFF the Ghost is Active AND its
    `bound_origin_hash` equals the exact 32-byte `request_origin_hash`. -/
theorem origin_binding_requires_active_and_exact_hash
    (state : policy.GhostPolicyState) (req_origin : Array Std.U8 32#usize) :
    policy.check_origin_binding state req_origin ⦃ r =>
      (r = .Ok ()) ↔
        (state.lifecycle = policy.GhostLifecycle.Active ∧
         state.bound_origin_hash = some req_origin) ⦄ := by
  unfold policy.check_origin_binding
  step*
  cases hlc : state.lifecycle <;> simp_all

/-! ### Theorem 5: Ledger Cold Anti-Mix, Clean Round Chunks, & Mandatory Re-Shield -/

@[step]
private theorem is_clean_round_sol_chunk_spec (lamports : Std.U64) :
    policy.is_clean_round_sol_chunk lamports ⦃ b =>
      b ↔ (lamports.val ≥ policy.LAMPORTS_PER_SOL.val ∧
           lamports.val % policy.LAMPORTS_PER_SOL.val = 0) ⦄ := by
  unfold policy.is_clean_round_sol_chunk
  have hnz : policy.LAMPORTS_PER_SOL.val ≠ 0 := by
    unfold policy.LAMPORTS_PER_SOL; decide
  split
  · step*
  · simp only [WP.spec_ok]
    constructor
    · intro h; cases h
    · intro ⟨hge, _⟩; scalar_tac

/-- `apply_ledger_cold_inflow` never panics and ONLY accepts `ShieldedPool` inflows in exact
    clean whole-SOL multiples (`≥ 1 SOL`, `% 1 SOL == 0`), setting provenance and adding
    without overflow. -/
theorem ledger_cold_inflow_strict_anti_mix_and_round_chunk
    (state : policy.LedgerColdPolicyState)
    (source : policy.InflowSource)
    (amount : Std.U64) :
    policy.apply_ledger_cold_inflow state source amount ⦃ r =>
      ∀ next, r = .Ok next →
        source = policy.InflowSource.ShieldedPool ∧
        amount.val ≥ policy.LAMPORTS_PER_SOL.val ∧
        amount.val % policy.LAMPORTS_PER_SOL.val = 0 ∧
        next.provenance = policy.ColdAccountProvenance.PrivatelyFundedFromShieldedPool ∧
        next.total_private_inflow_lamports.val =
          state.total_private_inflow_lamports.val + amount.val ⦄ := by
  unfold policy.apply_ledger_cold_inflow
  step*
  intro next h
  cases h
  have hval_eq : val.val = state.total_private_inflow_lamports.val + amount.val := by
    cases o <;> simp_all
  refine ⟨by simp_all, by simp_all, rfl, hval_eq⟩

/-- Direct public spend from a private Ledger Cold account is ALWAYS rejected (must re-shield). -/
theorem ledger_cold_rejects_direct_public_spend
    (state : policy.LedgerColdPolicyState) (amount : Std.U64)
    (hpos : amount ≠ 0#u64) :
    policy.check_ledger_cold_outflow state policy.OutflowDestination.DirectPublicSpend amount ⦃ r =>
      r = .Err policy.PolicyViolation.LedgerRequiresReShieldBeforeSpend ⦄ := by
  unfold policy.check_ledger_cold_outflow
  simp only [hpos, ↓reduceIte]
  cases state.provenance <;> simp [WP.spec_ok]

/-- Ledger Cold outflow ONLY succeeds when re-shielding into Privacy Cash with positive amount. -/
theorem ledger_cold_outflow_only_allows_reshield
    (state : policy.LedgerColdPolicyState)
    (dest : policy.OutflowDestination) (amount : Std.U64) :
    policy.check_ledger_cold_outflow state dest amount ⦃ r =>
      r = .Ok () →
        dest = policy.OutflowDestination.ReShieldIntoPrivacyCash ∧ 0 < amount.val ⦄ := by
  unfold policy.check_ledger_cold_outflow
  split
  · simp [WP.spec_ok]
  · cases dest with
    | ReShieldIntoPrivacyCash =>
      simp only [WP.spec_ok]
      intro _
      exact ⟨trivial, by scalar_tac⟩
    | DirectPublicSpend =>
      cases state.provenance <;> simp [WP.spec_ok]

/-- Ledger signing rejects unsupported SIMD-0385 Transaction v1. -/
theorem ledger_rejects_simd0385_tx_v1 :
    policy.check_ledger_tx_version policy.TxWireVersion.V1Simd0385 ⦃ r =>
      r = .Err policy.PolicyViolation.LedgerUnsupportedTxV1 ⦄ := by
  unfold policy.check_ledger_tx_version
  simp [WP.spec_ok]

/-! ### Theorem 6: Stealth Receive Permanent Retirement -/

/-- Retired Stealth Receive keys can NEVER sign again. -/
theorem retired_stealth_cannot_sign (lc : policy.StealthLifecycle) :
    (do let r ← policy.retire_stealth_policy lc; policy.check_stealth_sign r) ⦃ res =>
      res = .Err policy.PolicyViolation.StealthReceiveRetired ⦄ := by
  unfold policy.retire_stealth_policy policy.check_stealth_sign
  step*

/-! ### Theorem 7: Opt-In Pre-Warming Default-Off & Budget/Cap Bounds -/

/-- Default Pre-Warming configuration is ALWAYS disabled and rejects any pre-warm attempt. -/
theorem prewarm_default_always_disabled
    (budget : policy.PreWarmBudgetState) (ready : Std.U32) (est_fee : Std.U64) :
    (do
      let cfg ← policy.PreWarmPolicyConfig.default_disabled
      policy.evaluate_and_apply_prewarm cfg budget ready est_fee) ⦃ res =>
      res = .Err policy.PolicyViolation.PreWarmDisabled ⦄ := by
  unfold policy.PreWarmPolicyConfig.default_disabled policy.evaluate_and_apply_prewarm
  step*

@[step]
private theorem new_active_ghost_policy_spec
    (cap : Std.U64) (orig : Option (Array Std.U8 32#usize)) :
    policy.new_active_ghost_policy cap orig ⦃ r =>
      ∀ g, r = .Ok g →
        0 < cap.val ∧
        g.lifecycle = policy.GhostLifecycle.Active ∧
        g.funding_cap_lamports = cap ∧
        g.total_funded_lamports = 0#u64 ∧
        g.key_exported = false ∧
        g.bound_origin_hash = orig ⦄ := by
  unfold policy.new_active_ghost_policy
  split
  · simp [WP.spec_ok]
  · simp only [WP.spec_ok]
    intro g hg; cases hg
    exact ⟨by scalar_tac, rfl, rfl, rfl, rfl, rfl⟩

/-- `evaluate_and_apply_prewarm` never panics for ANY inputs, and whenever it succeeds:
    pre-warming is explicitly enabled, ready count is strictly below cap, fee spend increases
    monotonically within `max_fee_budget_lamports`, and the spawned Ghost is Active with
    funding equal to `chunk_lamports` and `≤ per_ghost_funding_cap_lamports`. -/
theorem prewarm_strictly_bounded_by_config_and_budget
    (cfg : policy.PreWarmPolicyConfig) (budget : policy.PreWarmBudgetState)
    (ready : Std.U32) (est_fee : Std.U64) :
    policy.evaluate_and_apply_prewarm cfg budget ready est_fee ⦃ r =>
      ∀ next_budget ghost, r = .Ok (next_budget, ghost) →
        cfg.enabled = true ∧
        0 < cfg.max_ready_ghosts.val ∧
        ready.val < cfg.max_ready_ghosts.val ∧
        next_budget.fee_spent_lamports.val = budget.fee_spent_lamports.val + est_fee.val ∧
        next_budget.fee_spent_lamports.val ≤ cfg.max_fee_budget_lamports.val ∧
        next_budget.total_prewarmed_count.val = budget.total_prewarmed_count.val + 1 ∧
        ghost.lifecycle = policy.GhostLifecycle.Active ∧
        ghost.total_funded_lamports = cfg.chunk_lamports ∧
        ghost.total_funded_lamports.val ≤ cfg.per_ghost_funding_cap_lamports.val ⦄ := by
  unfold policy.evaluate_and_apply_prewarm
  step*
  intro nb g h
  cases h
  have hg0 := r_post val (by cases r <;> simp_all)
  have hg1 := r1_post val1 (by cases r1 <;> simp_all)
  have hfee_eq : val2.val = budget.fee_spent_lamports.val + est_fee.val := by
    cases o <;> simp_all
  have hcnt_eq : val3.val = budget.total_prewarmed_count.val + 1 := by
    cases o1 <;> simp_all
  rcases hg0 with ⟨_, _, hcap_eq, hzero_eq, _, _⟩
  rcases hg1 with ⟨_, hact, _, _, hsum, hle_cap, _, _, _⟩
  have htot : val1.total_funded_lamports.val = cfg.chunk_lamports.val := by
    rw [hsum, hzero_eq]; simp
  have htot_eq : val1.total_funded_lamports = cfg.chunk_lamports := by scalar_tac
  refine ⟨by scalar_tac, by scalar_tac, hfee_eq, by scalar_tac, hcnt_eq, hact, htot_eq, ?_⟩
  rw [← hcap_eq]
  exact hle_cap

/-! ### Theorem 8: Unbounded Cross-Ghost Per-Origin Uniqueness (`check_origin_not_bound_elsewhere`) -/

private lemma loop_step_spec {α β} {body : α → Result (ControlFlow α β)} {x : α} {P : β → Prop}
    (h : body x ⦃ cf => match cf with | .cont y => loop body y ⦃ P ⦄ | .done r => P r ⦄) :
    loop body x ⦃ P ⦄ := by
  rw [Aeneas.Std.loop]
  apply WP.spec_bind h
  intro cf hcf
  cases cf with
  | cont y => exact hcf
  | done r => exact (WP.spec_ok r).mpr hcf

private theorem check_origin_not_bound_elsewhere_loop_spec
    (existing_states : Slice policy.GhostPolicyState)
    (candidate_origin_hash : Array Std.U8 32#usize) :
    ∀ (n : ℕ) (idx : Std.Usize),
      idx.val ≤ existing_states.val.length →
      existing_states.val.length - idx.val = n →
      policy.check_origin_not_bound_elsewhere_loop existing_states candidate_origin_hash idx ⦃ r =>
        r = .Ok () ↔
          ∀ (k : ℕ) (hk : k < existing_states.val.length),
            idx.val ≤ k →
            (existing_states.val[k]).lifecycle = policy.GhostLifecycle.Active →
            (existing_states.val[k]).bound_origin_hash ≠ some candidate_origin_hash ⦄ := by
  intro n
  induction n with
  | zero =>
    intro idx hle hdiff
    unfold policy.check_origin_not_bound_elsewhere_loop
    apply loop_step_spec
    unfold policy.check_origin_not_bound_elsewhere_loop.body
    have hnotlt : ¬ (idx < Slice.len existing_states) := by
      have : existing_states.val.length ≤ idx.val := by omega
      scalar_tac
    simp only [hnotlt, ↓reduceIte, WP.spec_ok]
    constructor
    · intro _ k hk hge; omega
    · intro _; trivial
  | succ m ih =>
    intro idx hle hdiff
    unfold policy.check_origin_not_bound_elsewhere_loop
    apply loop_step_spec
    unfold policy.check_origin_not_bound_elsewhere_loop.body
    have hidx_lt : idx.val < existing_states.val.length := by omega
    have hlt : idx < Slice.len existing_states := by scalar_tac
    have hidx_succ_le : idx.val + 1 ≤ Std.Usize.max := by
      have hlen_max : existing_states.val.length ≤ Std.Usize.max := by
        have := existing_states.property; scalar_tac
      omega
    simp only [hlt, ↓reduceIte]
    have hget : Slice.index_usize existing_states idx ⦃ s => s = existing_states.val[idx.val] ⦄ := by
      step*
    apply WP.spec_bind hget
    intro s hs
    subst hs
    apply WP.spec_bind
      (ghost_lifecycle_eq_spec (existing_states.val[idx.val]).lifecycle policy.GhostLifecycle.Active)
    intro b hb
    cases b with
    | false =>
      have hnotact : (existing_states.val[idx.val]).lifecycle ≠ policy.GhostLifecycle.Active := by
        intro hact; have := hb.mpr hact; cases this
      simp only [Bool.false_eq_true, ↓reduceIte]
      have hadd : idx + 1#usize ⦃ idx1 => idx1.val = idx.val + 1 ⦄ := by step*
      apply WP.spec_bind hadd
      intro idx1 hidx1
      simp only [WP.spec_ok]
      apply WP.spec_mono (ih idx1 (by omega) (by omega))
      intro r hr
      rw [hr]
      constructor
      · intro hall k hk hge hact
        by_cases hkeq : k = idx.val
        · subst hkeq; exact False.elim (hnotact hact)
        · exact hall k hk (by omega) hact
      · intro hall k hk hge hact
        exact hall k hk (by omega) hact
    | true =>
      have hact_s : (existing_states.val[idx.val]).lifecycle = policy.GhostLifecycle.Active := hb.mp rfl
      simp only [↓reduceIte]
      cases hbound : (existing_states.val[idx.val]).bound_origin_hash with
      | none =>
        have hadd : idx + 1#usize ⦃ idx1 => idx1.val = idx.val + 1 ⦄ := by step*
        apply WP.spec_bind hadd
        intro idx1 hidx1
        simp only [WP.spec_ok]
        apply WP.spec_mono (ih idx1 (by omega) (by omega))
        intro r hr
        rw [hr]
        constructor
        · intro hall k hk hge hact
          by_cases hkeq : k = idx.val
          · subst hkeq
            intro hsome
            cases (hbound.symm.trans hsome)
          · exact hall k hk (by omega) hact
        · intro hall k hk hge hact
          exact hall k hk (by omega) hact
      | some bound =>
        apply WP.spec_bind (array_u8_eq_spec bound candidate_origin_hash)
        intro b1 hb1
        cases b1 with
        | true =>
          have hbeq : bound = candidate_origin_hash := hb1.mp rfl
          simp only [↓reduceIte, WP.spec_ok]
          constructor
          · intro h; cases h
          · intro hall
            have hcontra := hall idx.val hidx_lt (Nat.le_refl _) hact_s
            exact False.elim (hcontra (hbound.trans (congrArg some hbeq)))
        | false =>
          have hbne : bound ≠ candidate_origin_hash := by
            intro h; have := hb1.mpr h; cases this
          simp only [Bool.false_eq_true, ↓reduceIte]
          have hadd : idx + 1#usize ⦃ idx1 => idx1.val = idx.val + 1 ⦄ := by step*
          apply WP.spec_bind hadd
          intro idx1 hidx1
          simp only [WP.spec_ok]
          apply WP.spec_mono (ih idx1 (by omega) (by omega))
          intro r hr
          rw [hr]
          constructor
          · intro hall k hk hge hact
            by_cases hkeq : k = idx.val
            · subst hkeq
              intro hsome
              exact hbne (Option.some.inj (hbound.symm.trans hsome))
            · exact hall k hk (by omega) hact
          · intro hall k hk hge hact
            exact hall k hk (by omega) hact

/-- Total-correctness unbounded theorem for `check_origin_not_bound_elsewhere` over ANY
    arbitrary-length slice of existing Ghost states: NEVER panics, ALWAYS terminates, and
    returns `Ok ()` IFF NO active Ghost in `existing_states` is bound to `candidate_origin_hash`. -/
theorem check_origin_not_bound_elsewhere_unbounded_soundness
    (existing_states : Slice policy.GhostPolicyState)
    (candidate_origin_hash : Array Std.U8 32#usize) :
    policy.check_origin_not_bound_elsewhere existing_states candidate_origin_hash ⦃ r =>
      r = .Ok () ↔
        ∀ (k : ℕ) (hk : k < existing_states.val.length),
          (existing_states.val[k]).lifecycle = policy.GhostLifecycle.Active →
          (existing_states.val[k]).bound_origin_hash ≠ some candidate_origin_hash ⦄ := by
  unfold policy.check_origin_not_bound_elsewhere
  apply WP.spec_mono
    (check_origin_not_bound_elsewhere_loop_spec existing_states candidate_origin_hash
      existing_states.val.length 0#usize (by scalar_tac) (by simp))
  intro r hr
  rw [hr]
  constructor
  · intro hall k hk hact; exact hall k hk (by scalar_tac) hact
  · intro hall k hk _ hact; exact hall k hk hact

end ZkFvCores.Theorems.Policy
