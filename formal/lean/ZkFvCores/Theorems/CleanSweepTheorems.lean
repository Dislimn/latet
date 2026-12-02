-- Unbounded Lean 4 formal proofs for Core 4 (`crates/wallet-core/src/clean_sweep_plan.rs`),
-- proved directly against the Charon -> Aeneas extracted definitions in `ZkFvCores.Funs`.
-- Proves:
-- 1. Zero cross-wallet rent top-up (`external_rent_topup_lamports == 0`), zero dust sent to
--    other user wallets (`dust_sent_to_other_user_wallet_lamports == 0`), permanent Ghost retirement.
-- 2. Exact `0 SOL` sweep conservation OR sub-dust (`≤ dust_floor`) abandonment conservation OR
--    atomic flash-sponsor repayment conservation in exact `ℕ`.
-- 3. Frozen non-zero scam ATAs safely skipped (never burned/closed) without aborting sweep.
-- 4. External close_authority accounts always skipped; native WSOL never burned.
-- 5. Token-2022 withheld transfer-fee harvest, confidential withheld-fee harvest, pending
--    balance application, and confidential-proof guardrails before `CloseAccount`.
-- 6. End-to-end unbounded soundness of `plan_clean_sweep` over arbitrary-length account slices.
import ZkFvCores.Types
import ZkFvCores.FunsExternal
import ZkFvCores.Funs

open Aeneas Aeneas.Std Result ControlFlow Error
open zk_fv_cores

namespace ZkFvCores.Theorems.CleanSweep

private lemma u64_max_val : Std.U64.max = 18446744073709551615 := by scalar_tac
private lemma u128_max_val : Std.U128.max = 340282366920938463463374607431768211455 := by scalar_tac

private lemma sum_four_u64_le_u128_max (a b c d : ℕ)
    (ha : a ≤ Std.U64.max) (hb : b ≤ Std.U64.max)
    (hc : c ≤ Std.U64.max) (hd : d ≤ Std.U64.max) :
    a + b + c + d ≤ Std.U128.max := by
  rw [u64_max_val] at ha hb hc hd
  rw [u128_max_val]
  omega

private lemma sum_three_u64_le_u128_max (a b c : ℕ)
    (ha : a ≤ Std.U64.max) (hb : b ≤ Std.U64.max) (hc : c ≤ Std.U64.max) :
    a + b + c ≤ Std.U128.max := by
  rw [u64_max_val] at ha hb hc
  rw [u128_max_val]
  omega

private lemma sum_two_u64_le_u128_max (a b : ℕ)
    (ha : a ≤ Std.U64.max) (hb : b ≤ Std.U64.max) :
    a + b ≤ Std.U128.max := by
  rw [u64_max_val] at ha hb
  rw [u128_max_val]
  omega

@[step]
private theorem token_program_eq_spec (a b : clean_sweep_plan.TokenProgramKind) :
    clean_sweep_plan.TokenProgramKind.Insts.CoreCmpPartialEqTokenProgramKind.eq a b ⦃ r =>
      r ↔ a = b ⦄ := by
  cases a <;> cases b <;>
    unfold clean_sweep_plan.TokenProgramKind.Insts.CoreCmpPartialEqTokenProgramKind.eq <;>
    simp [clean_sweep_plan.TokenProgramKind.read_discriminant, WP.spec_ok]

@[step]
private theorem token_program_ne_spec (a b : clean_sweep_plan.TokenProgramKind) :
    core.cmp.PartialEq.ne.trait_default
      clean_sweep_plan.TokenProgramKind.Insts.CoreCmpPartialEqTokenProgramKind a b ⦃ r =>
      r ↔ a ≠ b ⦄ := by
  cases a <;> cases b <;>
    unfold core.cmp.PartialEq.ne.trait_default core.cmp.PartialEq.ne.default
      clean_sweep_plan.TokenProgramKind.Insts.CoreCmpPartialEqTokenProgramKind
      clean_sweep_plan.TokenProgramKind.Insts.CoreCmpPartialEqTokenProgramKind.eq <;>
    simp [clean_sweep_plan.TokenProgramKind.read_discriminant, WP.spec_ok]

@[step]
private theorem token_cat_eq_spec (a b : clean_sweep_plan.TokenAccountCategory) :
    clean_sweep_plan.TokenAccountCategory.Insts.CoreCmpPartialEqTokenAccountCategory.eq a b ⦃ r =>
      r ↔ a = b ⦄ := by
  cases a <;> cases b <;>
    unfold clean_sweep_plan.TokenAccountCategory.Insts.CoreCmpPartialEqTokenAccountCategory.eq <;>
    simp [clean_sweep_plan.TokenAccountCategory.read_discriminant, WP.spec_ok]

@[step]
private theorem token_cat_ne_spec (a b : clean_sweep_plan.TokenAccountCategory) :
    core.cmp.PartialEq.ne.trait_default
      clean_sweep_plan.TokenAccountCategory.Insts.CoreCmpPartialEqTokenAccountCategory a b ⦃ r =>
      r ↔ a ≠ b ⦄ := by
  cases a <;> cases b <;>
    unfold core.cmp.PartialEq.ne.trait_default core.cmp.PartialEq.ne.default
      clean_sweep_plan.TokenAccountCategory.Insts.CoreCmpPartialEqTokenAccountCategory
      clean_sweep_plan.TokenAccountCategory.Insts.CoreCmpPartialEqTokenAccountCategory.eq <;>
    simp [clean_sweep_plan.TokenAccountCategory.read_discriminant, WP.spec_ok]

private def actionAccountIndex (act : clean_sweep_plan.AccountAction) : Std.U32 :=
  match act with
  | .ShieldSupportedSplThenClose idx _ _ _ _ _ => idx
  | .UnwrapNativeWsolClose idx _ => idx
  | .CleanupAndClose idx _ _ _ _ _ _ => idx
  | .SkipWithTrappedRent idx _ _ _ => idx

@[step]
private theorem account_action_index_spec (act : clean_sweep_plan.AccountAction) :
    clean_sweep_plan.AccountAction.account_index act ⦃ idx => idx = actionAccountIndex act ⦄ := by
  cases act <;> simp [clean_sweep_plan.AccountAction.account_index, actionAccountIndex, WP.spec_ok]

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

private lemma ok_inj {α} {a b : α} (h : (ok a : Result α) = ok b) : a = b := by
  have hspec : (ok a : Result α) ⦃ x => x = a ⦄ := (WP.spec_ok a).mpr rfl
  rw [h] at hspec
  exact ((WP.spec_ok b).mp hspec).symm

private lemma result_bind_eq_ok {α β} {m : Result α} {f : α → Result β} {v : β}
    (h : (do let x ← m; f x) = ok v) :
    ∃ x, m = ok x ∧ f x = ok v := by
  induction m using Result.cases with
  | ret x =>
    change bind (ok x) f = ok v at h
    rw [bind_ok] at h
    exact ⟨x, rfl, h⟩
  | vis e k =>
    change bind (Result.vis e k) f = ok v at h
    rw [bind_vis] at h
    have hspec : (ok v : Result β) ⦃ _ => True ⦄ := (WP.spec_ok v).mpr trivial
    rw [← h] at hspec
    exact False.elim ((WP.spec_vis _ _).mp hspec)
  | div =>
    change bind Result.div f = ok v at h
    rw [bind_div] at h
    have hspec : (ok v : Result β) ⦃ _ => True ⦄ := (WP.spec_ok v).mpr trivial
    rw [← h] at hspec
    exact False.elim ((WP.spec_div).mp hspec)

private lemma wp_spec_of_eq_ok {α} {m : Result α} {P : α → Prop} {v : α}
    (hspec : m ⦃ P ⦄) (heq : m = ok v) : P v := by
  rw [heq] at hspec
  exact (WP.spec_ok v).mp hspec

private lemma branch_continue_eq_ok {T E : Type _} {r : core.result.Result T E} {v : T}
    (hcf : core.result.Result.Insts.CoreOpsTry.branch r =
      ok (core.ops.control_flow.ControlFlow.Continue v)) : r = .Ok v := by
  cases r with
  | Ok x =>
    have hcf' : (ok (core.ops.control_flow.ControlFlow.Continue x) :
        Result (core.ops.control_flow.ControlFlow (core.result.Result Never E) T)) =
        ok (core.ops.control_flow.ControlFlow.Continue v) := by
      simpa [core.result.Result.Insts.CoreOpsTry.branch] using hcf
    cases ok_inj hcf'; rfl
  | Err e =>
    have hcf' : (ok (core.ops.control_flow.ControlFlow.Break (core.result.Result.Err e)) :
        Result (core.ops.control_flow.ControlFlow (core.result.Result Never E) T)) =
        ok (core.ops.control_flow.ControlFlow.Continue v) := by
      simp [core.result.Result.Insts.CoreOpsTry.branch] at hcf
    cases ok_inj hcf'

private lemma u128_add_eq_ok {a b c : Std.U128}
    (hb : a.val + b.val ≤ Std.U128.max) (h : a + b = ok c) :
    c.val = a.val + b.val := by
  have hspec : a + b ⦃ z => z.val = a.val + b.val ⦄ := by step*
  exact wp_spec_of_eq_ok (P := fun z => z.val = a.val + b.val) hspec h

private lemma u128_add_val_of_eq_ok {a b c : Std.U128} (h : a + b = ok c) :
    c.val = a.val + b.val := by
  have htry : UScalar.tryMk .U128 (a.val + b.val) = ok c := h
  have hspec := UScalar.tryMk_eq .U128 (a.val + b.val)
  rw [htry] at hspec
  simpa [ok] using hspec.1

@[step]
private theorem option_ok_or_spec {T E : Type _} (o : Option T) (e : E) :
    core.option.Option.ok_or o e ⦃ r =>
      match o with
      | some v => r = .Ok v
      | none => r = .Err e ⦄ := by
  cases o <;> simp [core.option.Option.ok_or, WP.spec_ok]

@[step]
private theorem rent_dest_ne_spec (a b : clean_sweep_plan.ReclaimedRentDestination) :
    core.cmp.PartialEq.ne.trait_default
      clean_sweep_plan.ReclaimedRentDestination.Insts.CoreCmpPartialEqReclaimedRentDestination a b
      ⦃ r => r ↔ a ≠ b ⦄ := by
  cases a <;> cases b <;>
    unfold core.cmp.PartialEq.ne.trait_default core.cmp.PartialEq.ne.default
      clean_sweep_plan.ReclaimedRentDestination.Insts.CoreCmpPartialEqReclaimedRentDestination
      clean_sweep_plan.ReclaimedRentDestination.Insts.CoreCmpPartialEqReclaimedRentDestination.eq <;>
    simp [clean_sweep_plan.ReclaimedRentDestination.read_discriminant, WP.spec_ok]

@[step]
private theorem u64_saturating_add_spec (a b : Std.U64) :
    lift (core.num.U64.saturating_add a b) ⦃ z =>
      z.val = min (a.val + b.val) Std.U64.max ⦄ := by
  simp only [lift, WP.spec_ok, core.num.U64.saturating_add, UScalar.saturating_add]
  have hmax_eq : UScalar.max .U64 = Std.U64.max := by
    simp [Std.U64.max]
  have hle : min (UScalar.max .U64) (a.val + b.val) < 2 ^ 64 := by
    rw [hmax_eq, u64_max_val]; omega
  change (BitVec.ofNat 64 (min (UScalar.max .U64) (a.val + b.val))).toNat =
    min (a.val + b.val) Std.U64.max
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hle, hmax_eq]
  exact Nat.min_comm _ _

@[step]
private theorem u64_saturating_sub_spec (a b : Std.U64) :
    lift (core.num.U64.saturating_sub a b) ⦃ z => z.val = a.val - b.val ⦄ := by
  simp only [lift, WP.spec_ok, core.num.U64.saturating_sub, UScalar.saturating_sub]
  have ha : a.val < 2 ^ 64 := by
    have := a.hBounds; simpa [UScalarTy.numBits] using this
  have hle : max 0 (a.val - b.val) < 2 ^ 64 := by omega
  change (BitVec.ofNat 64 (max 0 (a.val - b.val))).toNat = a.val - b.val
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hle]
  omega

@[step]
theorem compute_deposit_fee_units_spec (amount : Std.U64) (deposit_fee_bps : Std.U16) :
    clean_sweep_plan.compute_deposit_fee_units amount deposit_fee_bps ⦃ fee =>
      fee.val = amount.val * (min deposit_fee_bps.val 10000) / 10000 ∧
      fee.val ≤ amount.val ⦄ := by
  unfold clean_sweep_plan.compute_deposit_fee_units
  have h_amt_le : amount.val ≤ 18446744073709551615 := by scalar_tac
  have h_u128_max : Std.U128.max = 340282366920938463463374607431768211455 := u128_max_val
  have hu128_amt : (UScalar.cast .U128 amount).val = amount.val := by scalar_tac
  have hu128_bps : (UScalar.cast .U128 deposit_fee_bps).val = deposit_fee_bps.val := by scalar_tac
  split
  · next hge =>
    have hge_nat : 10000 ≤ deposit_fee_bps.val := by scalar_tac
    have hmul_le : amount.val * 10000 ≤ Std.U128.max := by rw [h_u128_max]; omega
    step*
    have hdiv_eq : i2.val = amount.val := by
      rw [i2_post, i1_post, i_post, hu128_amt]
      omega
    have hcast_eq : (UScalar.cast .U64 i2).val = i2.val := by
      have hi2_le : i2.val ≤ UScalar.max .U64 := by
        rw [hdiv_eq]
        have h := amount.hBounds
        simp only [UScalar.max, UScalarTy.numBits] at h ⊢
        omega
      have hspec := UScalar.cast_inBounds_spec (src_ty := .U128) (tgt_ty := .U64) i2 hi2_le
      simp only [lift, WP.spec_ok] at hspec
      exact hspec
    have hmin : min deposit_fee_bps.val 10000 = 10000 := Nat.min_eq_right hge_nat
    rw [hcast_eq, hdiv_eq, hmin]
    exact ⟨by omega, Nat.le_refl _⟩
  · next hlt =>
    have hlt_nat : deposit_fee_bps.val < 10000 := by scalar_tac
    have hmul_le : amount.val * deposit_fee_bps.val ≤ Std.U128.max := by
      have : amount.val * deposit_fee_bps.val ≤ amount.val * 10000 :=
        Nat.mul_le_mul_left amount.val (Nat.le_of_lt hlt_nat)
      rw [h_u128_max]; omega
    step*
    have hdiv_val : i2.val = amount.val * deposit_fee_bps.val / 10000 := by
      rw [i2_post, i1_post, i_post, hu128_amt, hu128_bps]
    have hdiv_le : i2.val ≤ amount.val := by
      rw [hdiv_val]
      have : amount.val * deposit_fee_bps.val ≤ amount.val * 10000 :=
        Nat.mul_le_mul_left amount.val (Nat.le_of_lt hlt_nat)
      exact (Nat.div_le_iff_le_mul (by decide : 0 < 10000)).mpr (by omega)
    have hcast_eq : (UScalar.cast .U64 i2).val = i2.val := by
      have hi2_le : i2.val ≤ UScalar.max .U64 := by
        have h := amount.hBounds
        simp only [UScalar.max, UScalarTy.numBits] at h ⊢
        omega
      have hspec := UScalar.cast_inBounds_spec (src_ty := .U128) (tgt_ty := .U64) i2 hi2_le
      simp only [lift, WP.spec_ok] at hspec
      exact hspec
    have hmin : min deposit_fee_bps.val 10000 = deposit_fee_bps.val :=
      Nat.min_eq_left (Nat.le_of_lt hlt_nat)
    rw [hcast_eq, hdiv_val, hmin]
    exact ⟨rfl, by rw [← hdiv_val]; exact hdiv_le⟩

/-! ### Theorem 1: Frozen Non-Zero Scam ATA, External Close Authority, & WSOL Non-Burn Guardrails -/

set_option maxHeartbeats 1200000 in
/-- `verify_account_safety_guards` NEVER panics and returns `Ok ()` ONLY when:
    1. `action.account_index == acc.account_index`,
    2. Any frozen non-zero non-WSOL account is skipped (`FrozenNonZeroAccount` or `ExternalCloseAuthority`),
    3. Any account with an external close authority is skipped (`ExternalCloseAuthority`),
    4. Native WSOL is NEVER burned (`burn_amount == 0`). -/
theorem verify_account_safety_guards_enforces_frozen_external_wsol
    (acc : clean_sweep_plan.AccountSweepInput)
    (act : clean_sweep_plan.AccountAction) :
    clean_sweep_plan.verify_account_safety_guards acc act ⦃ r =>
      r = .Ok () →
        actionAccountIndex act = acc.account_index ∧
        (acc.is_frozen = true → 0 < acc.token_balance.val →
          acc.category ≠ clean_sweep_plan.TokenAccountCategory.WrappedSolNative →
          ∃ idx sr tr sb,
            act = clean_sweep_plan.AccountAction.SkipWithTrappedRent idx sr tr sb ∧
            (sr = clean_sweep_plan.SkipReason.FrozenNonZeroAccount ∨
             sr = clean_sweep_plan.SkipReason.ExternalCloseAuthority)) ∧
        (acc.has_external_close_authority = true →
          ∃ idx tr sb,
            act = clean_sweep_plan.AccountAction.SkipWithTrappedRent
              idx clean_sweep_plan.SkipReason.ExternalCloseAuthority tr sb) ∧
        (acc.category = clean_sweep_plan.TokenAccountCategory.WrappedSolNative →
          ∀ idx htf hcf ap ec burn rec,
            act = clean_sweep_plan.AccountAction.CleanupAndClose idx htf hcf ap ec burn rec →
            burn = 0#u64) ⦄ := by
  unfold clean_sweep_plan.verify_account_safety_guards
  step*
  intro _
  refine ⟨by scalar_tac, ?_, ?_, ?_⟩
  · intro _ _; exact ⟨_, _, _, _, rfl, Or.inr rfl⟩
  · intro _; exact ⟨_, _, _, rfl⟩
  · intro _ _ _ _ _ _ _ _ hact; cases hact

/-! ### Theorem 2: Token-2022 Transfer-Fee Harvest & Confidential Balance Proof Guardrails -/

set_option maxHeartbeats 1200000 in
/-- `verify_token2022_cleanup_flags` NEVER panics and returns `Ok ()` on any Token-2022 account
    ONLY when:
    1. Non-zero withheld transfer fees are harvested (`harvest_transfer_fee = true`),
    2. Non-zero confidential withheld fees are harvested (`harvest_confidential_fee = true`),
    3. Non-zero confidential pending balances are applied (`apply_confidential_pending = true`),
    4. Any non-empty confidential balance is emptied with a verified proof
       (`empty_confidential_account = true ∧ acc.confidential_proof_ready = true`). -/
theorem verify_token2022_cleanup_flags_enforces_harvest_and_confidential_proof
    (acc : clean_sweep_plan.AccountSweepInput)
    (harvest_transfer_fee harvest_confidential_fee
      apply_confidential_pending empty_confidential_account : Bool) :
    clean_sweep_plan.verify_token2022_cleanup_flags
      acc harvest_transfer_fee harvest_confidential_fee
      apply_confidential_pending empty_confidential_account ⦃ r =>
      r = .Ok () →
      acc.program = clean_sweep_plan.TokenProgramKind.Token2022 →
        (0 < acc.withheld_transfer_fee.val → harvest_transfer_fee = true) ∧
        (acc.confidential_withheld_fee_nonzero = true → harvest_confidential_fee = true) ∧
        (acc.confidential_pending_nonzero = true → apply_confidential_pending = true) ∧
        ((acc.confidential_pending_nonzero = true ∨ acc.confidential_available_nonzero = true) →
          empty_confidential_account = true ∧ acc.confidential_proof_ready = true) ⦄ := by
  unfold clean_sweep_plan.verify_token2022_cleanup_flags
  step*

/-! ### Theorem 3: Pre-Classification Safely Skips Frozen Non-Zero Scam ATAs Without Aborting -/

/-- Any frozen non-zero spam/dust ATA (not an unsupported Token-2022 Privacy Cash SPL) is
    ALWAYS classified as `Ok (Skip FrozenNonZeroAccount)` or `Ok (Skip ExternalCloseAuthority)`
    — never returns `Err`, never schedules `Burn` or `CloseAccount`! -/
theorem preclassify_frozen_nonzero_scam_ata_always_skipped
    (acc : clean_sweep_plan.AccountSweepInput)
    (hcat : acc.category = clean_sweep_plan.TokenAccountCategory.SpamOrDustToken)
    (hfr : acc.is_frozen = true)
    (hpos : 0 < acc.token_balance.val) :
    clean_sweep_plan.preclassify_account acc ⦃ r =>
      r = .Ok (.Skip clean_sweep_plan.SkipReason.FrozenNonZeroAccount) ∨
      r = .Ok (.Skip clean_sweep_plan.SkipReason.ExternalCloseAuthority) ⦄ := by
  unfold clean_sweep_plan.preclassify_account
  step*

/-! ### Theorem 4: Total Safety & Exact `0 SOL` / Flash-Sponsor / Sub-Dust Conservation Invariants -/

/-- Exact saturating deposit amount if attempting a final SOL Privacy Cash deposit from `abandoned`. -/
def depositIfAttemptedNat (ctx : clean_sweep_plan.SweepContext) (abandoned : Std.U64) : ℕ :=
  abandoned.val - min (ctx.per_tx_fee_lamports.val + ctx.nullifier_rent_lamports.val) Std.U64.max

/-- Complete mathematical invariant specification for `SolDisposition`, including exact lamport
    conservation, exact self-funded SPL nullifier rent accounting, sub-dust optimality guard,
    and zero-rent / zero-SPL preconditions on `FlashSponsoredZeroSolSplOnly` and `AlreadyExactZero`. -/
def SolDispositionValid
    (ctx : clean_sweep_plan.SweepContext)
    (plan : clean_sweep_plan.CleanSweepPlan)
    (eff_dust_floor self_spl_count : Std.U64)
    (flash_spl_count : Std.U32) : Prop :=
  match plan.sol_disposition with
  | .SweepExactZeroToPrivacyCash dep dep_fee nul_rent tx_fees spl_rents =>
      plan.expected_post_sweep_sol_lamports = 0#u64 ∧
      dep_fee.val < dep.val ∧
      dep.val ≤ ctx.max_sol_deposit_lamports.val ∧
      spl_rents.val = self_spl_count.val * ctx.nullifier_rent_lamports.val ∧
      ctx.wallet_sol_lamports.val + plan.reclaimed_rent_to_self_lamports.val =
        dep.val + nul_rent.val + tx_fees.val + spl_rents.val
  | .FlashSponsoredZeroSolSplOnly cnt adv rec_rent tx_fee surplus =>
      ctx.wallet_sol_lamports = 0#u64 ∧
      plan.expected_post_sweep_sol_lamports = 0#u64 ∧
      plan.reclaimed_rent_to_self_lamports = 0#u64 ∧
      self_spl_count = 0#u64 ∧
      cnt = flash_spl_count ∧
      0 < cnt.val ∧
      rec_rent = plan.reclaimed_rent_to_sponsor_lamports ∧
      rec_rent.val = adv.val + tx_fee.val + surplus.val
  | .AbandonSubDustInPlace aban eff_floor tx_fees spl_rents =>
      plan.expected_post_sweep_sol_lamports = aban ∧
      eff_floor = eff_dust_floor ∧
      spl_rents.val = self_spl_count.val * ctx.nullifier_rent_lamports.val ∧
      ctx.wallet_sol_lamports.val + plan.reclaimed_rent_to_self_lamports.val =
        aban.val + tx_fees.val + spl_rents.val ∧
      (aban.val ≤ eff_dust_floor.val ∨
        depositIfAttemptedNat ctx aban ≤
          depositIfAttemptedNat ctx aban * ctx.deposit_fee_bps.val / 10000)
  | .AlreadyExactZero =>
      ctx.wallet_sol_lamports = 0#u64 ∧
      plan.expected_post_sweep_sol_lamports = 0#u64 ∧
      plan.reclaimed_rent_to_self_lamports = 0#u64 ∧
      self_spl_count = 0#u64 ∧
      flash_spl_count = 0#u32

set_option maxHeartbeats 1600000 in
/-- TOTAL-CORRECTNESS theorem for `verify_sol_disposition_invariants`:
    For ALL arbitrary `ctx`, `plan`, `eff_dust_floor`, `self_spl_count`, and `flash_spl_count`
    (including overflowing `self_spl_count * nullifier_rent_lamports` and `deposit_fee_bps ≥ 10000`),
    `verify_sol_disposition_invariants` NEVER panics or overflows, and whenever it returns `Ok ()`,
    `ctx.deposit_fee_bps < 10000` and full `SolDispositionValid` holds in unbounded `ℕ`. -/
theorem verify_sol_disposition_invariants_soundness
    (ctx : clean_sweep_plan.SweepContext)
    (plan : clean_sweep_plan.CleanSweepPlan)
    (eff_dust_floor self_spl_count : Std.U64)
    (flash_spl_count : Std.U32) :
    clean_sweep_plan.verify_sol_disposition_invariants
      ctx plan eff_dust_floor self_spl_count flash_spl_count ⦃ r =>
      r = .Ok () →
        ctx.deposit_fee_bps.val < 10000 ∧
        SolDispositionValid ctx plan eff_dust_floor self_spl_count flash_spl_count ⦄ := by
  unfold clean_sweep_plan.verify_sol_disposition_invariants SolDispositionValid
  cases hdisp : plan.sol_disposition with
  | SweepExactZeroToPrivacyCash dep dep_fee nul_rent tx_fees spl_rents =>
    step*
    intro _
    have hmul : val.val = self_spl_count.val * ctx.nullifier_rent_lamports.val := by
      cases ho : o with
      | none =>
        rw [ho] at r_post; dsimp only at r_post
        rw [r_post] at cf_post; dsimp only at cf_post
        cases ‹cf = core.ops.control_flow.ControlFlow.Continue val›; cases cf_post
      | some z =>
        rw [ho] at o_post r_post; dsimp only at o_post r_post
        rw [r_post] at cf_post; dsimp only at cf_post
        have hzv : val = z := by
          cases ‹cf = core.ops.control_flow.ControlFlow.Continue val›.symm.trans cf_post; rfl
        rw [hzv, o_post.2.1]
    have hspl_eq : spl_rents.val = val.val := by scalar_tac
    have hi_v : i.val = ctx.wallet_sol_lamports.val := by rw [i_post]; scalar_tac
    have hi1_v : i1.val = plan.reclaimed_rent_to_self_lamports.val := by rw [i1_post]; scalar_tac
    have hi2_v : i2.val = dep.val := by rw [i2_post]; scalar_tac
    have hi3_v : i3.val = nul_rent.val := by rw [i3_post]; scalar_tac
    have hi5_v : i5.val = tx_fees.val := by rw [i5_post]; scalar_tac
    have hi7_v : i7.val = spl_rents.val := by rw [i7_post]; scalar_tac
    have htot_eq : total_in.val = total_out.val := by scalar_tac
    refine ⟨by scalar_tac, by scalar_tac, by scalar_tac, by scalar_tac, by rw [hspl_eq, hmul], ?_⟩
    omega
  | FlashSponsoredZeroSolSplOnly cnt adv rec_rent tx_fee surplus =>
    step*
  | AbandonSubDustInPlace aban eff_floor tx_fees spl_rents =>
    step*
    all_goals
      intro _
      have hbps_lt : ctx.deposit_fee_bps.val < 10000 := by scalar_tac
      have hmul : val.val = self_spl_count.val * ctx.nullifier_rent_lamports.val := by
        cases ho : o with
        | none =>
          rw [ho] at r_post; dsimp only at r_post
          rw [r_post] at cf_post; dsimp only at cf_post
          cases ‹cf = core.ops.control_flow.ControlFlow.Continue val›; cases cf_post
        | some z =>
          rw [ho] at o_post r_post; dsimp only at o_post r_post
          rw [r_post] at cf_post; dsimp only at cf_post
          have hzv : val = z := by
            cases ‹cf = core.ops.control_flow.ControlFlow.Continue val›.symm.trans cf_post; rfl
          rw [hzv, o_post.2.1]
      have hspl_eq : spl_rents.val = val.val := by scalar_tac
      have hi_v : i.val = ctx.wallet_sol_lamports.val := by rw [i_post]; scalar_tac
      have hi1_v : i1.val = plan.reclaimed_rent_to_self_lamports.val := by rw [i1_post]; scalar_tac
      have hi2_v : i2.val = aban.val := by rw [i2_post]; scalar_tac
      have hi3_v : i3.val = tx_fees.val := by rw [i3_post]; scalar_tac
      have hi5_v : i5.val = spl_rents.val := by rw [i5_post]; scalar_tac
      have htot_eq : total_in.val = total_out.val := by scalar_tac
      refine ⟨hbps_lt, by scalar_tac, by scalar_tac, by rw [hspl_eq, hmul], by omega, ?_⟩
      first
      | (left; scalar_tac)
      | (right
         have hdep_eq : deposit_if_attempted.val = depositIfAttemptedNat ctx aban := by
           unfold depositIfAttemptedNat
           rw [deposit_if_attempted_post, overhead_post]
         have hmin : min ctx.deposit_fee_bps.val 10000 = ctx.deposit_fee_bps.val :=
           Nat.min_eq_left (Nat.le_of_lt hbps_lt)
         have hfee_eq : fee_if_attempted.val =
             depositIfAttemptedNat ctx aban * ctx.deposit_fee_bps.val / 10000 := by
           rw [fee_if_attempted_post, hdep_eq, hmin]
         have hle : deposit_if_attempted.val ≤ fee_if_attempted.val := by scalar_tac
         rw [hdep_eq, hfee_eq] at hle
         exact hle)
  | AlreadyExactZero =>
    step*

/-! ### Theorem 5: Unbounded Full Soundness of `verify_clean_sweep_invariants` (Loop Induction) -/

/-- Exact mathematical sum of `rent_lamports` over the suffix `accounts[start..]`. -/
def sliceRentSumFrom (l : List clean_sweep_plan.AccountSweepInput) (start : ℕ) : ℕ :=
  ((l.drop start).map (fun a => a.rent_lamports.val)).sum

private lemma sliceRentSumFrom_zero (l : List clean_sweep_plan.AccountSweepInput) :
    sliceRentSumFrom l 0 = (l.map (fun a => a.rent_lamports.val)).sum := by
  simp [sliceRentSumFrom]

private lemma sliceRentSumFrom_ge_len (l : List clean_sweep_plan.AccountSweepInput)
    (start : ℕ) (hge : l.length ≤ start) :
    sliceRentSumFrom l start = 0 := by
  simp [sliceRentSumFrom, List.drop_eq_nil_of_le hge]

private lemma sliceRentSumFrom_step (l : List clean_sweep_plan.AccountSweepInput)
    (i : ℕ) (hi : i < l.length) :
    sliceRentSumFrom l i = l[i].rent_lamports.val + sliceRentSumFrom l (i + 1) := by
  unfold sliceRentSumFrom
  rw [List.drop_eq_getElem_cons hi, List.map_cons, List.sum_cons]

/-- Per-account safety & Token-2022 cleanup invariants enforced on every `(acc, act)` pair. -/
def AccountActionVerified
    (acc : clean_sweep_plan.AccountSweepInput)
    (act : clean_sweep_plan.AccountAction) : Prop :=
  clean_sweep_plan.verify_account_safety_guards acc act = ok (.Ok ()) ∧
  (∀ idx htf hcf ap ec burn rec,
    act = clean_sweep_plan.AccountAction.CleanupAndClose idx htf hcf ap ec burn rec →
    clean_sweep_plan.verify_token2022_cleanup_flags acc htf hcf ap ec = ok (.Ok ()))

private theorem verify_single_account_action_soundness
    (acc : clean_sweep_plan.AccountSweepInput)
    (act : clean_sweep_plan.AccountAction)
    (totals totals1 : clean_sweep_plan.VerifyAccountTotals)
    (hok : clean_sweep_plan.verify_single_account_action acc act totals = ok (.Ok (), totals1)) :
    AccountActionVerified acc act ∧
    totals1.sum_input_rent.val = totals.sum_input_rent.val + acc.rent_lamports.val := by
  unfold clean_sweep_plan.verify_single_account_action at hok
  rcases result_bind_eq_ok hok with ⟨r, hr, hok⟩
  rcases result_bind_eq_ok hok with ⟨cf, hcf, hok⟩
  cases cf with
  | Break residual =>
    rcases result_bind_eq_ok hok with ⟨r1, hr1, hok⟩
    have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := Unit) residual) hr1
    rcases hres with ⟨e, _, he⟩
    have hp := ok_inj hok
    have hunit : r1 = .Ok () := by cases hp; rfl
    rw [he] at hunit; cases hunit
  | Continue _ =>
    have hguard : clean_sweep_plan.verify_account_safety_guards acc act = ok (.Ok ()) := by
      rw [branch_continue_eq_ok hcf] at hr; exact hr
    rcases result_bind_eq_ok hok with ⟨i_rent, hi_rent, hok⟩
    rcases result_bind_eq_ok hok with ⟨i1, hi1, hok⟩
    have hi_rent_val : i_rent.val = acc.rent_lamports.val := by
      rw [← ok_inj hi_rent]; scalar_tac
    have hi1_val : i1.val = totals.sum_input_rent.val + acc.rent_lamports.val := by
      rw [u128_add_val_of_eq_ok hi1, hi_rent_val]
    cases act with
    | ShieldSupportedSplThenClose idx tok fee rec rdest via_flash =>
      rcases result_bind_eq_ok hok with ⟨b, _, hok⟩
      cases b with
      | true => have hp := ok_inj hok; cases hp
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte] at hok
        rcases result_bind_eq_ok hok with ⟨b1, _, hok⟩
        cases b1 with
        | true => have hp := ok_inj hok; cases hp
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte] at hok
          by_cases h1 : tok != acc.token_balance
          · simp [h1] at hok
          · simp only [h1] at hok
            by_cases h2 : tok ≤ fee
            · simp [h2] at hok
            · simp only [h2, ↓reduceIte] at hok
              by_cases h3 : rec != acc.rent_lamports
              · simp [h3] at hok
              · simp only [h3] at hok
                cases via_flash with
                | true =>
                  simp only [↓reduceIte] at hok
                  rcases result_bind_eq_ok hok with ⟨b2, _, hok⟩
                  cases b2 with
                  | true => have hp := ok_inj hok; cases hp
                  | false =>
                    simp only [Bool.false_eq_true, ↓reduceIte] at hok
                    rcases result_bind_eq_ok hok with ⟨_, _, hok⟩
                    rcases result_bind_eq_ok hok with ⟨_, _, hok⟩
                    rcases result_bind_eq_ok hok with ⟨_, _, hok⟩
                    rcases result_bind_eq_ok hok with ⟨_, _, hok⟩
                    rcases result_bind_eq_ok hok with ⟨cf1, _, hok⟩
                    cases cf1 with
                    | Break residual =>
                      rcases result_bind_eq_ok hok with ⟨r2, hr2, hok⟩
                      have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := Unit) residual) hr2
                      rcases hres with ⟨e, _, he⟩
                      have hp := ok_inj hok; have hunit : r2 = .Ok () := by cases hp; rfl
                      rw [he] at hunit; cases hunit
                    | Continue val =>
                      have hp := ok_inj hok
                      have ht1 : totals1.sum_input_rent = i1 := by cases hp; rfl
                      exact ⟨⟨hguard, fun _ _ _ _ _ _ _ h => by cases h⟩, by rw [ht1, hi1_val]⟩
                | false =>
                  simp only [Bool.false_eq_true, ↓reduceIte] at hok
                  rcases result_bind_eq_ok hok with ⟨b2, _, hok⟩
                  cases b2 with
                  | true => have hp := ok_inj hok; cases hp
                  | false =>
                    simp only [Bool.false_eq_true, ↓reduceIte] at hok
                    rcases result_bind_eq_ok hok with ⟨_, _, hok⟩
                    rcases result_bind_eq_ok hok with ⟨_, _, hok⟩
                    rcases result_bind_eq_ok hok with ⟨_, _, hok⟩
                    have hp := ok_inj hok
                    have ht1 : totals1.sum_input_rent = i1 := by cases hp; rfl
                    exact ⟨⟨hguard, fun _ _ _ _ _ _ _ h => by cases h⟩, by rw [ht1, hi1_val]⟩
    | UnwrapNativeWsolClose idx rec =>
      rcases result_bind_eq_ok hok with ⟨b, _, hok⟩
      cases b with
      | true => have hp := ok_inj hok; cases hp
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte] at hok
        by_cases h1 : rec != acc.rent_lamports
        · simp [h1] at hok
        · simp only [h1] at hok
          rcases result_bind_eq_ok hok with ⟨_, _, hok⟩
          rcases result_bind_eq_ok hok with ⟨_, _, hok⟩
          have hp := ok_inj hok
          have ht1 : totals1.sum_input_rent = i1 := by cases hp; rfl
          exact ⟨⟨hguard, fun _ _ _ _ _ _ _ h => by cases h⟩, by rw [ht1, hi1_val]⟩
    | CleanupAndClose idx htf hcf ap ec burn rec =>
      by_cases h1 : rec != acc.rent_lamports
      · simp [h1] at hok
      · simp only [h1] at hok
        by_cases h2 : burn != acc.token_balance
        · simp [h2] at hok
        · simp only [h2] at hok
          rcases result_bind_eq_ok hok with ⟨r1, hr1, hok⟩
          rcases result_bind_eq_ok hok with ⟨cf1, hcf1, hok⟩
          cases cf1 with
          | Break residual =>
            rcases result_bind_eq_ok hok with ⟨r2, hr2, hok⟩
            have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := Unit) residual) hr2
            rcases hres with ⟨e, _, he⟩
            have hp := ok_inj hok; have hunit : r2 = .Ok () := by cases hp; rfl
            rw [he] at hunit; cases hunit
          | Continue _ =>
            have ht22 : clean_sweep_plan.verify_token2022_cleanup_flags acc htf hcf ap ec = ok (.Ok ()) := by
              rw [branch_continue_eq_ok hcf1] at hr1; exact hr1
            rcases result_bind_eq_ok hok with ⟨_, _, hok⟩
            rcases result_bind_eq_ok hok with ⟨_, _, hok⟩
            have hp := ok_inj hok
            have ht1 : totals1.sum_input_rent = i1 := by cases hp; rfl
            refine ⟨⟨hguard, ?_⟩, by rw [ht1, hi1_val]⟩
            intro idx' htf' hcf' ap' ec' burn' rec' heq
            cases heq; exact ht22
    | SkipWithTrappedRent idx sr tr sb =>
      by_cases h1 : tr != acc.rent_lamports
      · simp [h1] at hok
      · simp only [h1] at hok
        by_cases h2 : sb != acc.token_balance
        · simp [h2] at hok
        · simp only [h2] at hok
          rcases result_bind_eq_ok hok with ⟨_, _, hok⟩
          rcases result_bind_eq_ok hok with ⟨_, _, hok⟩
          rcases result_bind_eq_ok hok with ⟨_, _, hok⟩
          have hp := ok_inj hok
          have ht1 : totals1.sum_input_rent = i1 := by cases hp; rfl
          exact ⟨⟨hguard, fun _ _ _ _ _ _ _ h => by cases h⟩, by rw [ht1, hi1_val]⟩

private lemma loop_eq_ok {α β} {body : α → Result (ControlFlow α β)} {x : α} {v : β}
    (h : loop body x = ok v) :
    (∃ y, body x = ok (cont y) ∧ loop body y = ok v) ∨ body x = ok (done v) := by
  rw [Aeneas.Std.loop] at h
  rcases result_bind_eq_ok h with ⟨cf, hcf, hrest⟩
  cases cf with
  | cont y => exact Or.inl ⟨y, hcf, hrest⟩
  | done z =>
    have hz : z = v := ok_inj hrest
    exact Or.inr (hz ▸ hcf)

set_option maxHeartbeats 800000 in
private theorem verify_clean_sweep_invariants_loop_soundness
    (ctx : clean_sweep_plan.SweepContext)
    (accounts : Slice clean_sweep_plan.AccountSweepInput)
    (plan : clean_sweep_plan.CleanSweepPlan)
    (hlen : plan.account_actions.val.length = accounts.val.length) :
    ∀ (n : ℕ) (totals : clean_sweep_plan.VerifyAccountTotals) (idx : Std.Usize),
      idx.val ≤ accounts.val.length →
      accounts.val.length - idx.val = n →
      clean_sweep_plan.verify_clean_sweep_invariants_loop
        ctx.wallet_sol_lamports ctx.per_tx_fee_lamports
        ctx.deposit_fee_bps ctx.max_allowed_deposit_fee_bps
        ctx.max_sol_deposit_lamports ctx.dust_floor_lamports
        ctx.nullifier_rent_lamports
        ctx.allow_flash_sponsor_for_zero_sol_spl
        ctx.flash_sponsor_tx_fee_lamports accounts plan.account_actions
        plan.warnings plan.reclaimed_rent_to_self_lamports
        plan.reclaimed_rent_to_sponsor_lamports
        plan.trapped_rent_lamports plan.sol_disposition
        plan.expected_post_sweep_sol_lamports
        plan.external_rent_topup_lamports
        plan.dust_sent_to_other_user_wallet_lamports
        plan.retire_wallet_permanently totals idx = ok (.Ok ()) →
      plan.reclaimed_rent_to_self_lamports.val +
          plan.reclaimed_rent_to_sponsor_lamports.val +
          plan.trapped_rent_lamports.val =
        totals.sum_input_rent.val + sliceRentSumFrom accounts.val idx.val ∧
      (∃ eff_floor self_cnt flash_cnt,
        clean_sweep_plan.effective_sol_dust_floor ctx = ok (.Ok eff_floor) ∧
        SolDispositionValid ctx plan eff_floor self_cnt flash_cnt) ∧
      (∀ (k : ℕ) (hk : k < accounts.val.length),
        idx.val ≤ k →
        AccountActionVerified accounts.val[k] (plan.account_actions.val[k]'(by omega))) := by
  intro n
  induction n with
  | zero =>
    intro totals idx hle hdiff hok
    unfold clean_sweep_plan.verify_clean_sweep_invariants_loop at hok
    have hnotlt : ¬ (idx < Slice.len accounts) := by
      have : accounts.val.length ≤ idx.val := by omega
      scalar_tac
    rcases loop_eq_ok hok with ⟨y, hbody, _⟩ | hbody
    · -- Impossible: when `¬ idx < accounts.len`, body only ever returns `done _`.
      unfold clean_sweep_plan.verify_clean_sweep_invariants_loop.body at hbody
      simp only [hnotlt, ↓reduceIte] at hbody
      rcases result_bind_eq_ok hbody with ⟨i16, _, hbody⟩
      by_cases h0 : totals.sum_self_rent != i16
      · simp only [h0, ↓reduceIte] at hbody; cases ok_inj hbody
      · simp only [h0, Bool.false_eq_true, ↓reduceIte] at hbody
        rcases result_bind_eq_ok hbody with ⟨i17, _, hbody⟩
        by_cases h1 : totals.sum_sponsor_rent != i17
        · simp only [h1, ↓reduceIte] at hbody; cases ok_inj hbody
        · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hbody
          rcases result_bind_eq_ok hbody with ⟨i18, _, hbody⟩
          by_cases h2 : totals.sum_trapped_rent != i18
          · simp only [h2, ↓reduceIte] at hbody; cases ok_inj hbody
          · simp only [h2, Bool.false_eq_true, ↓reduceIte] at hbody
            rcases result_bind_eq_ok hbody with ⟨_, _, hbody⟩
            rcases result_bind_eq_ok hbody with ⟨i20, _, hbody⟩
            by_cases h3 : i20 != totals.sum_input_rent
            · simp only [h3, ↓reduceIte] at hbody; cases ok_inj hbody
            · simp only [h3, Bool.false_eq_true, ↓reduceIte] at hbody
              by_cases h4 : alloc.vec.Vec.len plan.warnings != totals.skipped_count
              · simp only [h4, ↓reduceIte] at hbody; cases ok_inj hbody
              · simp only [h4, Bool.false_eq_true, ↓reduceIte] at hbody
                rcases result_bind_eq_ok hbody with ⟨_, _, hbody⟩
                rcases result_bind_eq_ok hbody with ⟨cf, _, hbody⟩
                cases cf with
                | Break _ =>
                  rcases result_bind_eq_ok hbody with ⟨_, _, hbody⟩; cases ok_inj hbody
                | Continue _ =>
                  rcases result_bind_eq_ok hbody with ⟨_, _, hbody⟩
                  rcases result_bind_eq_ok hbody with ⟨cf1, _, hbody⟩
                  cases cf1 with
                  | Break _ =>
                    rcases result_bind_eq_ok hbody with ⟨_, _, hbody⟩; cases ok_inj hbody
                  | Continue _ => cases ok_inj hbody
    · unfold clean_sweep_plan.verify_clean_sweep_invariants_loop.body at hbody
      simp only [hnotlt, ↓reduceIte] at hbody
      rcases result_bind_eq_ok hbody with ⟨i16, hi16, hbody⟩
      by_cases h0 : totals.sum_self_rent != i16
      · simp only [h0, ↓reduceIte] at hbody; cases ok_inj hbody
      · simp only [h0, Bool.false_eq_true, ↓reduceIte] at hbody
        rcases result_bind_eq_ok hbody with ⟨i17, hi17, hbody⟩
        by_cases h1 : totals.sum_sponsor_rent != i17
        · simp only [h1, ↓reduceIte] at hbody; cases ok_inj hbody
        · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hbody
          rcases result_bind_eq_ok hbody with ⟨i18, hi18, hbody⟩
          by_cases h2 : totals.sum_trapped_rent != i18
          · simp only [h2, ↓reduceIte] at hbody; cases ok_inj hbody
          · simp only [h2, Bool.false_eq_true, ↓reduceIte] at hbody
            rcases result_bind_eq_ok hbody with ⟨i19, hi19, hbody⟩
            rcases result_bind_eq_ok hbody with ⟨i20, hi20, hbody⟩
            by_cases h3 : i20 != totals.sum_input_rent
            · simp only [h3, ↓reduceIte] at hbody; cases ok_inj hbody
            · simp only [h3, Bool.false_eq_true, ↓reduceIte] at hbody
              by_cases h4 : alloc.vec.Vec.len plan.warnings != totals.skipped_count
              · simp only [h4, ↓reduceIte] at hbody; cases ok_inj hbody
              · simp only [h4, Bool.false_eq_true, ↓reduceIte] at hbody
                rcases result_bind_eq_ok hbody with ⟨r, hr, hbody⟩
                rcases result_bind_eq_ok hbody with ⟨cf, hcf, hbody⟩
                cases cf with
                | Break residual =>
                  rcases result_bind_eq_ok hbody with ⟨r1, hr1, hbody⟩
                  have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := Unit) residual) hr1
                  rcases hres with ⟨e, _, he⟩
                  have hd : r1 = .Ok () := by cases ok_inj hbody; rfl
                  rw [he] at hd; cases hd
                | Continue eff_floor =>
                  rcases result_bind_eq_ok hbody with ⟨r1, hr1, hbody⟩
                  rcases result_bind_eq_ok hbody with ⟨cf1, hcf1, hbody⟩
                  cases cf1 with
                  | Break residual =>
                    rcases result_bind_eq_ok hbody with ⟨r2, hr2, hbody⟩
                    have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := Unit) residual) hr2
                    rcases hres with ⟨e, _, he⟩
                    have hd : r2 = .Ok () := by cases ok_inj hbody; rfl
                    rw [he] at hd; cases hd
                  | Continue _ =>
                    have heff : clean_sweep_plan.effective_sol_dust_floor ctx = ok (.Ok eff_floor) := by
                      rw [branch_continue_eq_ok hcf] at hr; exact hr
                    have hr1_ok : r1 = .Ok () := branch_continue_eq_ok hcf1
                    have hdisp := (wp_spec_of_eq_ok
                      (verify_sol_disposition_invariants_soundness ctx plan eff_floor
                        totals.self_spl_count totals.flash_spl_count)
                      hr1 hr1_ok).2
                    have h_i16 : i16.val = plan.reclaimed_rent_to_self_lamports.val := by
                      rw [← ok_inj hi16]; scalar_tac
                    have h_i17 : i17.val = plan.reclaimed_rent_to_sponsor_lamports.val := by
                      rw [← ok_inj hi17]; scalar_tac
                    have h_i18 : i18.val = plan.trapped_rent_lamports.val := by
                      rw [← ok_inj hi18]; scalar_tac
                    have h_self : totals.sum_self_rent.val = i16.val := by scalar_tac
                    have h_spon : totals.sum_sponsor_rent.val = i17.val := by scalar_tac
                    have h_trap : totals.sum_trapped_rent.val = i18.val := by scalar_tac
                    have h_i19 : i19.val = totals.sum_self_rent.val + totals.sum_sponsor_rent.val :=
                      u128_add_val_of_eq_ok hi19
                    have h_i20 : i20.val = i19.val + totals.sum_trapped_rent.val :=
                      u128_add_val_of_eq_ok hi20
                    have h_in : i20.val = totals.sum_input_rent.val := by scalar_tac
                    have h_rem0 : sliceRentSumFrom accounts.val idx.val = 0 :=
                      sliceRentSumFrom_ge_len accounts.val idx.val (by omega)
                    refine ⟨by omega, ⟨eff_floor, totals.self_spl_count, totals.flash_spl_count, heff, hdisp⟩, ?_⟩
                    intro k hk hge; omega
  | succ m ih =>
    intro totals idx hle hdiff hok
    unfold clean_sweep_plan.verify_clean_sweep_invariants_loop at hok
    have hidx_lt : idx.val < accounts.val.length := by omega
    have hlt : idx < Slice.len accounts := by scalar_tac
    rcases loop_eq_ok hok with ⟨⟨totals_next, idx_next⟩, hbody, hrest⟩ | hbody
    · unfold clean_sweep_plan.verify_clean_sweep_invariants_loop.body at hbody
      simp only [hlt, ↓reduceIte] at hbody
      rcases result_bind_eq_ok hbody with ⟨asi, hasi, hbody⟩
      rcases result_bind_eq_ok hbody with ⟨aa, haa, hbody⟩
      rcases result_bind_eq_ok hbody with ⟨p, hp, hbody⟩
      rcases p with ⟨r, totals1⟩
      rcases result_bind_eq_ok hbody with ⟨cf, hcf, hbody⟩
      cases cf with
      | Break _ =>
        rcases result_bind_eq_ok hbody with ⟨_, _, hbody⟩; cases ok_inj hbody
      | Continue _ =>
        rcases result_bind_eq_ok hbody with ⟨idx1, hidx1, hbody⟩
        have hpair := ok_inj hbody
        have htot_eq : totals1 = totals_next := by cases hpair; rfl
        have hidx_eq : idx1 = idx_next := by cases hpair; rfl
        subst htot_eq; subst hidx_eq
        have hasi_eq : asi = accounts.val[idx.val] := by
          have hspec : Slice.index_usize accounts idx ⦃ x => x = accounts.val[idx.val] ⦄ := by step*
          exact wp_spec_of_eq_ok (P := fun x => x = accounts.val[idx.val]) hspec hasi
        have haa_eq : aa = plan.account_actions.val[idx.val]'(by omega) := by
          have hidx_lt_v : idx.val < plan.account_actions.val.length := by omega
          have hspec :
              alloc.vec.Vec.index (core.slice.index.SliceIndexUsizeSlice clean_sweep_plan.AccountAction)
                plan.account_actions idx ⦃ x => x = plan.account_actions.val[idx.val] ⦄ := by
            step*
          exact wp_spec_of_eq_ok (P := fun x => x = plan.account_actions.val[idx.val]) hspec haa
        have hr_ok : r = .Ok () := branch_continue_eq_ok hcf
        rw [hr_ok] at hp
        have ⟨hacc_ver, hsum_step⟩ := verify_single_account_action_soundness asi aa totals totals1 hp
        have hidx1_val : idx1.val = idx.val + 1 := by
          have htry : UScalar.tryMk .Usize (idx.val + 1) = ok idx1 := hidx1
          have hspec := UScalar.tryMk_eq .Usize (idx.val + 1)
          rw [htry] at hspec
          simpa [ok] using hspec.1
        have ⟨hrent_rest, hdisp, hall_rest⟩ := ih totals1 idx1 (by omega) (by omega) hrest
        have hstep_sum := sliceRentSumFrom_step accounts.val idx.val hidx_lt
        refine ⟨?_, hdisp, ?_⟩
        · rw [hrent_rest, hsum_step, hasi_eq, hidx1_val, hstep_sum]; omega
        · intro k hk hge
          by_cases hkeq : k = idx.val
          · subst hkeq; subst hasi_eq; subst haa_eq; exact hacc_ver
          · exact hall_rest k hk (by omega)
    · -- Impossible: when `idx < accounts.len`, body only returns `cont _` or `done (Err _)`.
      unfold clean_sweep_plan.verify_clean_sweep_invariants_loop.body at hbody
      simp only [hlt, ↓reduceIte] at hbody
      rcases result_bind_eq_ok hbody with ⟨_, _, hbody⟩
      rcases result_bind_eq_ok hbody with ⟨_, _, hbody⟩
      rcases result_bind_eq_ok hbody with ⟨p, _, hbody⟩
      rcases p with ⟨_, _⟩
      rcases result_bind_eq_ok hbody with ⟨cf, _, hbody⟩
      cases cf with
      | Continue _ =>
        rcases result_bind_eq_ok hbody with ⟨_, _, hbody⟩; cases ok_inj hbody
      | Break residual =>
        rcases result_bind_eq_ok hbody with ⟨r1, hr1, hbody⟩
        have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := Unit) residual) hr1
        rcases hres with ⟨e, _, he⟩
        have hd : r1 = .Ok () := by cases ok_inj hbody; rfl
        rw [he] at hd; cases hd

/-- Full unbounded mathematical soundness of `verify_clean_sweep_invariants` over ANY
    arbitrary-length slice of token accounts:
    1. Deposit fee guardrail (`deposit_fee_bps ≤ max_allowed_deposit_fee_bps ∧ < 10000`),
    2. Zero cross-wallet rent top-up (`external_rent_topup_lamports == 0`),
    3. Zero dust forwarded to other user wallets (`dust_sent_to_other_user_wallet_lamports == 0`),
    4. Permanent Ghost/Stealth retirement (`retire_wallet_permanently == true`),
    5. 1-to-1 action coverage (`account_actions.length == accounts.length`),
    6. Complete unbounded rent conservation (`reclaimed_self + reclaimed_sponsor + trapped == sum(input.rent)`),
    7. Full `SolDispositionValid` (exact `0 SOL` sweep OR sub-dust + optimality OR atomic flash-sponsor OR exact-zero),
    8. Universal per-account safety (`∀ k < accounts.length`, frozen scam ATA / external close authority /
       WSOL non-burn / Token-2022 transfer-fee harvest & confidential proof guards). -/
theorem verify_clean_sweep_invariants_full_soundness
    (ctx : clean_sweep_plan.SweepContext)
    (accounts : Slice clean_sweep_plan.AccountSweepInput)
    (plan : clean_sweep_plan.CleanSweepPlan)
    (hok : clean_sweep_plan.verify_clean_sweep_invariants ctx accounts plan = ok (.Ok ())) :
    ctx.deposit_fee_bps.val ≤ ctx.max_allowed_deposit_fee_bps.val ∧
    ctx.deposit_fee_bps.val < 10000 ∧
    plan.external_rent_topup_lamports = 0#u64 ∧
    plan.dust_sent_to_other_user_wallet_lamports = 0#u64 ∧
    plan.retire_wallet_permanently = true ∧
    plan.account_actions.val.length = accounts.val.length ∧
    plan.reclaimed_rent_to_self_lamports.val +
        plan.reclaimed_rent_to_sponsor_lamports.val +
        plan.trapped_rent_lamports.val =
      (accounts.val.map (fun a => a.rent_lamports.val)).sum ∧
    (∃ eff_floor self_cnt flash_cnt,
      clean_sweep_plan.effective_sol_dust_floor ctx = ok (.Ok eff_floor) ∧
      SolDispositionValid ctx plan eff_floor self_cnt flash_cnt) ∧
    (∀ (k : ℕ) (hk1 : k < accounts.val.length) (hk2 : k < plan.account_actions.val.length),
      AccountActionVerified accounts.val[k] plan.account_actions.val[k]) := by
  unfold clean_sweep_plan.verify_clean_sweep_invariants at hok
  by_cases hfee1 : ctx.deposit_fee_bps > ctx.max_allowed_deposit_fee_bps
  · simp [hfee1] at hok
  · simp only [hfee1, ↓reduceIte] at hok
    by_cases hfee2 : ctx.deposit_fee_bps ≥ 10000#u16
    · simp [hfee2] at hok
    · simp only [hfee2, ↓reduceIte] at hok
      by_cases h0 : plan.external_rent_topup_lamports != 0#u64
      · simp [h0] at hok
      · simp only [h0, Bool.false_eq_true, ↓reduceIte] at hok
        by_cases h1 : plan.dust_sent_to_other_user_wallet_lamports != 0#u64
        · simp [h1] at hok
        · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hok
          cases hret : plan.retire_wallet_permanently with
          | false => simp [hret] at hok
          | true =>
            simp only [hret, ↓reduceIte] at hok
            by_cases hlen : alloc.vec.Vec.len plan.account_actions != Slice.len accounts
            · simp [hlen] at hok
            · simp only [hlen, Bool.false_eq_true, ↓reduceIte] at hok
              have hlen_eq : plan.account_actions.val.length = accounts.val.length := by scalar_tac
              have hloop := verify_clean_sweep_invariants_loop_soundness ctx accounts plan hlen_eq
                accounts.val.length
                { sum_input_rent := 0#u128,
                  sum_self_rent := 0#u128,
                  sum_sponsor_rent := 0#u128,
                  sum_trapped_rent := 0#u128,
                  skipped_count := 0#usize,
                  self_spl_count := 0#u64,
                  flash_spl_count := 0#u32 }
                0#usize (by scalar_tac) (by simp)
              rw [hret] at hloop
              rcases hloop hok with ⟨hrent, hdisp, hall⟩
              have h0_usize : (0#usize).val = 0 := by scalar_tac
              have h0_u128 : (0#u128).val = 0 := by scalar_tac
              rw [h0_usize, sliceRentSumFrom_zero] at hrent
              dsimp only at hrent
              rw [h0_u128, Nat.zero_add] at hrent
              refine ⟨by scalar_tac, by scalar_tac, by scalar_tac, by scalar_tac, rfl,
                hlen_eq, hrent, hdisp, ?_⟩
              intro k hk1 _
              exact hall k hk1 (by scalar_tac)

/-- Corollary preserving direct zero-cross-wallet & retirement accessor. -/
theorem verify_clean_sweep_invariants_zero_cross_wallet_and_retirement
    (ctx : clean_sweep_plan.SweepContext)
    (accounts : Slice clean_sweep_plan.AccountSweepInput)
    (plan : clean_sweep_plan.CleanSweepPlan)
    (hok : clean_sweep_plan.verify_clean_sweep_invariants ctx accounts plan = ok (.Ok ())) :
    plan.external_rent_topup_lamports = 0#u64 ∧
    plan.dust_sent_to_other_user_wallet_lamports = 0#u64 ∧
    plan.retire_wallet_permanently = true ∧
    alloc.vec.Vec.len plan.account_actions = Slice.len accounts := by
  rcases verify_clean_sweep_invariants_full_soundness ctx accounts plan hok with
    ⟨_, _, hext, hdust, hret, hlen, _, _, _⟩
  exact ⟨hext, hdust, hret, by scalar_tac⟩

/-! ### Theorem 6: End-to-End Unbounded Soundness of `plan_clean_sweep` -/

/-- ANY `Ok plan` returned by `plan_clean_sweep ctx accounts` over ANY unbounded slice of accounts
    simultaneously satisfies EVERY mathematical invariant:
    1. Deposit-fee guardrail (`deposit_fee_bps ≤ max_allowed_deposit_fee_bps` and `< 10000`),
    2. ZERO cross-wallet rent top-up (`external_rent_topup_lamports == 0`),
    3. ZERO dust forwarded to another wallet (`dust_sent_to_other_user_wallet_lamports == 0`),
    4. Permanent retirement (`retire_wallet_permanently == true`),
    5. Complete unbounded rent conservation (`reclaimed_self + reclaimed_sponsor + trapped == sum(input.rent)`),
    6. Full `SolDispositionValid` (exact `0 SOL` sweep conservation OR sub-dust + optimality OR atomic flash-sponsor),
    7. Universal per-account safety across EVERY element of `accounts` (frozen scam ATAs, external close
       authority, WSOL non-burn, Token-2022 transfer-fee harvest & confidential proof guardrails). -/
theorem plan_clean_sweep_unbounded_soundness
    (ctx : clean_sweep_plan.SweepContext)
    (accounts : Slice clean_sweep_plan.AccountSweepInput)
    (plan : clean_sweep_plan.CleanSweepPlan)
    (hok : clean_sweep_plan.plan_clean_sweep ctx accounts = ok (.Ok plan)) :
    ctx.deposit_fee_bps.val ≤ ctx.max_allowed_deposit_fee_bps.val ∧
    ctx.deposit_fee_bps.val < 10000 ∧
    plan.external_rent_topup_lamports = 0#u64 ∧
    plan.dust_sent_to_other_user_wallet_lamports = 0#u64 ∧
    plan.retire_wallet_permanently = true ∧
    plan.account_actions.val.length = accounts.val.length ∧
    plan.reclaimed_rent_to_self_lamports.val +
        plan.reclaimed_rent_to_sponsor_lamports.val +
        plan.trapped_rent_lamports.val =
      (accounts.val.map (fun a => a.rent_lamports.val)).sum ∧
    (∃ eff_floor self_cnt flash_cnt,
      clean_sweep_plan.effective_sol_dust_floor ctx = ok (.Ok eff_floor) ∧
      SolDispositionValid ctx plan eff_floor self_cnt flash_cnt) ∧
    (∀ (k : ℕ) (hk1 : k < accounts.val.length) (hk2 : k < plan.account_actions.val.length),
      AccountActionVerified accounts.val[k] plan.account_actions.val[k]) := by
  have hva : clean_sweep_plan.verify_clean_sweep_invariants ctx accounts plan = ok (.Ok ()) := by
    unfold clean_sweep_plan.plan_clean_sweep at hok
    by_cases hfee1 : ctx.deposit_fee_bps > ctx.max_allowed_deposit_fee_bps
    · simp [hfee1] at hok
    · simp only [hfee1, ↓reduceIte] at hok
      by_cases hfee2 : ctx.deposit_fee_bps ≥ 10000#u16
      · simp [hfee2] at hok
      · simp only [hfee2, ↓reduceIte] at hok
        rcases result_bind_eq_ok hok with ⟨r, _, hok⟩
        rcases result_bind_eq_ok hok with ⟨cf, _, hok⟩
        cases cf with
        | Break residual =>
          have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
          rcases hres with ⟨e, _, he⟩; cases he
        | Continue _ =>
          rcases result_bind_eq_ok hok with ⟨r1, _, hok⟩
          rcases result_bind_eq_ok hok with ⟨cf1, _, hok⟩
          cases cf1 with
          | Break residual =>
            have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
            rcases hres with ⟨e, _, he⟩; cases he
          | Continue val =>
            rcases result_bind_eq_ok hok with ⟨r2, _, hok⟩
            rcases result_bind_eq_ok hok with ⟨cf2, _, hok⟩
            cases cf2 with
            | Break residual =>
              have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
              rcases hres with ⟨e, _, he⟩; cases he
            | Continue val1 =>
              rcases result_bind_eq_ok hok with ⟨o, _, hok⟩
              rcases result_bind_eq_ok hok with ⟨r3, _, hok⟩
              rcases result_bind_eq_ok hok with ⟨cf3, _, hok⟩
              cases cf3 with
              | Break residual =>
                have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
                rcases hres with ⟨e, _, he⟩; cases he
              | Continue val2 =>
                rcases result_bind_eq_ok hok with ⟨o1, _, hok⟩
                rcases result_bind_eq_ok hok with ⟨r4, _, hok⟩
                rcases result_bind_eq_ok hok with ⟨cf4, _, hok⟩
                cases cf4 with
                | Break residual =>
                  have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
                  rcases hres with ⟨e, _, he⟩; cases he
                | Continue val3 =>
                  by_cases hspl : val1.supported_spl_count > 0#usize
                  · simp only [hspl, ↓reduceIte] at hok
                    rcases result_bind_eq_ok hok with ⟨o2, _, hok⟩
                    rcases result_bind_eq_ok hok with ⟨r5, _, hok⟩
                    rcases result_bind_eq_ok hok with ⟨cf5, _, hok⟩
                    cases cf5 with
                    | Break residual =>
                      have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
                      rcases hres with ⟨e, _, he⟩; cases he
                    | Continue val4 =>
                      rcases result_bind_eq_ok hok with ⟨run_cleanup, _, hok⟩
                      rcases result_bind_eq_ok hok with ⟨r6, _, hok⟩
                      rcases result_bind_eq_ok hok with ⟨cf6, _, hok⟩
                      cases cf6 with
                      | Break residual =>
                        have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
                        rcases hres with ⟨e, _, he⟩; cases he
                      | Continue val5 =>
                        rcases result_bind_eq_ok hok with ⟨o3, _, hok⟩
                        rcases result_bind_eq_ok hok with ⟨r7, _, hok⟩
                        rcases result_bind_eq_ok hok with ⟨cf7, _, hok⟩
                        cases cf7 with
                        | Break residual =>
                          have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
                          rcases hres with ⟨e, _, he⟩; cases he
                        | Continue val6 =>
                          rcases result_bind_eq_ok hok with ⟨p8, _, hok⟩
                          rcases p8 with ⟨r8, val7⟩
                          rcases result_bind_eq_ok hok with ⟨cf8, _, hok⟩
                          cases cf8 with
                          | Break residual =>
                            have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
                            rcases hres with ⟨e, _, he⟩; cases he
                          | Continue _ =>
                            rcases result_bind_eq_ok hok with ⟨r9, _, hok⟩
                            rcases result_bind_eq_ok hok with ⟨cf9, _, hok⟩
                            cases cf9 with
                            | Break residual =>
                              have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
                              rcases hres with ⟨e, _, he⟩; cases he
                            | Continue val8 =>
                              rcases val8 with ⟨sol_disp, exp_post⟩
                              rcases result_bind_eq_ok hok with ⟨r10, hr10, hok⟩
                              rcases result_bind_eq_ok hok with ⟨cf10, hcf10, hok⟩
                              cases cf10 with
                              | Break residual =>
                                have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
                                rcases hres with ⟨e, _, he⟩; cases he
                              | Continue _ =>
                                have hplan_eq :
                                    { account_actions := val7.actions,
                                      warnings := val7.warnings,
                                      reclaimed_rent_to_self_lamports := val7.reclaimed_rent_to_self,
                                      reclaimed_rent_to_sponsor_lamports := val7.reclaimed_rent_to_sponsor,
                                      trapped_rent_lamports := val7.trapped_rent,
                                      sol_disposition := sol_disp,
                                      expected_post_sweep_sol_lamports := exp_post,
                                      external_rent_topup_lamports := 0#u64,
                                      dust_sent_to_other_user_wallet_lamports := 0#u64,
                                      retire_wallet_permanently := true : clean_sweep_plan.CleanSweepPlan } = plan := by
                                  have h1 := ok_inj hok; cases h1; rfl
                                have hr10_ok : r10 = .Ok () := branch_continue_eq_ok hcf10
                                rw [hplan_eq, hr10_ok] at hr10
                                exact hr10
                  · simp only [hspl, ↓reduceIte] at hok
                    rcases result_bind_eq_ok hok with ⟨run_cleanup, _, hok⟩
                    rcases result_bind_eq_ok hok with ⟨r5, _, hok⟩
                    rcases result_bind_eq_ok hok with ⟨cf5, _, hok⟩
                    cases cf5 with
                    | Break residual =>
                      have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
                      rcases hres with ⟨e, _, he⟩; cases he
                    | Continue val4 =>
                      rcases result_bind_eq_ok hok with ⟨o2, _, hok⟩
                      rcases result_bind_eq_ok hok with ⟨r6, _, hok⟩
                      rcases result_bind_eq_ok hok with ⟨cf6, _, hok⟩
                      cases cf6 with
                      | Break residual =>
                        have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
                        rcases hres with ⟨e, _, he⟩; cases he
                      | Continue val5 =>
                        rcases result_bind_eq_ok hok with ⟨p7, _, hok⟩
                        rcases p7 with ⟨r7, val6⟩
                        rcases result_bind_eq_ok hok with ⟨cf7, _, hok⟩
                        cases cf7 with
                        | Break residual =>
                          have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
                          rcases hres with ⟨e, _, he⟩; cases he
                        | Continue _ =>
                          rcases result_bind_eq_ok hok with ⟨r8, _, hok⟩
                          rcases result_bind_eq_ok hok with ⟨cf8, _, hok⟩
                          cases cf8 with
                          | Break residual =>
                            have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
                            rcases hres with ⟨e, _, he⟩; cases he
                          | Continue val7 =>
                            rcases val7 with ⟨sol_disp, exp_post⟩
                            rcases result_bind_eq_ok hok with ⟨r9, hr9, hok⟩
                            rcases result_bind_eq_ok hok with ⟨cf9, hcf9, hok⟩
                            cases cf9 with
                            | Break residual =>
                              have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := clean_sweep_plan.CleanSweepPlan) residual) hok
                              rcases hres with ⟨e, _, he⟩; cases he
                            | Continue _ =>
                              have hplan_eq :
                                  { account_actions := val6.actions,
                                    warnings := val6.warnings,
                                    reclaimed_rent_to_self_lamports := val6.reclaimed_rent_to_self,
                                    reclaimed_rent_to_sponsor_lamports := val6.reclaimed_rent_to_sponsor,
                                    trapped_rent_lamports := val6.trapped_rent,
                                    sol_disposition := sol_disp,
                                    expected_post_sweep_sol_lamports := exp_post,
                                    external_rent_topup_lamports := 0#u64,
                                    dust_sent_to_other_user_wallet_lamports := 0#u64,
                                    retire_wallet_permanently := true : clean_sweep_plan.CleanSweepPlan } = plan := by
                                have h1 := ok_inj hok; cases h1; rfl
                              have hr9_ok : r9 = .Ok () := branch_continue_eq_ok hcf9
                              rw [hplan_eq, hr9_ok] at hr9
                              exact hr9
  exact verify_clean_sweep_invariants_full_soundness ctx accounts plan hva

end ZkFvCores.Theorems.CleanSweep
