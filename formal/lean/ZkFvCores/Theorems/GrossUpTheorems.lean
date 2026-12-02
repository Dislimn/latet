-- Unbounded Lean 4 formal proofs for Core 2 (`crates/privacy-rails/src/gross_up.rs`),
-- proved directly against the Charon -> Aeneas extracted definitions in `ZkFvCores.Funs`.
-- Proves total panic-freedom, overflow-freedom, exact round-denomination conservation,
-- tight ceiling bounds, hosted relayer fee coverage, on-chain `validate_fee` acceptance,
-- and hostile admin fee-hike rejection over ALL unbounded `u64`/`i64`/`u16` inputs.
import ZkFvCores.Types
import ZkFvCores.FunsExternal
import ZkFvCores.Funs

open Aeneas Aeneas.Std Result ControlFlow Error
open zk_fv_cores

namespace ZkFvCores.Theorems.GrossUp

private lemma bps_denom_val : gross_up.BPS_DENOMINATOR.val = 10000 := by
  unfold gross_up.BPS_DENOMINATOR; rfl

private lemma u64_max_val : Std.U64.max = 18446744073709551615 := by scalar_tac
private lemma u128_max_val : Std.U128.max = 340282366920938463463374607431768211455 := by scalar_tac
private lemma i64_min_num : Std.I64.min = -9223372036854775808 := by scalar_tac
private lemma i64_max_num : Std.I64.max = 9223372036854775807 := by scalar_tac

private lemma i64_max_val : core.num.I64.MAX.val = Std.I64.max := by
  rw [i64_max_num]; simp [core.num.I64.MAX, Std.I64.rMax]

private lemma i64_min_val : core.num.I64.MIN.val = Std.I64.min := by
  rw [i64_min_num]; simp [core.num.I64.MIN, Std.I64.rMin]

private lemma hcast_i64_max_val :
    (IScalar.hcast .U64 core.num.I64.MAX).val = 9223372036854775807 := by
  have h1 := i64_max_val
  have h2 := i64_max_num
  have h3 := u64_max_val
  have hspec := IScalar.hcast_inBounds_spec (src_ty := .I64) (tgt_ty := .U64)
    core.num.I64.MAX (by scalar_tac)
  simp only [lift, WP.spec_ok] at hspec
  scalar_tac

private lemma i64_hcast_u64_val (v : Std.I64) (hnn : 0 ≤ v.val) :
    ((IScalar.hcast .U64 v).val : ℤ) = v.val := by
  have h1 := i64_max_num
  have h2 := u64_max_val
  have hspec := IScalar.hcast_inBounds_spec (src_ty := .I64) (tgt_ty := .U64) v (by scalar_tac)
  simp only [lift, WP.spec_ok] at hspec
  exact hspec

private lemma u64_mul_10000_le_u128_max (a b : ℕ)
    (ha : a ≤ Std.U64.max) (hb : b ≤ 10000) :
    a * b ≤ Std.U128.max := by
  have h1 : a * b ≤ Std.U64.max * 10000 := Nat.mul_le_mul ha hb
  rw [u64_max_val] at h1
  rw [u128_max_val]
  omega

private lemma two_u64_mul_10000_le_u128_max (a b : ℕ)
    (ha : a ≤ Std.U64.max + Std.U64.max) (hb : b ≤ 10000) :
    a * b ≤ Std.U128.max := by
  have h1 : a * b ≤ (Std.U64.max + Std.U64.max) * 10000 := Nat.mul_le_mul ha hb
  rw [u64_max_val] at h1
  rw [u128_max_val]
  omega

private lemma two_u64_mul_10000_plus_10000_le_u128_max (a b c : ℕ)
    (ha : a ≤ Std.U64.max + Std.U64.max) (hb : b ≤ 10000) (hc : c ≤ 10000) :
    a * b + c ≤ Std.U128.max := by
  have h1 : a * b + c ≤ (Std.U64.max + Std.U64.max) * 10000 + 10000 :=
    Nat.add_le_add (Nat.mul_le_mul ha hb) hc
  rw [u64_max_val] at h1
  rw [u128_max_val]
  omega

private lemma branch_continue_val {T E : Type _} {r : core.result.Result T E}
    {cf : core.ops.control_flow.ControlFlow (core.result.Result Never E) T} {x val : T}
    (hcf_post : match r with
      | .Ok v => cf = .Continue v
      | .Err e => cf = .Break (.Err e))
    (hr : r = .Ok x)
    (hcf : cf = .Continue val) : val = x := by
  subst hr
  rw [hcf] at hcf_post
  cases hcf_post
  rfl

private lemma branch_ok_not_break {T E : Type _} {r : core.result.Result T E}
    {cf : core.ops.control_flow.ControlFlow (core.result.Result Never E) T} {x : T}
    {res : core.result.Result Never E}
    (hcf_post : match r with
      | .Ok v => cf = .Continue v
      | .Err e => cf = .Break (.Err e))
    (hr : r = .Ok x)
    (hcf : cf = .Break res) : False := by
  subst hr
  rw [hcf] at hcf_post
  cases hcf_post

private lemma branch_err_not_continue {T E : Type _} {r : core.result.Result T E}
    {cf : core.ops.control_flow.ControlFlow (core.result.Result Never E) T} {e : E} {val : T}
    (hcf_post : match r with
      | .Ok v => cf = .Continue v
      | .Err e => cf = .Break (.Err e))
    (hr : r = .Err e)
    (hcf : cf = .Continue val) : False := by
  subst hr
  rw [hcf] at hcf_post
  cases hcf_post

@[step]
private theorem u64_try_from_u128_spec (i : Std.U128) :
    U64.Insts.CoreConvertTryFromU128TryFromIntError.try_from i ⦃ r =>
      (i.val ≤ Std.U64.max → ∃ x : Std.U64, r = .Ok x ∧ x.val = i.val) ∧
      (Std.U64.max < i.val → r = .Err ()) ⦄ := by
  unfold U64.Insts.CoreConvertTryFromU128TryFromIntError.try_from core.num.tryFromUScalar
  split <;> rename_i hb <;> simp only [WP.spec_ok]
  · refine ⟨fun _ => ⟨_, rfl, ?_⟩, fun habsurd => by scalar_tac⟩
    have hcast :=
      (UScalar.cast_inBounds_spec (src_ty := .U128) (tgt_ty := .U64) i (by scalar_tac))
    simp only [lift, WP.spec_ok] at hcast
    exact hcast
  · refine ⟨fun habsurd => by scalar_tac, fun _ => trivial⟩

@[step]
private theorem i64_checked_neg_spec (x : Std.I64) :
    core.num.I64.checked_neg x ⦃ o =>
      match o with
      | some z => Std.I64.min ≤ -x.val ∧ -x.val ≤ Std.I64.max ∧ z.val = -x.val
      | none => x.val = Std.I64.min ⦄ := by
  unfold core.num.I64.checked_neg IScalar.neg Option.ofResult
  simp only [WP.spec_ok]
  have htry := IScalar.tryMk_eq .I64 (-x.val)
  cases hm : (IScalar.tryMk .I64 (-x.val)).match with
  | ok y =>
    rw [hm] at htry
    rcases htry with ⟨hyval, hbounds⟩
    simp only [IScalar.inBounds] at hbounds
    exact ⟨by scalar_tac, by scalar_tac, hyval⟩
  | vis e k =>
    cases e with
    | fail err =>
      rw [hm] at htry
      simp only [IScalar.inBounds] at htry
      have hmin_n := i64_min_num
      have hmax_n := i64_max_num
      have hx_min : Std.I64.min ≤ x.val := by scalar_tac
      have hx_max : x.val ≤ Std.I64.max := by scalar_tac
      have hnot : ¬ (Std.I64.min ≤ -x.val ∧ -x.val ≤ Std.I64.max) := by
        intro ⟨h1, h2⟩
        apply htry
        constructor <;> scalar_tac
      omega
  | div =>
    rw [hm] at htry
    exact False.elim htry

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

@[step]
private theorem map_err_compute_gross_up_spec
    (r : core.result.Result Std.U64 core.num.error.TryFromIntError) :
    core.result.Result.map_err
      gross_up.compute_gross_up.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromIntErrorGrossUpError
      r () ⦃ r1 =>
      match r with
      | .Ok v => r1 = .Ok v
      | .Err _ => r1 = .Err gross_up.GrossUpError.ArithmeticOverflow ⦄ := by
  cases r <;>
    simp [core.result.Result.map_err,
      gross_up.compute_gross_up.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromIntErrorGrossUpError.call_once,
      WP.spec_ok]

@[step]
private theorem map_err_relayer_fee_spec
    (r : core.result.Result Std.U64 core.num.error.TryFromIntError) :
    core.result.Result.map_err
      gross_up.privacy_cash_relayer_expected_fee.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromIntErrorGrossUpError
      r () ⦃ r1 =>
      match r with
      | .Ok v => r1 = .Ok v
      | .Err _ => r1 = .Err gross_up.GrossUpError.ArithmeticOverflow ⦄ := by
  cases r <;>
    simp [core.result.Result.map_err,
      gross_up.privacy_cash_relayer_expected_fee.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromIntErrorGrossUpError.call_once,
      WP.spec_ok]

@[step]
private theorem map_err_validate_0_spec
    (r : core.result.Result Std.U64 core.num.error.TryFromIntError) :
    core.result.Result.map_err
      gross_up.validate_onchain_fee.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromIntErrorGrossUpError
      r () ⦃ r1 =>
      match r with
      | .Ok v => r1 = .Ok v
      | .Err _ => r1 = .Err gross_up.GrossUpError.ArithmeticOverflow ⦄ := by
  cases r <;>
    simp [core.result.Result.map_err,
      gross_up.validate_onchain_fee.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromIntErrorGrossUpError.call_once,
      WP.spec_ok]

@[step]
private theorem map_err_validate_1_spec
    (r : core.result.Result Std.U64 core.num.error.TryFromIntError) :
    core.result.Result.map_err
      gross_up.validate_onchain_fee.closure_1.Insts.CoreOpsFunctionFnOnceTupleTryFromIntErrorGrossUpError
      r () ⦃ r1 =>
      match r with
      | .Ok v => r1 = .Ok v
      | .Err _ => r1 = .Err gross_up.GrossUpError.ArithmeticOverflow ⦄ := by
  cases r <;>
    simp [core.result.Result.map_err,
      gross_up.validate_onchain_fee.closure_1.Insts.CoreOpsFunctionFnOnceTupleTryFromIntErrorGrossUpError.call_once,
      WP.spec_ok]

/-- Elementary ceiling-division properties in `ℕ` for `q = (a + b - 1) / b` with `a > 0, b > 0`. -/
private lemma ceil_div_tight (a b : ℕ) (ha : 0 < a) (hb : 0 < b) :
    let q := (a + (b - 1)) / b
    q * b ≥ a ∧ 0 < q ∧ (q - 1) * b < a := by
  dsimp only
  have h1 : (a + (b - 1)) / b * b + (a + (b - 1)) % b = a + (b - 1) := by
    simpa [Nat.mul_comm] using Nat.div_add_mod (a + (b - 1)) b
  have hmod : (a + (b - 1)) % b < b := Nat.mod_lt _ hb
  have hge : (a + (b - 1)) / b * b ≥ a := by omega
  have hq_pos : 0 < (a + (b - 1)) / b := Nat.div_pos (by omega) hb
  have hlt : ((a + (b - 1)) / b - 1) * b < a := by
    have hmul : ((a + (b - 1)) / b - 1) * b + b = (a + (b - 1)) / b * b := by
      have : (a + (b - 1)) / b - 1 + 1 = (a + (b - 1)) / b := Nat.sub_add_cancel hq_pos
      calc ((a + (b - 1)) / b - 1) * b + b
          = ((a + (b - 1)) / b - 1 + 1) * b := by rw [Nat.add_mul, Nat.one_mul]
        _ = (a + (b - 1)) / b * b := by rw [this]
    omega
  exact ⟨hge, hq_pos, hlt⟩

/-! ### Theorem 1: Unbounded Conservation & Tight Ceiling for `compute_gross_up` -/

/-- Helper proving the shared tail of `compute_gross_up` once `variable_fee_u128` is computed. -/
private theorem gross_up_tail_spec
    (target flat_fee : Std.U64) (basis : gross_up.FeeBasis) (variable_fee_u128 : Std.U128) :
    (do
      let r ← U64.Insts.CoreConvertTryFromU128TryFromIntError.try_from variable_fee_u128
      let r1 ←
        core.result.Result.map_err
          gross_up.compute_gross_up.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromIntErrorGrossUpError
          r ()
      let cf ← core.result.Result.Insts.CoreOpsTry.branch r1
      match cf with
      | core.ops.control_flow.ControlFlow.Continue val =>
        let o ← lift (U64.checked_add val flat_fee)
        let r2 ← core.option.Option.ok_or o gross_up.GrossUpError.ArithmeticOverflow
        let cf1 ← core.result.Result.Insts.CoreOpsTry.branch r2
        match cf1 with
        | core.ops.control_flow.ControlFlow.Continue val1 =>
          let o1 ← lift (U64.checked_add target val1)
          let r3 ← core.option.Option.ok_or o1 gross_up.GrossUpError.ArithmeticOverflow
          let cf2 ← core.result.Result.Insts.CoreOpsTry.branch r3
          match cf2 with
          | core.ops.control_flow.ControlFlow.Continue val2 =>
            ok (core.result.Result.Ok
              { recipient_net_units := target,
                variable_fee_units := val,
                flat_fee_units := flat_fee,
                total_fee_units := val1,
                total_shielded_debit_units := val2,
                fee_basis := basis : gross_up.GrossUpQuote })
          | core.ops.control_flow.ControlFlow.Break residual =>
            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
              gross_up.GrossUpQuote (core.convert.FromSame gross_up.GrossUpError) residual
        | core.ops.control_flow.ControlFlow.Break residual =>
          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
            gross_up.GrossUpQuote (core.convert.FromSame gross_up.GrossUpError) residual
      | core.ops.control_flow.ControlFlow.Break residual =>
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
          gross_up.GrossUpQuote (core.convert.FromSame gross_up.GrossUpError) residual)
    ⦃ res =>
      ∀ q, res = .Ok q →
        q.recipient_net_units = target ∧
        q.flat_fee_units = flat_fee ∧
        q.variable_fee_units.val = variable_fee_u128.val ∧
        q.total_fee_units.val = q.variable_fee_units.val + q.flat_fee_units.val ∧
        q.total_shielded_debit_units.val = q.recipient_net_units.val + q.total_fee_units.val ∧
        q.total_shielded_debit_units.val - q.total_fee_units.val = target.val ∧
        q.fee_basis = basis ⦄ := by
  step*
  intro q hq; cases hq
  have hval_u128 : val.val = variable_fee_u128.val := by
    have hne : ¬ (Std.U64.max < variable_fee_u128.val) := by
      intro habs
      have herr := r_post1 habs
      rw [herr] at r1_post
      exact branch_err_not_continue cf_post r1_post ‹cf = core.ops.control_flow.ControlFlow.Continue val›
    rcases r_post (by omega) with ⟨x, hrx, hxval⟩
    rw [hrx] at r1_post
    have hxv := branch_continue_val cf_post r1_post ‹cf = core.ops.control_flow.ControlFlow.Continue val›
    rw [hxv, hxval]
  have hval1_eq : val1.val = val.val + flat_fee.val := by
    cases ho : o with
    | none =>
      rw [ho] at r2_post
      exact False.elim (branch_err_not_continue cf1_post r2_post ‹cf1 = core.ops.control_flow.ControlFlow.Continue val1›)
    | some z =>
      rw [ho] at o_post r2_post
      have hzv := branch_continue_val cf1_post r2_post ‹cf1 = core.ops.control_flow.ControlFlow.Continue val1›
      rw [hzv]; exact o_post.2.1
  have hval2_eq : val2.val = target.val + val1.val := by
    cases ho1 : o1 with
    | none =>
      rw [ho1] at r3_post
      exact False.elim (branch_err_not_continue cf2_post r3_post ‹cf2 = core.ops.control_flow.ControlFlow.Continue val2›)
    | some z =>
      rw [ho1] at o1_post r3_post
      have hzv := branch_continue_val cf2_post r3_post ‹cf2 = core.ops.control_flow.ControlFlow.Continue val2›
      rw [hzv]; exact o1_post.2.1
  dsimp only
  exact ⟨rfl, rfl, hval_u128, hval1_eq, hval2_eq, by omega, rfl⟩

set_option maxHeartbeats 800000 in
/-- For ALL `u64` targets and ALL `WithdrawalFeeSchedule` configurations, `compute_gross_up`
    never panics or overflows silently, preserves the exact clean round `recipient_net_units`,
    conserves `total_shielded_debit_units = recipient_net_units + total_fee_units` in exact `ℕ`,
    and satisfies tight ceiling inequalities for BOTH `GrossDebit` and `NetOutput`. -/
theorem compute_gross_up_conservation_and_tight_ceiling
    (target : Std.U64) (schedule : gross_up.WithdrawalFeeSchedule) :
    gross_up.compute_gross_up target schedule ⦃ r =>
      ∀ q, r = .Ok q →
        0 < target.val ∧
        (target.val : ℤ) ≤ Std.I64.max ∧
        schedule.min_withdrawal_units.val ≤ target.val ∧
        schedule.fee_bps.val ≤ 10000 ∧
        schedule.fee_bps.val ≤ schedule.max_allowed_fee_bps.val ∧
        q.recipient_net_units = target ∧
        q.flat_fee_units = schedule.flat_fee_units ∧
        q.total_fee_units.val = q.variable_fee_units.val + q.flat_fee_units.val ∧
        q.total_shielded_debit_units.val = q.recipient_net_units.val + q.total_fee_units.val ∧
        q.total_shielded_debit_units.val - q.total_fee_units.val = target.val ∧
        q.fee_basis = schedule.fee_basis ∧
        (schedule.fee_basis = gross_up.FeeBasis.GrossDebit →
          schedule.fee_bps.val < 10000 ∧
          q.variable_fee_units.val * 10000 ≥ q.total_shielded_debit_units.val * schedule.fee_bps.val ∧
          (0 < q.variable_fee_units.val →
            (q.variable_fee_units.val - 1) * 10000 <
              (q.total_shielded_debit_units.val - 1) * schedule.fee_bps.val)) ∧
        (schedule.fee_basis = gross_up.FeeBasis.NetOutput →
          q.variable_fee_units.val * 10000 ≥ target.val * schedule.fee_bps.val ∧
          (0 < q.variable_fee_units.val →
            (q.variable_fee_units.val - 1) * 10000 < target.val * schedule.fee_bps.val)) ⦄ := by
  unfold gross_up.compute_gross_up
  have hbps := bps_denom_val
  have hi64_hc := hcast_i64_max_val
  have hi64_num := i64_max_num
  split
  · simp [WP.spec_ok]
  · step
    split
    · simp [WP.spec_ok]
    · step
      split
      · simp [WP.spec_ok]
      · split
        · simp [WP.spec_ok]
        · split
          · simp [WP.spec_ok]
          · step
            step
            have hi_val : i.val = 9223372036854775807 := by rw [i_post]; exact hi64_hc
            cases hbasis : schedule.fee_basis with
            | GrossDebit =>
              step
              split
              · simp [WP.spec_ok]
              · step
                step
                step
                step
                · exact two_u64_mul_10000_le_u128_max _ _ (by scalar_tac) (by scalar_tac)
                step
                by_cases hnum0 : numerator = 0#u128
                · simp only [hnum0, ↓reduceIte, bind_ok]
                  apply WP.spec_mono (gross_up_tail_spec target schedule.flat_fee_units .GrossDebit 0#u128)
                  intro res hres q hq
                  rcases hres q hq with ⟨hnet, hflat, hvar, htot, hdeb, hsub, hfb⟩
                  have hr0 : schedule.fee_bps.val = 0 := by
                    have hmul : net_plus_flat.val * rate.val = 0 := by
                      have : numerator.val = 0 := by rw [hnum0]; rfl
                      omega
                    have hnpf : 0 < net_plus_flat.val := by scalar_tac
                    have := Nat.mul_eq_zero.mp hmul
                    have hrate0 : rate.val = 0 := by omega
                    scalar_tac
                  have hv0 : q.variable_fee_units.val = 0 := by simpa using hvar
                  refine ⟨by scalar_tac, by scalar_tac, by scalar_tac, by scalar_tac, by scalar_tac,
                    hnet, hflat, htot, hdeb, hsub, hfb, ?_⟩
                  simp only [reduceCtorEq, false_imp_iff, and_true]
                  exact ⟨by scalar_tac, by simp [hr0], fun h => by omega⟩
                · simp only [hnum0, ↓reduceIte]
                  step as ⟨i5, i5_post⟩
                  have hi6_bound : numerator.val + i5.val ≤ Std.U128.max := by
                    rw [numerator_post]
                    exact two_u64_mul_10000_plus_10000_le_u128_max _ _ _
                      (by scalar_tac) (by scalar_tac) (by scalar_tac)
                  step as ⟨i6, i6_post⟩
                  step as ⟨variable_fee_u128, variable_fee_u128_post⟩
                  apply WP.spec_mono (gross_up_tail_spec target schedule.flat_fee_units .GrossDebit variable_fee_u128)
                  intro res hres q hq
                  rcases hres q hq with ⟨hnet, hflat, hvar, htot, hdeb, hsub, hfb⟩
                  have hrate_lt : schedule.fee_bps.val < 10000 := by scalar_tac
                  have hnum_pos : 0 < numerator.val := by
                    by_contra h0; exact hnum0 (by scalar_tac)
                  have hden_pos : 0 < effective_denom.val := by scalar_tac
                  have hden_eq : effective_denom.val = 10000 - schedule.fee_bps.val := by scalar_tac
                  have hnum_eq : numerator.val = (target.val + schedule.flat_fee_units.val) * schedule.fee_bps.val := by
                    have h1 : net_plus_flat.val = target.val + schedule.flat_fee_units.val := by scalar_tac
                    have h2 : rate.val = schedule.fee_bps.val := by scalar_tac
                    rw [numerator_post, h1, h2]
                  have hv_eq : q.variable_fee_units.val = (numerator.val + (effective_denom.val - 1)) / effective_denom.val := by
                    rw [hvar, variable_fee_u128_post, i6_post, i5_post]
                  have ⟨hceil_ge, hceil_pos, hceil_lt⟩ := ceil_div_tight numerator.val effective_denom.val hnum_pos hden_pos
                  rw [← hv_eq] at hceil_ge hceil_pos hceil_lt
                  have hgross_eq : q.total_shielded_debit_units.val =
                      target.val + schedule.flat_fee_units.val + q.variable_fee_units.val := by
                    rw [hdeb, hnet, htot, hflat]; omega
                  have hge_main : q.variable_fee_units.val * 10000 ≥ q.total_shielded_debit_units.val * schedule.fee_bps.val := by
                    have hd : q.variable_fee_units.val * (10000 - schedule.fee_bps.val) +
                        q.variable_fee_units.val * schedule.fee_bps.val = q.variable_fee_units.val * 10000 := by
                      rw [← Nat.mul_add, Nat.sub_add_cancel (by omega)]
                    have hmul_rhs : q.total_shielded_debit_units.val * schedule.fee_bps.val =
                        (target.val + schedule.flat_fee_units.val) * schedule.fee_bps.val +
                        q.variable_fee_units.val * schedule.fee_bps.val := by
                      rw [hgross_eq, Nat.add_mul]
                    rw [hden_eq, hnum_eq] at hceil_ge
                    omega
                  have hlt_main : (q.variable_fee_units.val - 1) * 10000 <
                      (q.total_shielded_debit_units.val - 1) * schedule.fee_bps.val := by
                    have hd : (q.variable_fee_units.val - 1) * (10000 - schedule.fee_bps.val) +
                        (q.variable_fee_units.val - 1) * schedule.fee_bps.val = (q.variable_fee_units.val - 1) * 10000 := by
                      rw [← Nat.mul_add, Nat.sub_add_cancel (by omega)]
                    have hgsub : q.total_shielded_debit_units.val - 1 =
                        target.val + schedule.flat_fee_units.val + (q.variable_fee_units.val - 1) := by omega
                    have hmul_rhs : (q.total_shielded_debit_units.val - 1) * schedule.fee_bps.val =
                        (target.val + schedule.flat_fee_units.val) * schedule.fee_bps.val +
                        (q.variable_fee_units.val - 1) * schedule.fee_bps.val := by
                      rw [hgsub, Nat.add_mul]
                    rw [hden_eq, hnum_eq] at hceil_lt
                    omega
                  refine ⟨by scalar_tac, by scalar_tac, by scalar_tac, by scalar_tac, by scalar_tac,
                    hnet, hflat, htot, hdeb, hsub, hfb, ?_⟩
                  simp only [reduceCtorEq, false_imp_iff, and_true]
                  exact ⟨hrate_lt, hge_main, fun _ => hlt_main⟩
            | NetOutput =>
              step as ⟨i2, i2_post⟩
              step
              by_cases hnum0 : numerator = 0#u128
              · simp only [hnum0, ↓reduceIte, bind_ok]
                apply WP.spec_mono (gross_up_tail_spec target schedule.flat_fee_units .NetOutput 0#u128)
                intro res hres q hq
                rcases hres q hq with ⟨hnet, hflat, hvar, htot, hdeb, hsub, hfb⟩
                have hr0 : schedule.fee_bps.val = 0 := by
                  have hmul : i2.val * rate.val = 0 := by
                    have : numerator.val = 0 := by rw [hnum0]; rfl
                    omega
                  have htpos : 0 < i2.val := by scalar_tac
                  have := Nat.mul_eq_zero.mp hmul
                  have hrate0 : rate.val = 0 := by omega
                  scalar_tac
                have hv0 : q.variable_fee_units.val = 0 := by simpa using hvar
                refine ⟨by scalar_tac, by scalar_tac, by scalar_tac, by scalar_tac, by scalar_tac,
                  hnet, hflat, htot, hdeb, hsub, hfb, ?_⟩
                simp only [reduceCtorEq, false_imp_iff, true_and]
                exact ⟨by simp [hr0], fun h => by omega⟩
              · simp only [hnum0, ↓reduceIte]
                step as ⟨i3, i3_post⟩
                have hi4_bound : numerator.val + i3.val ≤ Std.U128.max := by
                  rw [numerator_post]
                  exact two_u64_mul_10000_plus_10000_le_u128_max _ _ _
                    (by scalar_tac) (by scalar_tac) (by scalar_tac)
                step as ⟨i4, i4_post⟩
                step as ⟨variable_fee_u128, variable_fee_u128_post⟩
                apply WP.spec_mono (gross_up_tail_spec target schedule.flat_fee_units .NetOutput variable_fee_u128)
                intro res hres q hq
                rcases hres q hq with ⟨hnet, hflat, hvar, htot, hdeb, hsub, hfb⟩
                have hnum_pos : 0 < numerator.val := by
                  by_contra h0; exact hnum0 (by scalar_tac)
                have hden_eq : denom.val = 10000 := by scalar_tac
                have hnum_eq : numerator.val = target.val * schedule.fee_bps.val := by
                  have h2 : i2.val = target.val := by scalar_tac
                  have hr : rate.val = schedule.fee_bps.val := by scalar_tac
                  rw [numerator_post, h2, hr]
                have hv_eq : q.variable_fee_units.val = (numerator.val + (10000 - 1)) / 10000 := by
                  rw [hvar, variable_fee_u128_post, i4_post, i3_post, hden_eq]
                have ⟨hceil_ge, _, hceil_lt⟩ := ceil_div_tight numerator.val 10000 hnum_pos (by decide)
                rw [← hv_eq, hnum_eq] at hceil_ge hceil_lt
                refine ⟨by scalar_tac, by scalar_tac, by scalar_tac, by scalar_tac, by scalar_tac,
                  hnet, hflat, htot, hdeb, hsub, hfb, ?_⟩
                simp only [reduceCtorEq, false_imp_iff, true_and]
                exact ⟨hceil_ge, fun _ => hceil_lt⟩

/-! ### Theorem 2: Hostile Admin Fee Hike Rejection -/

/-- Any fee rate exceeding the client's `max_allowed_fee_bps` guardrail is ALWAYS rejected. -/
theorem compute_gross_up_rejects_hostile_fee_hike
    (target : Std.U64) (schedule : gross_up.WithdrawalFeeSchedule)
    (hpos : 0 < target.val)
    (hi64 : (target.val : ℤ) ≤ Std.I64.max)
    (hvalid : schedule.fee_bps.val ≤ 10000)
    (hhike : schedule.max_allowed_fee_bps.val < schedule.fee_bps.val) :
    gross_up.compute_gross_up target schedule ⦃ r =>
      r = .Err (.FeeRateExceedsClientGuardrail schedule.fee_bps schedule.max_allowed_fee_bps) ⦄ := by
  unfold gross_up.compute_gross_up
  have hbps := bps_denom_val
  have hi64_num := i64_max_num
  have hi64_hc := hcast_i64_max_val
  step*

/-! ### Theorem 3: Hosted Relayer Fee Satisfaction (`GrossDebit`) -/

/-- For EVERY `GrossDebit` quote (all `u64` targets, all `fee_bps ≤ 10_000`, all `flat_fee`),
    `privacy_cash_relayer_expected_fee` succeeds without overflow AND `q.total_fee_units` covers it. -/
theorem gross_debit_quote_always_satisfies_hosted_relayer_fee
    (q : gross_up.GrossUpQuote) (fee_bps : Std.U16)
    (hbps_le : fee_bps.val ≤ 10000)
    (hsum : q.total_fee_units.val = q.variable_fee_units.val + q.flat_fee_units.val)
    (hceil : q.variable_fee_units.val * 10000 ≥ q.total_shielded_debit_units.val * fee_bps.val) :
    gross_up.privacy_cash_relayer_expected_fee
      q.total_shielded_debit_units fee_bps q.flat_fee_units ⦃ r =>
      ∃ rel_fee, r = .Ok rel_fee ∧ rel_fee.val ≤ q.total_fee_units.val ⦄ := by
  unfold gross_up.privacy_cash_relayer_expected_fee
  have hbps := bps_denom_val
  step*
  -- Branch: cf = Continue val
  have hpct_le : pct_u128.val ≤ q.variable_fee_units.val := by
    have hmul : i3.val = q.total_shielded_debit_units.val * fee_bps.val := by scalar_tac
    have hdiv : pct_u128.val = i3.val / 10000 := by scalar_tac
    rw [hdiv, hmul]
    exact Nat.div_le_of_le_mul (by omega)
  rcases ‹pct_u128.val ≤ Std.U64.max → _› (by scalar_tac) with ⟨x, hrx, hxval⟩
  rw [hrx] at r1_post
  have hval_eq : val.val = pct_u128.val := by
    have hxv := branch_continue_val cf_post r1_post ‹cf = core.ops.control_flow.ControlFlow.Continue val›
    rw [hxv, hxval]
  have hadd_le : val.val + q.flat_fee_units.val ≤ Std.U64.max := by scalar_tac
  cases ho : o with
  | none => rw [ho] at o_post; omega
  | some rel_fee =>
    rw [ho] at o_post r_post
    exact ⟨rel_fee, r_post, by omega⟩

/-! ### Theorem 4: On-Chain `validate_onchain_fee` Total Safety & Universal Acceptance -/

/-- For ALL `i64` ext_amounts, ALL `u64` provided fees, and ALL `u16` rates,
    `validate_onchain_fee` NEVER panics or overflows, and rejects `i64::MIN` when rates ≤ 10000. -/
theorem validate_onchain_fee_total_safety
    (ext_amount : Std.I64) (provided_fee : Std.U64)
    (dep_bps wd_bps margin_bps : Std.U16) :
    gross_up.validate_onchain_fee ext_amount provided_fee dep_bps wd_bps margin_bps ⦃ r =>
      (dep_bps.val ≤ 10000 ∧ wd_bps.val ≤ 10000 ∧ margin_bps.val ≤ 10000 ∧
       ext_amount = core.num.I64.MIN →
        r = .Err gross_up.GrossUpError.InvalidExtAmountI64Min) ⦄ := by
  unfold gross_up.validate_onchain_fee
  have hbps := bps_denom_val
  step*
  · have hi7 : i7.val = 10000 := by scalar_tac
    exact u64_mul_10000_le_u128_max _ _ (by scalar_tac) (by omega)
  · have hi7 : i7.val = 10000 := by scalar_tac
    exact u64_mul_10000_le_u128_max _ _ (by scalar_tac) (by omega)

/-- For EVERY withdrawal quote satisfying the ceiling bound `var_fee * 10000 ≥ target * wd_bps`
    (which holds for BOTH `GrossDebit` and `NetOutput` quotes from `compute_gross_up`),
    on-chain `validate_onchain_fee` ALWAYS returns `Ok ()` for ALL `dep_bps, wd_bps, margin_bps ≤ 10000`! -/
theorem validate_onchain_fee_accepts_every_ceiling_withdrawal_quote
    (target var_fee flat_fee total_fee : Std.U64)
    (ext_neg : Std.I64)
    (dep_bps wd_bps margin_bps : Std.U16)
    (ht_pos : 0 < target.val)
    (ht_i64 : (target.val : ℤ) ≤ Std.I64.max)
    (hext : ext_neg.val = -(target.val : ℤ))
    (hdep : dep_bps.val ≤ 10000)
    (hwd : wd_bps.val ≤ 10000)
    (hmar : margin_bps.val ≤ 10000)
    (hsum : total_fee.val = var_fee.val + flat_fee.val)
    (hceil : var_fee.val * 10000 ≥ target.val * wd_bps.val) :
    gross_up.validate_onchain_fee ext_neg total_fee dep_bps wd_bps margin_bps ⦃ r =>
      r = .Ok () ⦄ := by
  unfold gross_up.validate_onchain_fee
  have hbps := bps_denom_val
  have hi64min := i64_min_val
  have hmin_def := i64_min_num
  have hmax_def := i64_max_num
  step*
  · -- Goal 1: Overflow side-goal `i9 * error_multiplier ≤ U128.max`
    have hi7 : i7.val = 10000 := by scalar_tac
    exact u64_mul_10000_le_u128_max _ _ (by scalar_tac) (by omega)
  · -- Goal 2: `val1 > 0`, `provided_fee < val2` impossible
    have hval_abs : abs_amount.val = target.val := by
      cases o with
      | none => omega
      | some z =>
        have hzv := branch_continue_val cf_post r_post ‹cf = core.ops.control_flow.ControlFlow.Continue val›
        have hval_z : val.val = -ext_neg.val := by rw [hzv]; exact o_post.2.2
        have hc := i64_hcast_u64_val val (by omega)
        rw [abs_amount_post]; omega
    have hexp_le : expected_fee_u128.val ≤ var_fee.val := by
      have h5 : i5.val = abs_amount.val * wd_bps.val := by scalar_tac
      have hd : expected_fee_u128.val = i5.val / 10000 := by scalar_tac
      rw [hd, h5, hval_abs]
      exact Nat.div_le_of_le_mul (by omega)
    have hval1_eq : val1.val = expected_fee_u128.val := by
      rcases r1_post (by scalar_tac) with ⟨x, hrx, hxval⟩
      rw [hrx] at r2_post
      have hxv := branch_continue_val cf1_post r2_post ‹cf1 = core.ops.control_flow.ControlFlow.Continue val1›
      rw [hxv, hxval]
    have hmin_le : min_u128.val ≤ val1.val := by
      have hm : error_multiplier.val = 10000 - margin_bps.val := by scalar_tac
      have h10 : i10.val = val1.val * error_multiplier.val := by scalar_tac
      have hd : min_u128.val = i10.val / 10000 := by scalar_tac
      rw [hd, h10]
      apply Nat.div_le_of_le_mul
      have hle : val1.val * error_multiplier.val ≤ val1.val * 10000 :=
        Nat.mul_le_mul_left val1.val (by omega)
      simpa [Nat.mul_comm] using hle
    have hval2_eq : val2.val = min_u128.val := by
      rcases r3_post (by scalar_tac) with ⟨x, hrx, hxval⟩
      rw [hrx] at r4_post
      have hxv := branch_continue_val cf2_post r4_post ‹cf2 = core.ops.control_flow.ControlFlow.Continue val2›
      rw [hxv, hxval]
    scalar_tac
  · -- Goal 3: `cf2 = Break` impossible
    have hmin_le : min_u128.val ≤ val1.val := by
      have hm : error_multiplier.val = 10000 - margin_bps.val := by scalar_tac
      have h10 : i10.val = val1.val * error_multiplier.val := by scalar_tac
      have hd : min_u128.val = i10.val / 10000 := by scalar_tac
      rw [hd, h10]
      apply Nat.div_le_of_le_mul
      have hle : val1.val * error_multiplier.val ≤ val1.val * 10000 :=
        Nat.mul_le_mul_left val1.val (by omega)
      simpa [Nat.mul_comm] using hle
    rcases r3_post (by scalar_tac) with ⟨x, hrx, _⟩
    rw [hrx] at r4_post
    exact False.elim (branch_ok_not_break cf2_post r4_post ‹cf2 = core.ops.control_flow.ControlFlow.Break residual›)
  · -- Goal 4: `cf = Break` impossible
    cases o <;> simp_all

end ZkFvCores.Theorems.GrossUp
