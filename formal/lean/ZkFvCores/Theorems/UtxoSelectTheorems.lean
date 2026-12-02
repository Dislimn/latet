-- Unbounded Lean 4 formal proofs for Core 3 (`crates/privacy-rails/src/utxo_select.rs`),
-- proved directly against the Charon -> Aeneas extracted definitions in `ZkFvCores.Funs`.
-- Proves total panic-freedom & exact 2-in/2-out balance conservation (`sum_in + ext - fee = sum_out`),
-- non-zero `ext_amount` invariant (matching deployed Privacy Cash `utils.rs:111`), distinct real
-- leaf indices (zero double-spend), default `OpportunisticOnDeposit` standalone-merge refusal,
-- non-rent-exempt micro-merge refusal, and end-to-end unbounded soundness across ALL 4 planners
-- (`plan_deposit_with_consolidation`, `plan_withdrawal`, `plan_merge_round`, `plan_shielded_transfer`).
import ZkFvCores.Types
import ZkFvCores.FunsExternal
import ZkFvCores.Funs

open Aeneas Aeneas.Std Result ControlFlow Error
open zk_fv_cores

namespace ZkFvCores.Theorems.UtxoSelect

private lemma i64_min_num : Std.I64.min = -9223372036854775808 := by scalar_tac
private lemma i64_max_num : Std.I64.max = 9223372036854775807 := by scalar_tac
private lemma u64_max_val : Std.U64.max = 18446744073709551615 := by scalar_tac
private lemma i64_min_val : core.num.I64.MIN.val = Std.I64.min := by
  rw [i64_min_num]; simp [core.num.I64.MIN, Std.I64.rMin]
private lemma i64_max_val : core.num.I64.MAX.val = Std.I64.max := by
  rw [i64_max_num]; simp [core.num.I64.MAX, Std.I64.rMax]
private lemma hcast_i64_max_val :
    (IScalar.hcast .U64 core.num.I64.MAX).val = 9223372036854775807 := by
  have h1 := i64_max_val
  have h2 := i64_max_num
  have h3 := u64_max_val
  have hspec := IScalar.hcast_inBounds_spec (src_ty := .I64) (tgt_ty := .U64)
    core.num.I64.MAX (by scalar_tac)
  simp only [lift, WP.spec_ok] at hspec
  scalar_tac

private lemma u64_hcast_i128_val (x : Std.U64) :
    (UScalar.hcast .I128 x).val = (x.val : ℤ) := by
  have hspec := UScalar.hcast_inBounds_spec (src_ty := .U64) (tgt_ty := .I128)
    x (by scalar_tac)
  simp only [lift, WP.spec_ok] at hspec
  exact hspec

private instance : Inhabited utxo_select.SelectedInput := ⟨.Dummy⟩

private def selectedInputAmount (s : utxo_select.SelectedInput) : Std.U64 :=
  match s with
  | .Real n => n.amount_units
  | .Dummy => 0#u64

private def selectedInputLeaf (s : utxo_select.SelectedInput) : Option Std.U64 :=
  match s with
  | .Real n => some n.leaf_index
  | .Dummy => none

/-- Full mathematical invariant bundle for any valid Privacy Cash 2-in/2-out `JoinSplitPlan`. -/
def JoinSplitPlanValid (plan : utxo_select.JoinSplitPlan) : Prop :=
  plan.ext_amount ≠ 0#i64 ∧
  plan.ext_amount ≠ core.num.I64.MIN ∧
  (plan.ext_amount.val > 0 → (plan.fee_units.val : ℤ) < plan.ext_amount.val) ∧
  (∀ n0 n1,
    plan.inputs.val[0]! = utxo_select.SelectedInput.Real n0 →
    plan.inputs.val[1]! = utxo_select.SelectedInput.Real n1 →
    n0.leaf_index ≠ n1.leaf_index) ∧
  plan.sum_inputs_units.val =
    (selectedInputAmount plan.inputs.val[0]!).val + (selectedInputAmount plan.inputs.val[1]!).val ∧
  plan.sum_outputs_units.val = (plan.outputs.val[0]!).val + (plan.outputs.val[1]!).val ∧
  (plan.sum_inputs_units.val : ℤ) + plan.ext_amount.val - (plan.fee_units.val : ℤ) =
    (plan.sum_outputs_units.val : ℤ)

@[step]
private theorem selected_input_leaf_index_spec (s : utxo_select.SelectedInput) :
    utxo_select.SelectedInput.leaf_index s ⦃ o => o = selectedInputLeaf s ⦄ := by
  cases s <;> simp [utxo_select.SelectedInput.leaf_index, selectedInputLeaf, WP.spec_ok]

@[step]
private theorem selected_input_amount_units_spec (s : utxo_select.SelectedInput) :
    utxo_select.SelectedInput.amount_units s ⦃ a => a = selectedInputAmount s ⦄ := by
  cases s <;> simp [utxo_select.SelectedInput.amount_units, selectedInputAmount, WP.spec_ok]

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

private lemma i64_cast_i128_val (e : Std.I64) :
    (IScalar.cast .I128 e).val = e.val := by scalar_tac

private lemma i64_hcast_u64_val (v : Std.I64) (hnn : 0 ≤ v.val) :
    ((IScalar.hcast .U64 v).val : ℤ) = v.val := by
  have h1 : Std.I64.max = 9223372036854775807 := by scalar_tac
  have h2 : Std.U64.max = 18446744073709551615 := by scalar_tac
  have hspec := IScalar.hcast_inBounds_spec (src_ty := .I64) (tgt_ty := .U64) v (by scalar_tac)
  simp only [lift, WP.spec_ok] at hspec
  exact hspec

private lemma i128_u64_add_i64_bounds (a : Std.U64) (e : Std.I64) :
    Std.I128.min ≤ (UScalar.hcast .I128 a).val + (IScalar.cast .I128 e).val ∧
    (UScalar.hcast .I128 a).val + (IScalar.cast .I128 e).val ≤ Std.I128.max := by
  rw [u64_hcast_i128_val, i64_cast_i128_val]
  have ha : a.val ≤ 18446744073709551615 := by scalar_tac
  have he1 : -9223372036854775808 ≤ e.val := by scalar_tac
  have he2 : e.val ≤ 9223372036854775807 := by scalar_tac
  have hmin : Std.I128.min = -170141183460469231731687303715884105728 := by scalar_tac
  have hmax : Std.I128.max = 170141183460469231731687303715884105727 := by scalar_tac
  omega

private lemma i128_sub_u64_bounds (a : Std.U64) (e : Std.I64) (f : Std.U64) :
    Std.I128.min ≤ (UScalar.hcast .I128 a).val + (IScalar.cast .I128 e).val - (UScalar.hcast .I128 f).val ∧
    (UScalar.hcast .I128 a).val + (IScalar.cast .I128 e).val - (UScalar.hcast .I128 f).val ≤ Std.I128.max := by
  rw [u64_hcast_i128_val, i64_cast_i128_val, u64_hcast_i128_val]
  have ha : a.val ≤ 18446744073709551615 := by scalar_tac
  have hf : f.val ≤ 18446744073709551615 := by scalar_tac
  have he1 : -9223372036854775808 ≤ e.val := by scalar_tac
  have he2 : e.val ≤ 9223372036854775807 := by scalar_tac
  have hmin : Std.I128.min = -170141183460469231731687303715884105728 := by scalar_tac
  have hmax : Std.I128.max = 170141183460469231731687303715884105727 := by scalar_tac
  omega

private lemma i64_neg_eq_ok {x y : Std.I64} (h : (-. x) = ok y) : y.val = -x.val := by
  have h1 : IScalar.tryMk .I64 (-x.val) = ok y := h
  have htry := IScalar.tryMk_eq .I64 (-x.val)
  rw [h1] at htry
  simpa [ok] using htry.1

/-! ### Theorem 1: Total Safety & Unbounded Conservation of `verify_plan_invariants` -/

set_option maxHeartbeats 1200000 in
/-- For EVERY `JoinSplitPlan`, `verify_plan_invariants` NEVER panics or overflows, and
    returns `Ok ()` ONLY when `JoinSplitPlanValid plan` holds (non-zero `ext_amount`,
    distinct real input leaves, exact input/output sums in `ℕ`, and exact 2-in/2-out
    balance conservation `sum_inputs + ext_amount - fee = sum_outputs` in `ℤ`). -/
theorem verify_plan_invariants_exact_conservation_and_safety
    (plan : utxo_select.JoinSplitPlan) :
    utxo_select.verify_plan_invariants plan ⦃ r =>
      r = .Ok () → JoinSplitPlanValid plan ⦄ := by
  unfold utxo_select.verify_plan_invariants JoinSplitPlanValid
  have hlen_in : plan.inputs.val.length = 2 := by
    have := plan.inputs.property; simp [this]
  have hlen_out : plan.outputs.val.length = 2 := by
    have := plan.outputs.property; simp [this]
  step*
  all_goals try (rw [i5_post, i6_post]; exact (i128_u64_add_i64_bounds _ _).1)
  all_goals try (rw [i7_post, i5_post, i6_post, i8_post]; exact (i128_sub_u64_bounds _ _ _).1)
  all_goals try (rw [i7_post, i5_post, i6_post, i8_post]; exact (i128_sub_u64_bounds _ _ _).2)
  all_goals
    intro _
    have hsi0 : si = plan.inputs.val[0]! := by
      rw [si_post, getElem!_pos plan.inputs.val 0 (by omega)]
    have hsi1 : si1 = plan.inputs.val[1]! := by
      rw [si1_post, getElem!_pos plan.inputs.val 1 (by omega)]
    have hval_in : val.val = (selectedInputAmount si).val + (selectedInputAmount si1).val := by
      cases ho2 : o2 with
      | none =>
        rw [ho2] at r_post; dsimp only at r_post
        rw [r_post] at cf_post; dsimp only at cf_post
        cases ‹cf = core.ops.control_flow.ControlFlow.Continue val›; cases cf_post
      | some z =>
        rw [ho2] at o2_post r_post; dsimp only at o2_post r_post
        rw [r_post] at cf_post; dsimp only at cf_post
        have hzv : val = z := by
          cases ‹cf = core.ops.control_flow.ControlFlow.Continue val›.symm.trans cf_post; rfl
        rw [hzv, o2_post.2.1, i1_post, i2_post]
    have hval_out : val1.val = (plan.outputs.val[0]!).val + (plan.outputs.val[1]!).val := by
      cases ho3 : o3 with
      | none =>
        rw [ho3] at r1_post; dsimp only at r1_post
        rw [r1_post] at cf1_post; dsimp only at cf1_post
        cases ‹cf1 = core.ops.control_flow.ControlFlow.Continue val1›; cases cf1_post
      | some z =>
        rw [ho3] at o3_post r1_post; dsimp only at o3_post r1_post
        rw [r1_post] at cf1_post; dsimp only at cf1_post
        have hzv : val1 = z := by
          cases ‹cf1 = core.ops.control_flow.ControlFlow.Continue val1›.symm.trans cf1_post; rfl
        rw [hzv, o3_post.2.1, i3_post, i4_post,
            getElem!_pos plan.outputs.val 0 (by omega), getElem!_pos plan.outputs.val 1 (by omega)]
    have hv_in_eq : val = plan.sum_inputs_units := by
      have hne : ¬ (val != plan.sum_inputs_units) := by assumption
      exact Classical.byContradiction (by simpa [bne_iff_ne] using hne)
    have hv_out_eq : val1 = plan.sum_outputs_units := by
      have hne : ¬ (val1 != plan.sum_outputs_units) := by assumption
      exact Classical.byContradiction (by simpa [bne_iff_ne] using hne)
    have hlhs_eq : lhs = rhs := by
      have hne : ¬ (lhs != rhs) := by assumption
      exact Classical.byContradiction (by simpa [bne_iff_ne] using hne)
    refine ⟨by assumption, by assumption, ?_, ?_, ?_, ?_, ?_⟩
    · intro hpos
      first
      | (have hnot : ¬ (plan.ext_amount > 0#i64) := by assumption
         exact False.elim (hnot hpos))
      | (have hle : ¬ (i ≤ plan.fee_units) := by assumption
         have hlt : plan.fee_units.val < i.val := Nat.lt_of_not_le hle
         have hcast := i64_hcast_u64_val plan.ext_amount (by omega)
         rw [i_post] at hlt
         omega)
    · intro n0 n1 hn0 hn1
      rw [← hsi0] at hn0; rw [← hsi1] at hn1
      rw [hn0] at o_post; rw [hn1] at o1_post
      simp only [selectedInputLeaf] at o_post o1_post
      subst o; subst o1
      first
      | (simp only [reduceCtorEq] at *)
      | (simp only [Option.some.injEq] at o_post o1_post
         rwa [← o_post, ← o1_post])
    · rw [← hsi0, ← hsi1, ← hv_in_eq]; exact hval_in
    · rw [← hv_out_eq]; exact hval_out
    · rw [← hv_in_eq, ← hv_out_eq]
      have hlr : lhs.val = rhs.val := by rw [hlhs_eq]
      have hi5 : i5.val = (val.val : ℤ) := by rw [i5_post]; exact u64_hcast_i128_val val
      have hi6 : i6.val = plan.ext_amount.val := by rw [i6_post]; exact i64_cast_i128_val plan.ext_amount
      have hi8 : i8.val = (plan.fee_units.val : ℤ) := by rw [i8_post]; exact u64_hcast_i128_val plan.fee_units
      have hrhs : rhs.val = (val1.val : ℤ) := by rw [rhs_post]; exact u64_hcast_i128_val val1
      omega

/-! ### Theorem 2: Shielded Transfer Refuses Default Opportunistic & Non-Rent-Exempt Micro-Merge -/

/-- `plan_shielded_transfer` with `OpportunisticOnDeposit` ALWAYS returns
    `Err OpportunisticMergeRequiresDeposit` for any positive `transfer_units` and ANY note slice. -/
theorem plan_shielded_transfer_rejects_opportunistic
    (unspent : Slice utxo_select.ShieldedNoteRef) (transfer_units : Std.U64)
    (hpos : transfer_units ≠ 0#u64) :
    utxo_select.plan_shielded_transfer unspent transfer_units
      utxo_select.MergeStrategy.OpportunisticOnDeposit ⦃ r =>
      r = .Err utxo_select.UtxoSelectError.OpportunisticMergeRequiresDeposit ⦄ := by
  unfold utxo_select.plan_shielded_transfer
  simp [hpos, WP.spec_ok]

/-- `plan_shielded_transfer` with `PermissionlessRelayerMicroWithdraw` to a non-rent-exempt
    recipient ALWAYS returns `Err MicroMergeRecipientNotRentExempt`. -/
theorem plan_shielded_transfer_rejects_non_rent_exempt_micro_withdraw
    (unspent : Slice utxo_select.ShieldedNoteRef) (transfer_units relayer_fee : Std.U64)
    (hpos : transfer_units ≠ 0#u64) :
    utxo_select.plan_shielded_transfer unspent transfer_units
      (utxo_select.MergeStrategy.PermissionlessRelayerMicroWithdraw relayer_fee false) ⦃ r =>
      r = .Err utxo_select.UtxoSelectError.MicroMergeRecipientNotRentExempt ⦄ := by
  unfold utxo_select.plan_shielded_transfer
  simp [hpos, WP.spec_ok]

/-! ### Theorem 3: End-to-End Unbounded Soundness of `plan_deposit_with_consolidation` -/

/-- ANY `Ok plan` produced by `plan_deposit_with_consolidation` over ANY unbounded slice of
    unspent notes satisfies `JoinSplitPlanValid plan`, has `ext_amount = deposit_units > 0`,
    `deposit_units > deposit_fee_units`, and `deposit_units ≤ max_deposit_units`. -/
theorem plan_deposit_with_consolidation_unbounded_soundness
    (unspent : Slice utxo_select.ShieldedNoteRef)
    (deposit_units deposit_fee_units max_deposit_units : Std.U64)
    (plan : utxo_select.JoinSplitPlan)
    (hok : utxo_select.plan_deposit_with_consolidation
      unspent deposit_units deposit_fee_units max_deposit_units = ok (.Ok plan)) :
    JoinSplitPlanValid plan ∧
    plan.ext_amount.val = (deposit_units.val : ℤ) ∧
    0 < plan.ext_amount.val ∧
    plan.fee_units = deposit_fee_units ∧
    deposit_fee_units.val < deposit_units.val ∧
    deposit_units.val ≤ max_deposit_units.val := by
  unfold utxo_select.plan_deposit_with_consolidation at hok
  by_cases h0 : deposit_units = 0#u64
  · simp [h0] at hok
  · simp only [h0, ↓reduceIte] at hok
    rcases result_bind_eq_ok hok with ⟨i_max, hi_max, hok⟩
    by_cases hgt_max : deposit_units > i_max
    · simp [hgt_max] at hok
    · simp only [hgt_max, ↓reduceIte] at hok
      by_cases hgt_pool : deposit_units > max_deposit_units
      · simp [hgt_pool] at hok
      · simp only [hgt_pool, ↓reduceIte] at hok
        by_cases hle_fee : deposit_units ≤ deposit_fee_units
        · simp [hle_fee] at hok
        · simp only [hle_fee, ↓reduceIte] at hok
          rcases result_bind_eq_ok hok with ⟨r, _, hok⟩
          rcases result_bind_eq_ok hok with ⟨cf, _, hok⟩
          cases cf with
          | Break residual =>
            have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.JoinSplitPlan) residual) hok
            rcases hres with ⟨e, _, he⟩; cases he
          | Continue val =>
            rcases result_bind_eq_ok hok with ⟨p, _, hok⟩
            rcases p with ⟨s, deref_mut_back⟩
            rcases result_bind_eq_ok hok with ⟨s1, _, hok⟩
            rcases result_bind_eq_ok hok with ⟨b, _, hok⟩
            rcases result_bind_eq_ok hok with ⟨in0, _, hok⟩
            rcases result_bind_eq_ok hok with ⟨in1, _, hok⟩
            rcases result_bind_eq_ok hok with ⟨i2, _, hok⟩
            rcases result_bind_eq_ok hok with ⟨i3, _, hok⟩
            rcases result_bind_eq_ok hok with ⟨o, _, hok⟩
            rcases result_bind_eq_ok hok with ⟨r1, _, hok⟩
            rcases result_bind_eq_ok hok with ⟨cf1, _, hok⟩
            cases cf1 with
            | Break residual =>
              have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.JoinSplitPlan) residual) hok
              rcases hres with ⟨e, _, he⟩; cases he
            | Continue val2 =>
              rcases result_bind_eq_ok hok with ⟨net_dep, _, hok⟩
              rcases result_bind_eq_ok hok with ⟨o1, _, hok⟩
              rcases result_bind_eq_ok hok with ⟨r2, _, hok⟩
              rcases result_bind_eq_ok hok with ⟨cf2, _, hok⟩
              cases cf2 with
              | Break residual =>
                have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.JoinSplitPlan) residual) hok
                rcases hres with ⟨e, _, he⟩; cases he
              | Continue val3 =>
                rcases result_bind_eq_ok hok with ⟨i4, hi4, hok⟩
                rcases result_bind_eq_ok hok with ⟨r3, hr3, hok⟩
                rcases result_bind_eq_ok hok with ⟨cf3, hcf3, hok⟩
                cases cf3 with
                | Break residual =>
                  have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.JoinSplitPlan) residual) hok
                  rcases hres with ⟨e, _, he⟩; cases he
                | Continue u =>
                  have hplan_eq :
                      { inputs := Array.make 2#usize [in0, in1],
                        outputs := Array.make 2#usize [val3, 0#u64],
                        ext_amount := i4,
                        fee_units := deposit_fee_units,
                        sum_inputs_units := val2,
                        sum_outputs_units := val3 : utxo_select.JoinSplitPlan } = plan := by
                    have h1 := ok_inj hok; cases h1; rfl
                  have hr3_ok : r3 = .Ok () := branch_continue_eq_ok hcf3
                  have hvalid := wp_spec_of_eq_ok (verify_plan_invariants_exact_conservation_and_safety _) hr3 hr3_ok
                  rw [hplan_eq] at hvalid
                  have hi_max_eq : i_max = IScalar.hcast .U64 core.num.I64.MAX := (ok_inj hi_max).symm
                  have hi4_eq : i4 = UScalar.hcast .I64 deposit_units := (ok_inj hi4).symm
                  have hi_max_val : i_max.val = 9223372036854775807 := by
                    rw [hi_max_eq]; exact hcast_i64_max_val
                  have hdep_le : deposit_units.val ≤ 9223372036854775807 := by
                    have : ¬ (i_max.val < deposit_units.val) := by
                      intro hlt; exact hgt_max (by scalar_tac)
                    omega
                  have hi4_val : i4.val = (deposit_units.val : ℤ) := by
                    rw [hi4_eq]
                    have hspec := UScalar.hcast_inBounds_spec (src_ty := .U64) (tgt_ty := .I64)
                      deposit_units (by scalar_tac)
                    simp only [lift, WP.spec_ok] at hspec
                    exact hspec
                  have hext_eq : plan.ext_amount = i4 := by rw [← hplan_eq]
                  have hfee_eq : plan.fee_units = deposit_fee_units := by rw [← hplan_eq]
                  refine ⟨hvalid, by rw [hext_eq, hi4_val], by rw [hext_eq, hi4_val]; scalar_tac,
                    hfee_eq, by scalar_tac, by scalar_tac⟩

/-! ### Theorem 4: End-to-End Unbounded Soundness of `plan_withdrawal` (Ready & RequiresConsolidation) -/

private theorem validate_withdrawal_quote_spec (quote : gross_up.GrossUpQuote) :
    utxo_select.validate_withdrawal_quote quote ⦃ r =>
      ∀ expected, r = .Ok expected →
        0 < quote.recipient_net_units.val ∧
        quote.recipient_net_units.val ≤ 9223372036854775807 ∧
        quote.recipient_net_units.val + quote.total_fee_units.val = expected.val ∧
        expected = quote.total_shielded_debit_units ⦄ := by
  unfold utxo_select.validate_withdrawal_quote
  step*
  intro expected heq
  cases heq
  have hi_val : i.val = 9223372036854775807 := by rw [i_post]; exact hcast_i64_max_val
  have hnot_gt : ¬ (i.val < quote.recipient_net_units.val) := by
    intro hlt; exact ‹¬ (quote.recipient_net_units > i)› (by scalar_tac)
  have hval_sum : quote.recipient_net_units.val + quote.total_fee_units.val = val.val := by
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
  have hdebit : val = quote.total_shielded_debit_units := by
    have hne : ¬ (val != quote.total_shielded_debit_units) := by assumption
    exact Classical.byContradiction (by simpa [bne_iff_ne] using hne)
  refine ⟨by scalar_tac, by omega, hval_sum, hdebit⟩

/-- ANY `Ok (Ready plan)` produced by `plan_withdrawal` over ANY unbounded slice of unspent notes
    satisfies `JoinSplitPlanValid plan`, has `ext_amount = -recipient_net_units < 0`,
    and `fee_units = quote.total_fee_units`. -/
theorem plan_withdrawal_ready_unbounded_soundness
    (unspent : Slice utxo_select.ShieldedNoteRef)
    (quote : gross_up.GrossUpQuote)
    (plan : utxo_select.JoinSplitPlan)
    (hok : utxo_select.plan_withdrawal unspent quote =
      ok (.Ok (utxo_select.WithdrawalSelection.Ready plan))) :
    JoinSplitPlanValid plan ∧
    plan.ext_amount.val = -(quote.recipient_net_units.val : ℤ) ∧
    plan.ext_amount.val < 0 ∧
    plan.fee_units = quote.total_fee_units := by
  unfold utxo_select.plan_withdrawal at hok
  rcases result_bind_eq_ok hok with ⟨rq, _, hok⟩
  rcases result_bind_eq_ok hok with ⟨cfq, _, hok⟩
  cases cfq with
  | Break residual =>
    have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
    rcases hres with ⟨e, _, he⟩; cases he
  | Continue _ =>
    rcases result_bind_eq_ok hok with ⟨rs, _, hok⟩
    rcases result_bind_eq_ok hok with ⟨cfs, _, hok⟩
    cases cfs with
    | Break residual =>
      have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
      rcases hres with ⟨e, _, he⟩; cases he
    | Continue active_vec =>
      rcases result_bind_eq_ok hok with ⟨p, _, hok⟩
      rcases p with ⟨s, _⟩
      rcases result_bind_eq_ok hok with ⟨p2, hp2, hok⟩
      rcases p2 with ⟨r_out, s_out⟩
      have hrout : r_out = .Ok (utxo_select.WithdrawalSelection.Ready plan) := ok_inj hok
      rw [hrout] at hp2
      unfold utxo_select.plan_withdrawal_from_sanitized at hp2
      rcases result_bind_eq_ok hp2 with ⟨r0, hr0, hp2⟩
      rcases result_bind_eq_ok hp2 with ⟨cf0, hcf0, hp2⟩
      cases cf0 with
      | Break residual =>
        rcases result_bind_eq_ok hp2 with ⟨rerr, hrerr, hp2⟩
        have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hrerr
        rcases hres with ⟨e, _, he⟩
        have hpair := ok_inj hp2
        have : rerr = .Ok (utxo_select.WithdrawalSelection.Ready plan) := by cases hpair; rfl
        rw [he] at this; cases this
      | Continue val =>
        have hr0_ok : r0 = .Ok val := branch_continue_eq_ok hcf0
        have hq := wp_spec_of_eq_ok (validate_withdrawal_quote_spec quote) hr0 val hr0_ok
        rcases result_bind_eq_ok hp2 with ⟨r1, _, hp2⟩
        rcases result_bind_eq_ok hp2 with ⟨cf1, _, hp2⟩
        cases cf1 with
        | Break residual =>
          rcases result_bind_eq_ok hp2 with ⟨rerr, hrerr, hp2⟩
          have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hrerr
          rcases hres with ⟨e, _, he⟩
          have hpair := ok_inj hp2
          have : rerr = .Ok (utxo_select.WithdrawalSelection.Ready plan) := by cases hpair; rfl
          rw [he] at this; cases this
        | Continue val1 =>
          by_cases hlt : val1 < val
          · simp only [hlt, ↓reduceIte] at hp2
            have hpair := ok_inj hp2; cases hpair
          · simp only [hlt, ↓reduceIte] at hp2
            rcases result_bind_eq_ok hp2 with ⟨active1, _, hp2⟩
            rcases result_bind_eq_ok hp2 with ⟨r2, _, hp2⟩
            rcases result_bind_eq_ok hp2 with ⟨cf2, _, hp2⟩
            cases cf2 with
            | Break residual =>
              rcases result_bind_eq_ok hp2 with ⟨rerr, hrerr, hp2⟩
              have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hrerr
              rcases hres with ⟨e, _, he⟩
              have hpair := ok_inj hp2
              have : rerr = .Ok (utxo_select.WithdrawalSelection.Ready plan) := by cases hpair; rfl
              rw [he] at this; cases this
            | Continue val2 =>
              cases val2 with
              | none =>
                rcases result_bind_eq_ok hp2 with ⟨r3, _, hp2⟩
                rcases result_bind_eq_ok hp2 with ⟨cf3, _, hp2⟩
                cases cf3 with
                | Break residual =>
                  rcases result_bind_eq_ok hp2 with ⟨rerr, hrerr, hp2⟩
                  have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hrerr
                  rcases hres with ⟨e, _, he⟩
                  have hpair := ok_inj hp2
                  have : rerr = .Ok (utxo_select.WithdrawalSelection.Ready plan) := by cases hpair; rfl
                  rw [he] at this; cases this
                | Continue val3 =>
                  rcases result_bind_eq_ok hp2 with ⟨r4, _, hp2⟩
                  rcases result_bind_eq_ok hp2 with ⟨cf4, _, hp2⟩
                  cases cf4 with
                  | Break residual =>
                    rcases result_bind_eq_ok hp2 with ⟨rerr, hrerr, hp2⟩
                    have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hrerr
                    rcases hres with ⟨e, _, he⟩
                    have hpair := ok_inj hp2
                    have : rerr = .Ok (utxo_select.WithdrawalSelection.Ready plan) := by cases hpair; rfl
                    rw [he] at this; cases this
                  | Continue val4 =>
                    have hpair := ok_inj hp2; cases hpair
              | some t =>
                rcases t with ⟨in0, in1, sum_in⟩
                rcases result_bind_eq_ok hp2 with ⟨o1, _, hp2⟩
                rcases result_bind_eq_ok hp2 with ⟨r3, _, hp2⟩
                rcases result_bind_eq_ok hp2 with ⟨cf3, _, hp2⟩
                cases cf3 with
                | Break residual =>
                  rcases result_bind_eq_ok hp2 with ⟨rerr, hrerr, hp2⟩
                  have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hrerr
                  rcases hres with ⟨e, _, he⟩
                  have hpair := ok_inj hp2
                  have : rerr = .Ok (utxo_select.WithdrawalSelection.Ready plan) := by cases hpair; rfl
                  rw [he] at this; cases this
                | Continue val3 =>
                  rcases result_bind_eq_ok hp2 with ⟨i1, hi1, hp2⟩
                  rcases result_bind_eq_ok hp2 with ⟨i2, hi2, hp2⟩
                  rcases result_bind_eq_ok hp2 with ⟨r4, hr4, hp2⟩
                  rcases result_bind_eq_ok hp2 with ⟨cf4, hcf4, hp2⟩
                  cases cf4 with
                  | Break residual =>
                    rcases result_bind_eq_ok hp2 with ⟨rerr, hrerr, hp2⟩
                    have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hrerr
                    rcases hres with ⟨e, _, he⟩
                    have hpair := ok_inj hp2
                    have : rerr = .Ok (utxo_select.WithdrawalSelection.Ready plan) := by cases hpair; rfl
                    rw [he] at this; cases this
                  | Continue _ =>
                    have hplan_eq :
                        { inputs := Array.make 2#usize [in0, in1],
                          outputs := Array.make 2#usize [val3, 0#u64],
                          ext_amount := i2,
                          fee_units := quote.total_fee_units,
                          sum_inputs_units := sum_in,
                          sum_outputs_units := val3 : utxo_select.JoinSplitPlan } = plan := by
                      have h1 := ok_inj hp2; cases h1; rfl
                    have hr4_ok : r4 = .Ok () := branch_continue_eq_ok hcf4
                    have hvalid := wp_spec_of_eq_ok (verify_plan_invariants_exact_conservation_and_safety _) hr4 hr4_ok
                    rw [hplan_eq] at hvalid
                    have hi1_eq : i1 = UScalar.hcast .I64 quote.recipient_net_units := (ok_inj hi1).symm
                    have hrec_pos : 0 < quote.recipient_net_units.val := hq.1
                    have hrec_le : quote.recipient_net_units.val ≤ 9223372036854775807 := hq.2.1
                    have hi1_val : i1.val = (quote.recipient_net_units.val : ℤ) := by
                      rw [hi1_eq]
                      have hspec := UScalar.hcast_inBounds_spec (src_ty := .U64) (tgt_ty := .I64)
                        quote.recipient_net_units (by scalar_tac)
                      simp only [lift, WP.spec_ok] at hspec
                      exact hspec
                    have hi2_val : i2.val = -i1.val := i64_neg_eq_ok hi2
                    have hext_eq : plan.ext_amount = i2 := by rw [← hplan_eq]
                    have hfee_eq : plan.fee_units = quote.total_fee_units := by rw [← hplan_eq]
                    refine ⟨hvalid, by rw [hext_eq, hi2_val, hi1_val],
                      by rw [hext_eq, hi2_val, hi1_val]; omega, hfee_eq⟩

/-- ANY `Ok (RequiresConsolidation total_bal max_two needed rounds)` produced by
    `plan_withdrawal` over ANY unbounded slice of unspent notes guarantees exact quote
    conservation (`needed = recipient_net + total_fee = total_shielded_debit`), valid positive
    `recipient_net ≤ i64::MAX`, and sufficient total shielded balance (`needed ≤ total_bal`). -/
theorem plan_withdrawal_requires_consolidation_unbounded_soundness
    (unspent : Slice utxo_select.ShieldedNoteRef)
    (quote : gross_up.GrossUpQuote)
    (total_bal max_two needed : Std.U64)
    (rounds : Std.U32)
    (hok : utxo_select.plan_withdrawal unspent quote =
      ok (.Ok (utxo_select.WithdrawalSelection.RequiresConsolidation total_bal max_two needed rounds))) :
    0 < quote.recipient_net_units.val ∧
    quote.recipient_net_units.val ≤ 9223372036854775807 ∧
    needed = quote.total_shielded_debit_units ∧
    quote.recipient_net_units.val + quote.total_fee_units.val = needed.val ∧
    needed.val ≤ total_bal.val := by
  unfold utxo_select.plan_withdrawal at hok
  rcases result_bind_eq_ok hok with ⟨rq, _, hok⟩
  rcases result_bind_eq_ok hok with ⟨cfq, _, hok⟩
  cases cfq with
  | Break residual =>
    have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
    rcases hres with ⟨e, _, he⟩; cases he
  | Continue _ =>
    rcases result_bind_eq_ok hok with ⟨rs, _, hok⟩
    rcases result_bind_eq_ok hok with ⟨cfs, _, hok⟩
    cases cfs with
    | Break residual =>
      have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
      rcases hres with ⟨e, _, he⟩; cases he
    | Continue active_vec =>
      rcases result_bind_eq_ok hok with ⟨p, _, hok⟩
      rcases p with ⟨s, _⟩
      rcases result_bind_eq_ok hok with ⟨p2, hp2, hok⟩
      rcases p2 with ⟨r_out, s_out⟩
      have hrout : r_out = .Ok (utxo_select.WithdrawalSelection.RequiresConsolidation total_bal max_two needed rounds) :=
        ok_inj hok
      rw [hrout] at hp2
      unfold utxo_select.plan_withdrawal_from_sanitized at hp2
      rcases result_bind_eq_ok hp2 with ⟨r0, hr0, hp2⟩
      rcases result_bind_eq_ok hp2 with ⟨cf0, hcf0, hp2⟩
      cases cf0 with
      | Break residual =>
        rcases result_bind_eq_ok hp2 with ⟨rerr, hrerr, hp2⟩
        have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hrerr
        rcases hres with ⟨e, _, he⟩
        have hpair := ok_inj hp2
        have : rerr = .Ok (utxo_select.WithdrawalSelection.RequiresConsolidation total_bal max_two needed rounds) := by
          cases hpair; rfl
        rw [he] at this; cases this
      | Continue val =>
        have hr0_ok : r0 = .Ok val := branch_continue_eq_ok hcf0
        have hq := wp_spec_of_eq_ok (validate_withdrawal_quote_spec quote) hr0 val hr0_ok
        rcases result_bind_eq_ok hp2 with ⟨r1, _, hp2⟩
        rcases result_bind_eq_ok hp2 with ⟨cf1, _, hp2⟩
        cases cf1 with
        | Break residual =>
          rcases result_bind_eq_ok hp2 with ⟨rerr, hrerr, hp2⟩
          have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hrerr
          rcases hres with ⟨e, _, he⟩
          have hpair := ok_inj hp2
          have : rerr = .Ok (utxo_select.WithdrawalSelection.RequiresConsolidation total_bal max_two needed rounds) := by
            cases hpair; rfl
          rw [he] at this; cases this
        | Continue val1 =>
          by_cases hlt : val1 < val
          · simp only [hlt, ↓reduceIte] at hp2
            have hpair := ok_inj hp2; cases hpair
          · simp only [hlt, ↓reduceIte] at hp2
            rcases result_bind_eq_ok hp2 with ⟨active1, _, hp2⟩
            rcases result_bind_eq_ok hp2 with ⟨r2, _, hp2⟩
            rcases result_bind_eq_ok hp2 with ⟨cf2, _, hp2⟩
            cases cf2 with
            | Break residual =>
              rcases result_bind_eq_ok hp2 with ⟨rerr, hrerr, hp2⟩
              have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hrerr
              rcases hres with ⟨e, _, he⟩
              have hpair := ok_inj hp2
              have : rerr = .Ok (utxo_select.WithdrawalSelection.RequiresConsolidation total_bal max_two needed rounds) := by
                cases hpair; rfl
              rw [he] at this; cases this
            | Continue val2 =>
              cases val2 with
              | none =>
                rcases result_bind_eq_ok hp2 with ⟨r3, _, hp2⟩
                rcases result_bind_eq_ok hp2 with ⟨cf3, _, hp2⟩
                cases cf3 with
                | Break residual =>
                  rcases result_bind_eq_ok hp2 with ⟨rerr, hrerr, hp2⟩
                  have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hrerr
                  rcases hres with ⟨e, _, he⟩
                  have hpair := ok_inj hp2
                  have : rerr = .Ok (utxo_select.WithdrawalSelection.RequiresConsolidation total_bal max_two needed rounds) := by
                    cases hpair; rfl
                  rw [he] at this; cases this
                | Continue val3 =>
                  rcases result_bind_eq_ok hp2 with ⟨r4, _, hp2⟩
                  rcases result_bind_eq_ok hp2 with ⟨cf4, _, hp2⟩
                  cases cf4 with
                  | Break residual =>
                    rcases result_bind_eq_ok hp2 with ⟨rerr, hrerr, hp2⟩
                    have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hrerr
                    rcases hres with ⟨e, _, he⟩
                    have hpair := ok_inj hp2
                    have : rerr = .Ok (utxo_select.WithdrawalSelection.RequiresConsolidation total_bal max_two needed rounds) := by
                      cases hpair; rfl
                    rw [he] at this; cases this
                  | Continue val4 =>
                    have hpair := ok_inj hp2
                    cases hpair
                    refine ⟨hq.1, hq.2.1, hq.2.2.2, hq.2.2.1, by scalar_tac⟩
              | some t =>
                rcases t with ⟨in0, in1, sum_in⟩
                rcases result_bind_eq_ok hp2 with ⟨o1, _, hp2⟩
                rcases result_bind_eq_ok hp2 with ⟨r3, _, hp2⟩
                rcases result_bind_eq_ok hp2 with ⟨cf3, _, hp2⟩
                cases cf3 with
                | Break residual =>
                  rcases result_bind_eq_ok hp2 with ⟨rerr, hrerr, hp2⟩
                  have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hrerr
                  rcases hres with ⟨e, _, he⟩
                  have hpair := ok_inj hp2
                  have : rerr = .Ok (utxo_select.WithdrawalSelection.RequiresConsolidation total_bal max_two needed rounds) := by
                    cases hpair; rfl
                  rw [he] at this; cases this
                | Continue val3 =>
                  rcases result_bind_eq_ok hp2 with ⟨i1, _, hp2⟩
                  rcases result_bind_eq_ok hp2 with ⟨i2, _, hp2⟩
                  rcases result_bind_eq_ok hp2 with ⟨r4, _, hp2⟩
                  rcases result_bind_eq_ok hp2 with ⟨cf4, _, hp2⟩
                  cases cf4 with
                  | Break residual =>
                    rcases result_bind_eq_ok hp2 with ⟨rerr, hrerr, hp2⟩
                    have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hrerr
                    rcases hres with ⟨e, _, he⟩
                    have hpair := ok_inj hp2
                    have : rerr = .Ok (utxo_select.WithdrawalSelection.RequiresConsolidation total_bal max_two needed rounds) := by
                      cases hpair; rfl
                    rw [he] at this; cases this
                  | Continue _ =>
                    have hpair := ok_inj hp2; cases hpair

/-! ### Theorem 5: End-to-End Unbounded Soundness & Default-Policy Guard of `plan_merge_round` -/

/-- ANY `Ok (some plan)` produced by `plan_merge_round` over ANY unbounded slice of notes:
    1. Satisfies `JoinSplitPlanValid plan` (exact balance conservation, non-zero `ext_amount`, distinct leaves),
    2. NEVER executes under default `MergeStrategy.OpportunisticOnDeposit`, and
    3. NEVER executes a micro-merge to a non-rent-exempt recipient! -/
theorem plan_merge_round_unbounded_soundness_and_policy_guards
    (unspent : Slice utxo_select.ShieldedNoteRef)
    (order : utxo_select.MergeOrder)
    (strategy : utxo_select.MergeStrategy)
    (plan : utxo_select.JoinSplitPlan)
    (hok : utxo_select.plan_merge_round unspent order strategy = ok (.Ok (some plan))) :
    JoinSplitPlanValid plan ∧
    strategy ≠ utxo_select.MergeStrategy.OpportunisticOnDeposit ∧
    (∀ fee, strategy ≠ utxo_select.MergeStrategy.PermissionlessRelayerMicroWithdraw fee false) := by
  unfold utxo_select.plan_merge_round at hok
  rcases result_bind_eq_ok hok with ⟨r, _, hok⟩
  rcases result_bind_eq_ok hok with ⟨cf, _, hok⟩
  cases cf with
  | Break residual =>
    have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := Option utxo_select.JoinSplitPlan) residual) hok
    rcases hres with ⟨e, _, he⟩; cases he
  | Continue val =>
    by_cases hlt2 : alloc.vec.Vec.len val < 2#usize
    · simp [hlt2] at hok
    · simp only [hlt2, ↓reduceIte] at hok
      rcases result_bind_eq_ok hok with ⟨active, _, hok⟩
      rcases result_bind_eq_ok hok with ⟨snr, _, hok⟩
      rcases result_bind_eq_ok hok with ⟨snr1, _, hok⟩
      rcases result_bind_eq_ok hok with ⟨o, _, hok⟩
      rcases result_bind_eq_ok hok with ⟨r1, _, hok⟩
      rcases result_bind_eq_ok hok with ⟨cf1, _, hok⟩
      cases cf1 with
      | Break residual =>
        have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := Option utxo_select.JoinSplitPlan) residual) hok
        rcases hres with ⟨e, _, he⟩; cases he
      | Continue val1 =>
        cases strategy with
        | OpportunisticOnDeposit =>
          have h1 := ok_inj hok; cases h1
        | MinimalDepositTopUp deposit_units =>
          by_cases h0 : deposit_units = 0#u64
          · simp [h0] at hok
          · simp only [h0, ↓reduceIte] at hok
            rcases result_bind_eq_ok hok with ⟨i1, _, hok⟩
            by_cases hgt : deposit_units > i1
            · simp [hgt] at hok
            · simp only [hgt, ↓reduceIte] at hok
              rcases result_bind_eq_ok hok with ⟨o1, _, hok⟩
              rcases result_bind_eq_ok hok with ⟨r2, _, hok⟩
              rcases result_bind_eq_ok hok with ⟨cf2, _, hok⟩
              cases cf2 with
              | Break residual =>
                have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := Option utxo_select.JoinSplitPlan) residual) hok
                rcases hres with ⟨e, _, he⟩; cases he
              | Continue val2 =>
                rcases result_bind_eq_ok hok with ⟨i2, _, hok⟩
                rcases result_bind_eq_ok hok with ⟨r3, hr3, hok⟩
                rcases result_bind_eq_ok hok with ⟨cf3, hcf3, hok⟩
                cases cf3 with
                | Break residual =>
                  have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := Option utxo_select.JoinSplitPlan) residual) hok
                  rcases hres with ⟨e, _, he⟩; cases he
                | Continue u =>
                  have hplan_eq :
                      { inputs := Array.make 2#usize [utxo_select.SelectedInput.Real snr, utxo_select.SelectedInput.Real snr1],
                        outputs := Array.make 2#usize [val2, 0#u64],
                        ext_amount := i2,
                        fee_units := 0#u64,
                        sum_inputs_units := val1,
                        sum_outputs_units := val2 : utxo_select.JoinSplitPlan } = plan := by
                    have h1 := ok_inj hok; cases h1; rfl
                  have hr3_ok : r3 = .Ok () := branch_continue_eq_ok hcf3
                  have hvalid := wp_spec_of_eq_ok (verify_plan_invariants_exact_conservation_and_safety _) hr3 hr3_ok
                  rw [hplan_eq] at hvalid
                  exact ⟨hvalid, by simp, fun _ => by simp⟩
        | PermissionlessRelayerMicroWithdraw relayer_fee recipient_is_rent_exempt =>
          cases recipient_is_rent_exempt with
          | false =>
            have h1 := ok_inj hok; cases h1
          | true =>
            simp only [↓reduceIte] at hok
            rcases result_bind_eq_ok hok with ⟨o1, _, hok⟩
            rcases result_bind_eq_ok hok with ⟨r2, _, hok⟩
            rcases result_bind_eq_ok hok with ⟨cf2, _, hok⟩
            cases cf2 with
            | Break residual =>
              have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := Option utxo_select.JoinSplitPlan) residual) hok
              rcases hres with ⟨e, _, he⟩; cases he
            | Continue val2 =>
              by_cases hlt : val1 < val2
              · simp [hlt] at hok
              · simp only [hlt, ↓reduceIte] at hok
                rcases result_bind_eq_ok hok with ⟨out0, _, hok⟩
                rcases result_bind_eq_ok hok with ⟨r3, hr3, hok⟩
                rcases result_bind_eq_ok hok with ⟨cf3, hcf3, hok⟩
                cases cf3 with
                | Break residual =>
                  have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := Option utxo_select.JoinSplitPlan) residual) hok
                  rcases hres with ⟨e, _, he⟩; cases he
                | Continue u =>
                  have hplan_eq :
                      { inputs := Array.make 2#usize [utxo_select.SelectedInput.Real snr, utxo_select.SelectedInput.Real snr1],
                        outputs := Array.make 2#usize [out0, 0#u64],
                        ext_amount := (-1)#i64,
                        fee_units := relayer_fee,
                        sum_inputs_units := val1,
                        sum_outputs_units := out0 : utxo_select.JoinSplitPlan } = plan := by
                    have h1 := ok_inj hok; cases h1; rfl
                  have hr3_ok : r3 = .Ok () := branch_continue_eq_ok hcf3
                  have hvalid := wp_spec_of_eq_ok (verify_plan_invariants_exact_conservation_and_safety _) hr3 hr3_ok
                  rw [hplan_eq] at hvalid
                  exact ⟨hvalid, by simp, fun _ => by simp⟩

/-! ### Theorem 6: End-to-End Unbounded Soundness of `plan_shielded_transfer` -/

private lemma i64_neg_one_not_pos : ¬ ((-1)#i64 > 0#i64) := by scalar_tac

/-- ANY `Ok (Ready plan)` produced by `plan_shielded_transfer` over ANY unbounded slice of notes:
    1. Satisfies `JoinSplitPlanValid plan` (exact balance conservation, non-zero `ext_amount`, distinct leaves),
    2. Has strictly positive `transfer_units` matching `plan.outputs[0]`,
    3. NEVER executes under default `MergeStrategy.OpportunisticOnDeposit`, and
    4. NEVER executes a micro-withdraw to a non-rent-exempt recipient! -/
theorem plan_shielded_transfer_ready_unbounded_soundness
    (unspent : Slice utxo_select.ShieldedNoteRef)
    (transfer_units : Std.U64)
    (strategy : utxo_select.MergeStrategy)
    (plan : utxo_select.JoinSplitPlan)
    (hok : utxo_select.plan_shielded_transfer unspent transfer_units strategy =
      ok (.Ok (utxo_select.WithdrawalSelection.Ready plan))) :
    JoinSplitPlanValid plan ∧
    0 < transfer_units.val ∧
    plan.outputs.val[0]! = transfer_units ∧
    strategy ≠ utxo_select.MergeStrategy.OpportunisticOnDeposit ∧
    (∀ fee, strategy ≠ utxo_select.MergeStrategy.PermissionlessRelayerMicroWithdraw fee false) := by
  unfold utxo_select.plan_shielded_transfer at hok
  by_cases hzero : transfer_units = 0#u64
  · simp [hzero] at hok
  · simp only [hzero, ↓reduceIte] at hok
    have htpos : 0 < transfer_units.val := by scalar_tac
    cases strategy with
    | OpportunisticOnDeposit =>
      have h1 := ok_inj hok; cases h1
    | MinimalDepositTopUp deposit_units =>
      by_cases hdep0 : deposit_units = 0#u64
      · simp [hdep0] at hok
      · simp only [hdep0, ↓reduceIte] at hok
        rcases result_bind_eq_ok hok with ⟨i_max, hi_max, hok⟩
        by_cases hgt : deposit_units > i_max
        · simp [hgt] at hok
        · simp only [hgt, ↓reduceIte] at hok
          rcases result_bind_eq_ok hok with ⟨ext_amount, hext_cast, hok⟩
          have hext_pos : ext_amount > 0#i64 := by
            have hi_max_eq : i_max = IScalar.hcast .U64 core.num.I64.MAX := (ok_inj hi_max).symm
            have hi_max_val : i_max.val = 9223372036854775807 := by
              rw [hi_max_eq]; exact hcast_i64_max_val
            have hdep_le : deposit_units.val ≤ 9223372036854775807 := by
              have : ¬ (i_max.val < deposit_units.val) := by
                intro hlt; exact hgt (by scalar_tac)
              omega
            have hext_eq : ext_amount = UScalar.hcast .I64 deposit_units := (ok_inj hext_cast).symm
            have hval : ext_amount.val = (deposit_units.val : ℤ) := by
              rw [hext_eq]
              have hspec := UScalar.hcast_inBounds_spec (src_ty := .U64) (tgt_ty := .I64)
                deposit_units (by scalar_tac)
              simp only [lift, WP.spec_ok] at hspec
              exact hspec
            have hdep_pos : 0 < deposit_units.val := by scalar_tac
            scalar_tac
          simp only [hext_pos, ↓reduceIte] at hok
          rcases result_bind_eq_ok hok with ⟨i1, _, hok⟩
          rcases result_bind_eq_ok hok with ⟨needed, _, hok⟩
          rcases result_bind_eq_ok hok with ⟨r, _, hok⟩
          rcases result_bind_eq_ok hok with ⟨cf, _, hok⟩
          cases cf with
          | Break residual =>
            have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
            rcases hres with ⟨e, _, he⟩; cases he
          | Continue val =>
            rcases result_bind_eq_ok hok with ⟨r1, _, hok⟩
            rcases result_bind_eq_ok hok with ⟨cf1, _, hok⟩
            cases cf1 with
            | Break residual =>
              have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
              rcases hres with ⟨e, _, he⟩; cases he
            | Continue val1 =>
              by_cases hlt : val1 < needed
              · simp [hlt] at hok
              · simp only [hlt, ↓reduceIte] at hok
                rcases result_bind_eq_ok hok with ⟨p, _, hok⟩
                rcases p with ⟨s1, deref_mut_back⟩
                rcases result_bind_eq_ok hok with ⟨s2, _, hok⟩
                by_cases hneed0 : needed = 0#u64
                · simp only [hneed0, ↓reduceIte] at hok
                  rcases result_bind_eq_ok hok with ⟨dep_u, _, hok⟩
                  rcases result_bind_eq_ok hok with ⟨change, _, hok⟩
                  rcases result_bind_eq_ok hok with ⟨r2, hr2, hok⟩
                  rcases result_bind_eq_ok hok with ⟨cf2, hcf2, hok⟩
                  cases cf2 with
                  | Break residual =>
                    have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
                    rcases hres with ⟨e, _, he⟩; cases he
                  | Continue _ =>
                    have hplan_eq :
                        { inputs := Array.make 2#usize [utxo_select.SelectedInput.Dummy, utxo_select.SelectedInput.Dummy],
                          outputs := Array.make 2#usize [transfer_units, change],
                          ext_amount := ext_amount,
                          fee_units := 0#u64,
                          sum_inputs_units := 0#u64,
                          sum_outputs_units := dep_u : utxo_select.JoinSplitPlan } = plan := by
                      have h1 := ok_inj hok; cases h1; rfl
                    have hr2_ok : r2 = .Ok () := branch_continue_eq_ok hcf2
                    have hvalid := wp_spec_of_eq_ok (verify_plan_invariants_exact_conservation_and_safety _) hr2 hr2_ok
                    rw [hplan_eq] at hvalid
                    refine ⟨hvalid, htpos, ?_, by simp, fun _ => by simp⟩
                    rw [← hplan_eq]; rfl
                · simp only [hneed0, ↓reduceIte] at hok
                  rcases result_bind_eq_ok hok with ⟨r2, _, hok⟩
                  rcases result_bind_eq_ok hok with ⟨cf2, _, hok⟩
                  cases cf2 with
                  | Break residual =>
                    have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
                    rcases hres with ⟨e, _, he⟩; cases he
                  | Continue val3 =>
                    cases val3 with
                    | none =>
                      rcases result_bind_eq_ok hok with ⟨r3, _, hok⟩
                      rcases result_bind_eq_ok hok with ⟨cf3, _, hok⟩
                      cases cf3 with
                      | Break residual =>
                        have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
                        rcases hres with ⟨e, _, he⟩; cases he
                      | Continue val4 =>
                        rcases result_bind_eq_ok hok with ⟨r4, _, hok⟩
                        rcases result_bind_eq_ok hok with ⟨cf4, _, hok⟩
                        cases cf4 with
                        | Break residual =>
                          have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
                          rcases hres with ⟨e, _, he⟩; cases he
                        | Continue val5 =>
                          have h1 := ok_inj hok; cases h1
                    | some t =>
                      rcases t with ⟨in0, in1, sum_in⟩
                      rcases result_bind_eq_ok hok with ⟨i2, _, hok⟩
                      rcases result_bind_eq_ok hok with ⟨o, _, hok⟩
                      rcases result_bind_eq_ok hok with ⟨r3, _, hok⟩
                      rcases result_bind_eq_ok hok with ⟨cf3, _, hok⟩
                      cases cf3 with
                      | Break residual =>
                        have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
                        rcases hres with ⟨e, _, he⟩; cases he
                      | Continue val4 =>
                        rcases result_bind_eq_ok hok with ⟨o1, _, hok⟩
                        rcases result_bind_eq_ok hok with ⟨r4, _, hok⟩
                        rcases result_bind_eq_ok hok with ⟨cf4, _, hok⟩
                        cases cf4 with
                        | Break residual =>
                          have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
                          rcases hres with ⟨e, _, he⟩; cases he
                        | Continue val5 =>
                          rcases result_bind_eq_ok hok with ⟨r5, hr5, hok⟩
                          rcases result_bind_eq_ok hok with ⟨cf5, hcf5, hok⟩
                          cases cf5 with
                          | Break residual =>
                            have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
                            rcases hres with ⟨e, _, he⟩; cases he
                          | Continue _ =>
                            have hplan_eq :
                                { inputs := Array.make 2#usize [in0, in1],
                                  outputs := Array.make 2#usize [transfer_units, val5],
                                  ext_amount := ext_amount,
                                  fee_units := 0#u64,
                                  sum_inputs_units := sum_in,
                                  sum_outputs_units := val4 : utxo_select.JoinSplitPlan } = plan := by
                              have h1 := ok_inj hok; cases h1; rfl
                            have hr5_ok : r5 = .Ok () := branch_continue_eq_ok hcf5
                            have hvalid := wp_spec_of_eq_ok (verify_plan_invariants_exact_conservation_and_safety _) hr5 hr5_ok
                            rw [hplan_eq] at hvalid
                            refine ⟨hvalid, htpos, ?_, by simp, fun _ => by simp⟩
                            rw [← hplan_eq]; rfl
    | PermissionlessRelayerMicroWithdraw relayer_fee_units recipient_is_rent_exempt =>
      cases recipient_is_rent_exempt with
      | false =>
        have h1 := ok_inj hok; cases h1
      | true =>
        simp only [↓reduceIte] at hok
        rcases result_bind_eq_ok hok with ⟨o, _, hok⟩
        rcases result_bind_eq_ok hok with ⟨r, _, hok⟩
        rcases result_bind_eq_ok hok with ⟨cf, _, hok⟩
        cases cf with
        | Break residual =>
          have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
          rcases hres with ⟨e, _, he⟩; cases he
        | Continue val =>
          simp only [i64_neg_one_not_pos, ↓reduceIte] at hok
          rcases result_bind_eq_ok hok with ⟨o1, _, hok⟩
          rcases result_bind_eq_ok hok with ⟨r1, _, hok⟩
          rcases result_bind_eq_ok hok with ⟨cf1, _, hok⟩
          cases cf1 with
          | Break residual =>
            have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
            rcases hres with ⟨e, _, he⟩; cases he
          | Continue val1 =>
            rcases result_bind_eq_ok hok with ⟨r2, _, hok⟩
            rcases result_bind_eq_ok hok with ⟨cf2, _, hok⟩
            cases cf2 with
            | Break residual =>
              have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
              rcases hres with ⟨e, _, he⟩; cases he
            | Continue val2 =>
              rcases result_bind_eq_ok hok with ⟨r3, _, hok⟩
              rcases result_bind_eq_ok hok with ⟨cf3, _, hok⟩
              cases cf3 with
              | Break residual =>
                have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
                rcases hres with ⟨e, _, he⟩; cases he
              | Continue val3 =>
                by_cases hlt : val3 < val1
                · simp [hlt] at hok
                · simp only [hlt, ↓reduceIte] at hok
                  rcases result_bind_eq_ok hok with ⟨p, _, hok⟩
                  rcases p with ⟨s1, deref_mut_back⟩
                  rcases result_bind_eq_ok hok with ⟨s2, _, hok⟩
                  by_cases hneed0 : val1 = 0#u64
                  · simp only [hneed0, ↓reduceIte] at hok
                    rcases result_bind_eq_ok hok with ⟨dep_u, _, hok⟩
                    rcases result_bind_eq_ok hok with ⟨change, _, hok⟩
                    rcases result_bind_eq_ok hok with ⟨r4, hr4, hok⟩
                    rcases result_bind_eq_ok hok with ⟨cf4, hcf4, hok⟩
                    cases cf4 with
                    | Break residual =>
                      have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
                      rcases hres with ⟨e, _, he⟩; cases he
                    | Continue _ =>
                      have hplan_eq :
                          { inputs := Array.make 2#usize [utxo_select.SelectedInput.Dummy, utxo_select.SelectedInput.Dummy],
                            outputs := Array.make 2#usize [transfer_units, change],
                            ext_amount := (-1)#i64,
                            fee_units := 0#u64,
                            sum_inputs_units := 0#u64,
                            sum_outputs_units := dep_u : utxo_select.JoinSplitPlan } = plan := by
                        have h1 := ok_inj hok; cases h1; rfl
                      have hr4_ok : r4 = .Ok () := branch_continue_eq_ok hcf4
                      have hvalid := wp_spec_of_eq_ok (verify_plan_invariants_exact_conservation_and_safety _) hr4 hr4_ok
                      rw [hplan_eq] at hvalid
                      refine ⟨hvalid, htpos, ?_, by simp, fun _ => by simp⟩
                      rw [← hplan_eq]; rfl
                  · simp only [hneed0, ↓reduceIte] at hok
                    rcases result_bind_eq_ok hok with ⟨r4, _, hok⟩
                    rcases result_bind_eq_ok hok with ⟨cf4, _, hok⟩
                    cases cf4 with
                    | Break residual =>
                      have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
                      rcases hres with ⟨e, _, he⟩; cases he
                    | Continue val5 =>
                      cases val5 with
                      | none =>
                        rcases result_bind_eq_ok hok with ⟨r5, _, hok⟩
                        rcases result_bind_eq_ok hok with ⟨cf5, _, hok⟩
                        cases cf5 with
                        | Break residual =>
                          have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
                          rcases hres with ⟨e, _, he⟩; cases he
                        | Continue val6 =>
                          rcases result_bind_eq_ok hok with ⟨r6, _, hok⟩
                          rcases result_bind_eq_ok hok with ⟨cf6, _, hok⟩
                          cases cf6 with
                          | Break residual =>
                            have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
                            rcases hres with ⟨e, _, he⟩; cases he
                          | Continue val7 =>
                            have h1 := ok_inj hok; cases h1
                      | some t =>
                        rcases t with ⟨in0, in1, sum_in⟩
                        rcases result_bind_eq_ok hok with ⟨o2, _, hok⟩
                        rcases result_bind_eq_ok hok with ⟨r5, _, hok⟩
                        rcases result_bind_eq_ok hok with ⟨cf5, _, hok⟩
                        cases cf5 with
                        | Break residual =>
                          have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
                          rcases hres with ⟨e, _, he⟩; cases he
                        | Continue val6 =>
                          rcases result_bind_eq_ok hok with ⟨o3, _, hok⟩
                          rcases result_bind_eq_ok hok with ⟨r6, _, hok⟩
                          rcases result_bind_eq_ok hok with ⟨cf6, _, hok⟩
                          cases cf6 with
                          | Break residual =>
                            have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
                            rcases hres with ⟨e, _, he⟩; cases he
                          | Continue val7 =>
                            rcases result_bind_eq_ok hok with ⟨r7, hr7, hok⟩
                            rcases result_bind_eq_ok hok with ⟨cf7, hcf7, hok⟩
                            cases cf7 with
                            | Break residual =>
                              have hres := wp_spec_of_eq_ok (from_residual_same_spec (T := utxo_select.WithdrawalSelection) residual) hok
                              rcases hres with ⟨e, _, he⟩; cases he
                            | Continue _ =>
                              have hplan_eq :
                                  { inputs := Array.make 2#usize [in0, in1],
                                    outputs := Array.make 2#usize [transfer_units, val7],
                                    ext_amount := (-1)#i64,
                                    fee_units := relayer_fee_units,
                                    sum_inputs_units := sum_in,
                                    sum_outputs_units := val6 : utxo_select.JoinSplitPlan } = plan := by
                                have h1 := ok_inj hok; cases h1; rfl
                              have hr7_ok : r7 = .Ok () := branch_continue_eq_ok hcf7
                              have hvalid := wp_spec_of_eq_ok (verify_plan_invariants_exact_conservation_and_safety _) hr7 hr7_ok
                              rw [hplan_eq] at hvalid
                              refine ⟨hvalid, htpos, ?_, by simp, fun _ => by simp⟩
                              rw [← hplan_eq]; rfl

end ZkFvCores.Theorems.UtxoSelect
