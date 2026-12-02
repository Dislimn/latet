-- Axiom audit for all Milestone 1.5 unbounded Lean 4 formal verification theorems.
-- Every `#print axioms` output MUST list ONLY Lean 4 standard kernel axioms
-- (`propext`, `Classical.choice`, `Quot.sound`) — ZERO `sorryAx`, ZERO custom axioms.
import ZkFvCores.Theorems.PolicyTheorems
import ZkFvCores.Theorems.GrossUpTheorems
import ZkFvCores.Theorems.UtxoSelectTheorems
import ZkFvCores.Theorems.CleanSweepTheorems

-- Core 1: crates/wallet-core/src/policy.rs
#print axioms ZkFvCores.Theorems.Policy.retire_ghost_sets_retired_and_idempotent
#print axioms ZkFvCores.Theorems.Policy.retired_ghost_cannot_sign
#print axioms ZkFvCores.Theorems.Policy.retired_ghost_cannot_be_funded
#print axioms ZkFvCores.Theorems.Policy.retired_ghost_cannot_export_key
#print axioms ZkFvCores.Theorems.Policy.retired_ghost_cannot_bind_origin
#print axioms ZkFvCores.Theorems.Policy.non_ghost_keys_never_exportable
#print axioms ZkFvCores.Theorems.Policy.ghost_funding_strictly_bounded_and_monotonic
#print axioms ZkFvCores.Theorems.Policy.origin_binding_requires_active_and_exact_hash
#print axioms ZkFvCores.Theorems.Policy.ledger_cold_inflow_strict_anti_mix_and_round_chunk
#print axioms ZkFvCores.Theorems.Policy.ledger_cold_rejects_direct_public_spend
#print axioms ZkFvCores.Theorems.Policy.ledger_cold_outflow_only_allows_reshield
#print axioms ZkFvCores.Theorems.Policy.ledger_rejects_simd0385_tx_v1
#print axioms ZkFvCores.Theorems.Policy.retired_stealth_cannot_sign
#print axioms ZkFvCores.Theorems.Policy.prewarm_default_always_disabled
#print axioms ZkFvCores.Theorems.Policy.prewarm_strictly_bounded_by_config_and_budget
#print axioms ZkFvCores.Theorems.Policy.check_origin_not_bound_elsewhere_unbounded_soundness

-- Core 2: crates/privacy-rails/src/gross_up.rs
#print axioms ZkFvCores.Theorems.GrossUp.compute_gross_up_conservation_and_tight_ceiling
#print axioms ZkFvCores.Theorems.GrossUp.compute_gross_up_rejects_hostile_fee_hike
#print axioms ZkFvCores.Theorems.GrossUp.gross_debit_quote_always_satisfies_hosted_relayer_fee
#print axioms ZkFvCores.Theorems.GrossUp.validate_onchain_fee_total_safety
#print axioms ZkFvCores.Theorems.GrossUp.validate_onchain_fee_accepts_every_ceiling_withdrawal_quote

-- Core 3: crates/privacy-rails/src/utxo_select.rs
#print axioms ZkFvCores.Theorems.UtxoSelect.verify_plan_invariants_exact_conservation_and_safety
#print axioms ZkFvCores.Theorems.UtxoSelect.plan_shielded_transfer_rejects_opportunistic
#print axioms ZkFvCores.Theorems.UtxoSelect.plan_shielded_transfer_rejects_non_rent_exempt_micro_withdraw
#print axioms ZkFvCores.Theorems.UtxoSelect.plan_deposit_with_consolidation_unbounded_soundness
#print axioms ZkFvCores.Theorems.UtxoSelect.plan_withdrawal_ready_unbounded_soundness
#print axioms ZkFvCores.Theorems.UtxoSelect.plan_withdrawal_requires_consolidation_unbounded_soundness
#print axioms ZkFvCores.Theorems.UtxoSelect.plan_merge_round_unbounded_soundness_and_policy_guards
#print axioms ZkFvCores.Theorems.UtxoSelect.plan_shielded_transfer_ready_unbounded_soundness

-- Core 4: crates/wallet-core/src/clean_sweep_plan.rs
#print axioms ZkFvCores.Theorems.CleanSweep.compute_deposit_fee_units_spec
#print axioms ZkFvCores.Theorems.CleanSweep.verify_account_safety_guards_enforces_frozen_external_wsol
#print axioms ZkFvCores.Theorems.CleanSweep.verify_token2022_cleanup_flags_enforces_harvest_and_confidential_proof
#print axioms ZkFvCores.Theorems.CleanSweep.preclassify_frozen_nonzero_scam_ata_always_skipped
#print axioms ZkFvCores.Theorems.CleanSweep.verify_sol_disposition_invariants_soundness
#print axioms ZkFvCores.Theorems.CleanSweep.verify_clean_sweep_invariants_full_soundness
#print axioms ZkFvCores.Theorems.CleanSweep.verify_clean_sweep_invariants_zero_cross_wallet_and_retirement
#print axioms ZkFvCores.Theorems.CleanSweep.plan_clean_sweep_unbounded_soundness
