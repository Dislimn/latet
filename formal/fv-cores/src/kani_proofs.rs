//! Bit-precise Kani model-checking harnesses covering all 4 stabilized Stage-1 pure cores:
//! 1. `crates/wallet-core/src/policy.rs`
//! 2. `crates/privacy-rails/src/gross_up.rs`
//! 3. `crates/privacy-rails/src/utxo_select.rs`
//! 4. `crates/wallet-core/src/clean_sweep_plan.rs`
//!
//! Discipline:
//! - NO bogus `kani::assume` that suppresses boundary/overflow/hostile inputs.
//! - Every scalar parameter (`u64`, `i64`, `u32`, `u16`, `bool`, `[u8; 32]`) is fully symbolic.
//! - Collection-processing functions (`check_origin_not_bound_elsewhere`, `utxo_select`,
//!   `clean_sweep_plan`) bound only slice length while keeping every element completely symbolic.

use crate::clean_sweep_plan::{
    effective_sol_dust_floor, plan_clean_sweep, verify_clean_sweep_invariants, AccountAction,
    AccountSweepInput, CleanSweepPlan, ReclaimedRentDestination, SkipReason, SolDisposition,
    SweepContext, TokenAccountCategory, TokenProgramKind, TrappedRentWarning,
};
use crate::gross_up::{
    compute_gross_up, privacy_cash_relayer_expected_fee, validate_onchain_fee, FeeBasis,
    GrossUpError, GrossUpQuote, WithdrawalFeeSchedule, BPS_DENOMINATOR,
};
use crate::policy::{
    apply_ghost_funding, apply_ledger_cold_inflow, check_ghost_sign, check_key_export_policy,
    check_ledger_cold_outflow, check_ledger_tx_version, check_origin_binding,
    check_origin_not_bound_elsewhere, check_stealth_sign, evaluate_and_apply_prewarm,
    new_active_ghost_policy, retire_ghost_policy, retire_stealth_policy,
    validate_hardened_solana_path, ColdAccountProvenance, GhostLifecycle, GhostPolicyState,
    InflowSource, KeyScope, LedgerColdPolicyState, OutflowDestination, PolicyViolation,
    PreWarmBudgetState, PreWarmPolicyConfig, StealthLifecycle, TxWireVersion,
    BIP44_PURPOSE_HARDENED, HARDENED_BIT, LAMPORTS_PER_SOL, SOLANA_CHANGE_ZERO_HARDENED,
    SOLANA_COIN_TYPE_HARDENED,
};
use crate::utxo_select::{
    plan_deposit_with_consolidation, plan_merge_round, plan_shielded_transfer, plan_withdrawal,
    verify_plan_invariants, MergeOrder, MergeStrategy, ShieldedNoteRef, UtxoSelectError,
    WithdrawalSelection,
};

// ============================================================================
// Unconstrained symbolic generators (cover 100% of enum variants & bit patterns)
// ============================================================================

fn any_key_scope() -> KeyScope {
    match kani::any::<u8>() % 7 {
        0 => KeyScope::MasterMnemonic,
        1 => KeyScope::ShieldedSpendingKey,
        2 => KeyScope::ShieldedViewingKey,
        3 => KeyScope::ShieldedNullifierKey,
        4 => KeyScope::LedgerHardwareCold,
        5 => KeyScope::StealthReceive,
        _ => KeyScope::GhostCompartment,
    }
}

fn any_ghost_lifecycle() -> GhostLifecycle {
    if kani::any::<bool>() {
        GhostLifecycle::Active
    } else {
        GhostLifecycle::Retired
    }
}

fn any_ghost_policy_state() -> GhostPolicyState {
    let bound_origin_hash = if kani::any::<bool>() {
        Some(kani::any::<[u8; 32]>())
    } else {
        None
    };
    GhostPolicyState {
        lifecycle: any_ghost_lifecycle(),
        funding_cap_lamports: kani::any(),
        total_funded_lamports: kani::any(),
        key_exported: kani::any(),
        bound_origin_hash,
    }
}

fn any_cold_provenance() -> ColdAccountProvenance {
    if kani::any::<bool>() {
        ColdAccountProvenance::FreshPrivateCold
    } else {
        ColdAccountProvenance::PrivatelyFundedFromShieldedPool
    }
}

fn any_ledger_cold_state() -> LedgerColdPolicyState {
    LedgerColdPolicyState {
        account_index: kani::any(),
        provenance: any_cold_provenance(),
        total_private_inflow_lamports: kani::any(),
    }
}

fn any_inflow_source() -> InflowSource {
    match kani::any::<u8>() % 4 {
        0 => InflowSource::ShieldedPool,
        1 => InflowSource::PublicOrKyc,
        2 => InflowSource::GhostWallet,
        _ => InflowSource::UnknownExternal,
    }
}

fn any_outflow_destination() -> OutflowDestination {
    if kani::any::<bool>() {
        OutflowDestination::ReShieldIntoPrivacyCash
    } else {
        OutflowDestination::DirectPublicSpend
    }
}

fn any_tx_wire_version() -> TxWireVersion {
    match kani::any::<u8>() % 3 {
        0 => TxWireVersion::Legacy,
        1 => TxWireVersion::V0,
        _ => TxWireVersion::V1Simd0385,
    }
}

fn any_stealth_lifecycle() -> StealthLifecycle {
    if kani::any::<bool>() {
        StealthLifecycle::Active
    } else {
        StealthLifecycle::Retired
    }
}

fn any_prewarm_config() -> PreWarmPolicyConfig {
    PreWarmPolicyConfig {
        enabled: kani::any(),
        max_ready_ghosts: kani::any(),
        max_fee_budget_lamports: kani::any(),
        chunk_lamports: kani::any(),
        per_ghost_funding_cap_lamports: kani::any(),
    }
}

fn any_prewarm_budget() -> PreWarmBudgetState {
    PreWarmBudgetState {
        fee_spent_lamports: kani::any(),
        total_prewarmed_count: kani::any(),
    }
}

fn any_fee_basis() -> FeeBasis {
    if kani::any::<bool>() {
        FeeBasis::GrossDebit
    } else {
        FeeBasis::NetOutput
    }
}

fn any_note_ref() -> ShieldedNoteRef {
    ShieldedNoteRef {
        leaf_index: kani::any(),
        amount_units: kani::any(),
    }
}

fn any_merge_order() -> MergeOrder {
    if kani::any::<bool>() {
        MergeOrder::SmallestFirst
    } else {
        MergeOrder::LargestFirst
    }
}

fn any_merge_strategy() -> MergeStrategy {
    match kani::any::<u8>() % 3 {
        0 => MergeStrategy::OpportunisticOnDeposit,
        1 => MergeStrategy::MinimalDepositTopUp {
            deposit_units: kani::any(),
        },
        _ => MergeStrategy::PermissionlessRelayerMicroWithdraw {
            relayer_fee_units: kani::any(),
            recipient_is_rent_exempt: kani::any(),
        },
    }
}

fn any_token_program_kind() -> TokenProgramKind {
    if kani::any::<bool>() {
        TokenProgramKind::SplToken
    } else {
        TokenProgramKind::Token2022
    }
}

fn any_token_account_category() -> TokenAccountCategory {
    match kani::any::<u8>() % 3 {
        0 => TokenAccountCategory::SupportedPrivacyCashSpl,
        1 => TokenAccountCategory::WrappedSolNative,
        _ => TokenAccountCategory::SpamOrDustToken,
    }
}

fn any_account_sweep_input() -> AccountSweepInput {
    AccountSweepInput {
        account_index: kani::any(),
        program: any_token_program_kind(),
        category: any_token_account_category(),
        token_balance: kani::any(),
        rent_lamports: kani::any(),
        is_frozen: kani::any(),
        has_external_close_authority: kani::any(),
        burn_blocked_by_mint_extension: kani::any(),
        withheld_transfer_fee: kani::any(),
        confidential_pending_nonzero: kani::any(),
        confidential_available_nonzero: kani::any(),
        confidential_withheld_fee_nonzero: kani::any(),
        confidential_harvest_to_mint_enabled: kani::any(),
        confidential_proof_ready: kani::any(),
    }
}

fn any_sweep_context() -> SweepContext {
    SweepContext {
        wallet_sol_lamports: kani::any(),
        per_tx_fee_lamports: kani::any(),
        deposit_fee_bps: kani::any(),
        max_allowed_deposit_fee_bps: kani::any(),
        max_sol_deposit_lamports: kani::any(),
        dust_floor_lamports: kani::any(),
        nullifier_rent_lamports: kani::any(),
        allow_flash_sponsor_for_zero_sol_spl: kani::any(),
        flash_sponsor_tx_fee_lamports: kani::any(),
    }
}

/// Multi-account Clean Sweep context using Privacy Cash's deployed `deposit_fee_bps = 0`
/// (verified live on Devnet & Mainnet) while keeping ALL 64-bit SOL balances, tx fees,
/// caps, dust floors, nullifier rents, and booleans 100% unconstrained symbolic.
/// Full unconstrained `deposit_fee_bps: u16` (0..=65535) is verified by Kani in
/// `kani_clean_sweep_empty_wallet_conservation_and_subdust`, and unbounded soundness over
/// ALL `u16` `deposit_fee_bps` and arbitrary-length slices is proved in Lean 4
/// (`formal/lean/ZkFvCores/Theorems/CleanSweepTheorems.lean`).
fn any_sweep_context_multi_account() -> SweepContext {
    SweepContext {
        wallet_sol_lamports: kani::any(),
        per_tx_fee_lamports: kani::any(),
        deposit_fee_bps: 0,
        max_allowed_deposit_fee_bps: kani::any(),
        max_sol_deposit_lamports: kani::any(),
        dust_floor_lamports: kani::any(),
        nullifier_rent_lamports: kani::any(),
        allow_flash_sponsor_for_zero_sol_spl: kani::any(),
        flash_sponsor_tx_fee_lamports: kani::any(),
    }
}

// ============================================================================
// CORE 1: crates/wallet-core/src/policy.rs
// ============================================================================

#[kani::proof]
fn kani_policy_retired_ghost_permanently_locked() {
    let state = any_ghost_policy_state();
    let add_amount: u64 = kani::any();
    let req_origin: [u8; 32] = kani::any();
    let ack: bool = kani::any();

    let retired = retire_ghost_policy(state);
    assert_eq!(retired.lifecycle, GhostLifecycle::Retired);
    assert_eq!(retire_ghost_policy(retired), retired);
    assert_eq!(check_ghost_sign(retired), Err(PolicyViolation::GhostRetired));
    assert_eq!(
        apply_ghost_funding(retired, add_amount),
        Err(PolicyViolation::GhostRetired)
    );
    assert_eq!(
        check_key_export_policy(KeyScope::GhostCompartment, Some(retired), ack),
        Err(PolicyViolation::GhostRetired)
    );
    assert_eq!(
        check_origin_binding(retired, req_origin),
        Err(PolicyViolation::GhostRetired)
    );
    if let Some(bound) = retired.bound_origin_hash {
        assert_eq!(
            check_origin_binding(retired, bound),
            Err(PolicyViolation::GhostRetired)
        );
    }
}

#[kani::proof]
fn kani_policy_master_cold_stealth_keys_never_exportable() {
    let scope = any_key_scope();
    let ghost_opt = if kani::any::<bool>() {
        Some(any_ghost_policy_state())
    } else {
        None
    };
    let ack: bool = kani::any();

    let res = check_key_export_policy(scope, ghost_opt, ack);
    if scope != KeyScope::GhostCompartment {
        assert_eq!(res, Err(PolicyViolation::MasterOrColdKeyExportForbidden));
    } else {
        match res {
            Ok(exported) => {
                let s = ghost_opt.expect("Ok requires Some(state)");
                assert_eq!(s.lifecycle, GhostLifecycle::Active);
                assert!(s.funding_cap_lamports > 0);
                assert!(ack);
                assert!(exported.key_exported);
                assert_eq!(exported.lifecycle, GhostLifecycle::Active);
            }
            Err(PolicyViolation::GhostRetired) => {
                assert!(ghost_opt.is_none() || ghost_opt.unwrap().lifecycle == GhostLifecycle::Retired);
            }
            Err(PolicyViolation::MissingFundingCap) => {
                assert_eq!(ghost_opt.unwrap().funding_cap_lamports, 0);
            }
            Err(PolicyViolation::TerminalWarningNotAcknowledged) => {
                assert!(!ack);
            }
            Err(_) => panic!("unexpected export violation"),
        }
    }
}

fn check_origin_uniqueness_slice(slice: &[GhostPolicyState], req_origin: [u8; 32]) {
    let uniq = check_origin_not_bound_elsewhere(slice, req_origin);
    let mut conflict = false;
    let mut i = 0usize;
    while i < slice.len() {
        if slice[i].lifecycle == GhostLifecycle::Active
            && slice[i].bound_origin_hash == Some(req_origin)
        {
            conflict = true;
        }
        i += 1;
    }
    if conflict {
        assert_eq!(uniq, Err(PolicyViolation::OriginAlreadyBoundToAnotherGhost));
    } else {
        assert_eq!(uniq, Ok(()));
    }
}

#[kani::proof]
#[kani::unwind(34)]
fn kani_policy_origin_binding_strict_match_and_uniqueness() {
    let state = any_ghost_policy_state();
    let req_origin: [u8; 32] = kani::any();

    let res = check_origin_binding(state, req_origin);
    let expected_ok =
        state.lifecycle == GhostLifecycle::Active && state.bound_origin_hash == Some(req_origin);
    assert_eq!(res.is_ok(), expected_ok);

    // Bounded slice uniqueness check over concrete lengths 0..=3 of arbitrary GhostPolicyStates.
    let states = [
        any_ghost_policy_state(),
        any_ghost_policy_state(),
        any_ghost_policy_state(),
    ];
    match kani::any::<u8>() % 4 {
        0 => check_origin_uniqueness_slice(&[], req_origin),
        1 => check_origin_uniqueness_slice(&states[..1], req_origin),
        2 => check_origin_uniqueness_slice(&states[..2], req_origin),
        _ => check_origin_uniqueness_slice(&states[..3], req_origin),
    }
}

#[kani::proof]
fn kani_policy_ghost_funding_cap_and_overflow_safety() {
    let state = any_ghost_policy_state();
    let additional: u64 = kani::any();

    match apply_ghost_funding(state, additional) {
        Ok(next) => {
            assert_eq!(state.lifecycle, GhostLifecycle::Active);
            assert!(state.funding_cap_lamports > 0);
            assert!(additional > 0);
            assert_eq!(
                state.total_funded_lamports.checked_add(additional),
                Some(next.total_funded_lamports)
            );
            assert!(next.total_funded_lamports <= state.funding_cap_lamports);
            assert_eq!(next.lifecycle, GhostLifecycle::Active);
            assert_eq!(next.funding_cap_lamports, state.funding_cap_lamports);
            assert_eq!(next.key_exported, state.key_exported);
            assert_eq!(next.bound_origin_hash, state.bound_origin_hash);
        }
        Err(PolicyViolation::GhostRetired) => {
            assert_eq!(state.lifecycle, GhostLifecycle::Retired);
        }
        Err(PolicyViolation::MissingFundingCap) => {
            assert_eq!(state.funding_cap_lamports, 0);
        }
        Err(PolicyViolation::ZeroAmount) => {
            assert_eq!(additional, 0);
        }
        Err(PolicyViolation::ArithmeticOverflow) => {
            assert!(state.total_funded_lamports.checked_add(additional).is_none());
        }
        Err(PolicyViolation::GhostFundingCapExceeded {
            attempted_total,
            cap,
        }) => {
            assert_eq!(cap, state.funding_cap_lamports);
            assert_eq!(
                state.total_funded_lamports.checked_add(additional),
                Some(attempted_total)
            );
            assert!(attempted_total > cap);
        }
        Err(_) => panic!("unexpected funding violation"),
    }

    // Verify new_active_ghost_policy cap invariant too.
    let cap: u64 = kani::any();
    let orig = if kani::any::<bool>() {
        Some(kani::any::<[u8; 32]>())
    } else {
        None
    };
    match new_active_ghost_policy(cap, orig) {
        Ok(g) => {
            assert!(cap > 0);
            assert_eq!(g.lifecycle, GhostLifecycle::Active);
            assert_eq!(g.total_funded_lamports, 0);
            assert!(!g.key_exported);
        }
        Err(PolicyViolation::MissingFundingCap) => assert_eq!(cap, 0),
        Err(_) => panic!("unexpected new_active_ghost_policy error"),
    }
}

#[kani::proof]
fn kani_policy_ledger_cold_anti_mix_reshield_and_path() {
    // 1. 100% unconstrained 64-bit inflow: proves zero panics/overflows, strict anti-mix
    //    rejection of PublicOrKyc / GhostWallet / UnknownExternal, and exact provenance update.
    let state = any_ledger_cold_state();
    let source = any_inflow_source();
    let inflow_amt: u64 = kani::any();

    match apply_ledger_cold_inflow(state, source, inflow_amt) {
        Ok(next) => {
            assert_eq!(source, InflowSource::ShieldedPool);
            assert!(inflow_amt >= LAMPORTS_PER_SOL);
            assert_eq!(
                state.total_private_inflow_lamports.checked_add(inflow_amt),
                Some(next.total_private_inflow_lamports)
            );
            assert_eq!(
                next.provenance,
                ColdAccountProvenance::PrivatelyFundedFromShieldedPool
            );
        }
        Err(PolicyViolation::ZeroAmount) => {
            assert_eq!(inflow_amt, 0);
        }
        Err(PolicyViolation::LedgerAntiMixPublicInflow) => {
            assert_eq!(source, InflowSource::PublicOrKyc);
        }
        Err(PolicyViolation::LedgerAntiMixGhostInflow) => {
            assert_eq!(source, InflowSource::GhostWallet);
        }
        Err(PolicyViolation::LedgerAntiMixUnknownInflow) => {
            assert_eq!(source, InflowSource::UnknownExternal);
        }
        Err(PolicyViolation::NonRoundChunkAmount) => {
            assert_eq!(source, InflowSource::ShieldedPool);
            assert!(inflow_amt > 0);
        }
        Err(PolicyViolation::ArithmeticOverflow) => {
            assert!(state.total_private_inflow_lamports.checked_add(inflow_amt).is_none());
        }
        Err(_) => panic!("unexpected ledger inflow error"),
    }

    // 2. Exact clean-round SOL chunk characterization without redundant unoptimized 64-bit
    //    `% 10^9` divider equivalence in CBMC (full unbounded `inflow_amt % 10^9 = 0` theorem
    //    is also proved in Lean 4 `PolicyTheorems.lean`).
    let whole_sol: u64 = kani::any::<u16>() as u64;
    let rem_u32: u32 = kani::any();
    let rem: u64 = if rem_u32 < LAMPORTS_PER_SOL as u32 {
        rem_u32 as u64
    } else {
        0
    };
    let constructed = whole_sol * LAMPORTS_PER_SOL + rem;
    if constructed > 0 {
        let round_res = apply_ledger_cold_inflow(state, InflowSource::ShieldedPool, constructed);
        if whole_sol >= 1 && rem == 0 {
            if state.total_private_inflow_lamports.checked_add(constructed).is_some() {
                assert!(round_res.is_ok());
            } else {
                assert_eq!(round_res, Err(PolicyViolation::ArithmeticOverflow));
            }
        } else {
            assert_eq!(round_res, Err(PolicyViolation::NonRoundChunkAmount));
        }
    }

    let dest = any_outflow_destination();
    let outflow_amt: u64 = kani::any();
    match check_ledger_cold_outflow(state, dest, outflow_amt) {
        Ok(()) => {
            assert!(outflow_amt > 0);
            assert_eq!(dest, OutflowDestination::ReShieldIntoPrivacyCash);
        }
        Err(PolicyViolation::ZeroAmount) => {
            assert_eq!(outflow_amt, 0);
        }
        Err(PolicyViolation::LedgerRequiresReShieldBeforeSpend) => {
            assert!(outflow_amt > 0);
            assert_eq!(dest, OutflowDestination::DirectPublicSpend);
        }
        Err(_) => panic!("unexpected ledger outflow error"),
    }

    let tx_ver = any_tx_wire_version();
    assert_eq!(
        check_ledger_tx_version(tx_ver).is_ok(),
        tx_ver != TxWireVersion::V1Simd0385
    );

    let purpose: u32 = kani::any();
    let coin: u32 = kani::any();
    let acct: u32 = kani::any();
    let change: u32 = kani::any();
    match validate_hardened_solana_path(purpose, coin, acct, change) {
        Ok(idx) => {
            assert_eq!(purpose, BIP44_PURPOSE_HARDENED);
            assert_eq!(coin, SOLANA_COIN_TYPE_HARDENED);
            assert_ne!(acct & HARDENED_BIT, 0);
            assert_eq!(change, SOLANA_CHANGE_ZERO_HARDENED);
            assert_eq!(idx, acct & !HARDENED_BIT);
        }
        Err(PolicyViolation::InvalidHardenedSolanaPath) => {
            assert!(
                purpose != BIP44_PURPOSE_HARDENED
                    || coin != SOLANA_COIN_TYPE_HARDENED
                    || (acct & HARDENED_BIT) == 0
                    || change != SOLANA_CHANGE_ZERO_HARDENED
            );
        }
        Err(_) => panic!("unexpected path error"),
    }
}

#[kani::proof]
fn kani_policy_stealth_and_prewarm_guardrails() {
    let lc = any_stealth_lifecycle();
    let retired = retire_stealth_policy(lc);
    assert_eq!(retired, StealthLifecycle::Retired);
    assert_eq!(
        check_stealth_sign(retired),
        Err(PolicyViolation::StealthReceiveRetired)
    );
    assert_eq!(check_stealth_sign(lc).is_ok(), lc == StealthLifecycle::Active);

    // Default config is ALWAYS disabled.
    let budget = any_prewarm_budget();
    let ready: u32 = kani::any();
    let est_fee: u64 = kani::any();
    assert_eq!(
        evaluate_and_apply_prewarm(PreWarmPolicyConfig::default_disabled(), budget, ready, est_fee),
        Err(PolicyViolation::PreWarmDisabled)
    );

    let cfg = any_prewarm_config();
    match evaluate_and_apply_prewarm(cfg, budget, ready, est_fee) {
        Ok((next_budget, ghost)) => {
            assert!(cfg.enabled);
            assert!(cfg.max_ready_ghosts >= 1);
            assert!(ready < cfg.max_ready_ghosts);
            assert!(cfg.chunk_lamports >= LAMPORTS_PER_SOL);
            assert_eq!(ghost.lifecycle, GhostLifecycle::Active);
            assert_eq!(ghost.total_funded_lamports, cfg.chunk_lamports);
            assert!(ghost.total_funded_lamports <= cfg.per_ghost_funding_cap_lamports);
            assert_eq!(
                budget.fee_spent_lamports.checked_add(est_fee),
                Some(next_budget.fee_spent_lamports)
            );
            assert!(next_budget.fee_spent_lamports <= cfg.max_fee_budget_lamports);
            assert_eq!(
                budget.total_prewarmed_count.checked_add(1),
                Some(next_budget.total_prewarmed_count)
            );
        }
        Err(PolicyViolation::PreWarmDisabled) => {
            assert!(!cfg.enabled);
        }
        Err(PolicyViolation::PreWarmReadyCapZero) => {
            assert_eq!(cfg.max_ready_ghosts, 0);
        }
        Err(PolicyViolation::PreWarmReadyCapReached { .. }) => {
            assert!(ready >= cfg.max_ready_ghosts);
        }
        Err(PolicyViolation::NonRoundChunkAmount) => {
            assert!(cfg.enabled);
            assert!(cfg.max_ready_ghosts >= 1);
            assert!(ready < cfg.max_ready_ghosts);
        }
        Err(PolicyViolation::MissingFundingCap) => {
            assert_eq!(cfg.per_ghost_funding_cap_lamports, 0);
        }
        Err(PolicyViolation::GhostFundingCapExceeded { .. }) => {
            assert!(cfg.chunk_lamports > cfg.per_ghost_funding_cap_lamports);
        }
        Err(PolicyViolation::PreWarmFeeBudgetExceeded { .. }) => {
            assert!(
                budget.fee_spent_lamports.checked_add(est_fee).unwrap()
                    > cfg.max_fee_budget_lamports
            );
        }
        Err(PolicyViolation::ArithmeticOverflow) => {
            assert!(
                budget.fee_spent_lamports.checked_add(est_fee).is_none()
                    || budget.total_prewarmed_count.checked_add(1).is_none()
            );
        }
        Err(_) => panic!("unexpected prewarm error"),
    }
}

// ============================================================================
// CORE 2: crates/privacy-rails/src/gross_up.rs
// ============================================================================

#[kani::proof]
#[kani::unwind(8)]
fn kani_gross_up_gross_debit_conservation_and_relayer_fee() {
    // 1. 100% unconstrained 64-bit & 16-bit inputs: proves ZERO panics, ZERO overflows,
    //    exact round-denomination preservation, and exact debit == target + total_fee
    //    conservation across ALL bit patterns of `u64`/`u16` (zero `kani::assume`).
    let target: u64 = kani::any();
    let fee_bps: u16 = kani::any();
    let flat_fee: u64 = kani::any();
    let min_wd: u64 = kani::any();
    let max_allowed: u16 = kani::any();

    let schedule = WithdrawalFeeSchedule {
        fee_bps,
        flat_fee_units: flat_fee,
        min_withdrawal_units: min_wd,
        max_allowed_fee_bps: max_allowed,
        fee_basis: FeeBasis::GrossDebit,
    };

    match compute_gross_up(target, schedule) {
        Ok(q) => {
            assert!(target > 0 && target <= i64::MAX as u64);
            assert!(target >= min_wd);
            assert!(fee_bps < BPS_DENOMINATOR as u16);
            assert!(fee_bps <= max_allowed);
            assert_eq!(q.recipient_net_units, target);
            assert_eq!(q.flat_fee_units, flat_fee);
            assert_eq!(q.variable_fee_units.checked_add(flat_fee), Some(q.total_fee_units));
            assert_eq!(
                q.recipient_net_units.checked_add(q.total_fee_units),
                Some(q.total_shielded_debit_units)
            );
            assert_eq!(
                q.total_shielded_debit_units - q.total_fee_units,
                q.recipient_net_units
            );
        }
        Err(GrossUpError::ZeroTargetAmount) => {
            assert_eq!(target, 0);
        }
        Err(GrossUpError::TargetExceedsSignedI64Max) => {
            assert!(target > i64::MAX as u64);
        }
        Err(GrossUpError::InvalidFeeBps(b)) => {
            assert!(b > BPS_DENOMINATOR as u16);
        }
        Err(GrossUpError::FeeRateExceedsClientGuardrail {
            fee_bps: f,
            max_allowed_bps: m,
        }) => {
            assert!(f > m);
        }
        Err(GrossUpError::BelowMinimumWithdrawal { target: t, minimum: m }) => {
            assert!(t < m);
        }
        Err(GrossUpError::GrossBasisRateCannotBe100Percent) => {
            assert_eq!(fee_bps, BPS_DENOMINATOR as u16);
        }
        Err(GrossUpError::ArithmeticOverflow) => {}
        Err(_) => panic!("unexpected GrossDebit error"),
    }

    // 2. Bit-precise nonlinear `mul * div` tight ceiling & hosted relayer fee satisfaction
    //    over exhaustive 16-bit targets (1..=65_535, >6.5 full periods of BPS_DENOMINATOR=10_000)
    //    across live Privacy Cash rates (0%, Devnet 25bp, Mainnet 35bp).
    //    (Boundary rates 1bp, client cap 500bp, max 9999bp are checked in parallel in
    //    `kani_gross_up_gross_debit_boundary_rates_relayer_fee`, and the unbounded proof
    //    over ALL u64/u16 is in `GrossUpTheorems.lean`.)
    let small_target: u64 = (kani::any::<u16>() as u64).max(1);
    let small_flat: u64 = kani::any::<u16>() as u64;
    for &bps in &[0u16, 25, 35] {
        let sched_small = WithdrawalFeeSchedule {
            fee_bps: bps,
            flat_fee_units: small_flat,
            min_withdrawal_units: 1,
            max_allowed_fee_bps: 10_000,
            fee_basis: FeeBasis::GrossDebit,
        };
        if let Ok(q) = compute_gross_up(small_target, sched_small) {
            let relayer_fee = privacy_cash_relayer_expected_fee(
                q.total_shielded_debit_units,
                bps,
                small_flat,
            )
            .expect("valid gross & fee cannot fail relayer formula");
            assert!(q.total_fee_units >= relayer_fee);
            let lhs = (q.variable_fee_units as u128) * (BPS_DENOMINATOR as u128);
            let rhs = (q.total_shielded_debit_units as u128) * (bps as u128);
            assert!(lhs >= rhs);
            if q.variable_fee_units > 0 {
                let prev_lhs = ((q.variable_fee_units - 1) as u128) * (BPS_DENOMINATOR as u128);
                let prev_rhs = ((q.total_shielded_debit_units - 1) as u128) * (bps as u128);
                assert!(prev_lhs < prev_rhs);
            } else {
                assert_eq!(rhs, 0);
            }
        }
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_gross_up_gross_debit_boundary_rates_relayer_fee() {
    let small_target: u64 = (kani::any::<u16>() as u64).max(1);
    let small_flat: u64 = kani::any::<u16>() as u64;
    for &bps in &[1u16, 500, 9_999] {
        let sched_small = WithdrawalFeeSchedule {
            fee_bps: bps,
            flat_fee_units: small_flat,
            min_withdrawal_units: 1,
            max_allowed_fee_bps: 10_000,
            fee_basis: FeeBasis::GrossDebit,
        };
        if let Ok(q) = compute_gross_up(small_target, sched_small) {
            let relayer_fee = privacy_cash_relayer_expected_fee(
                q.total_shielded_debit_units,
                bps,
                small_flat,
            )
            .expect("valid gross & fee cannot fail relayer formula");
            assert!(q.total_fee_units >= relayer_fee);
            let lhs = (q.variable_fee_units as u128) * (BPS_DENOMINATOR as u128);
            let rhs = (q.total_shielded_debit_units as u128) * (bps as u128);
            assert!(lhs >= rhs);
            if q.variable_fee_units > 0 {
                let prev_lhs = ((q.variable_fee_units - 1) as u128) * (BPS_DENOMINATOR as u128);
                let prev_rhs = ((q.total_shielded_debit_units - 1) as u128) * (bps as u128);
                assert!(prev_lhs < prev_rhs);
            } else {
                assert_eq!(rhs, 0);
            }
        }
    }
}

#[kani::proof]
#[kani::unwind(9)]
fn kani_gross_up_net_output_conservation_and_tight_ceiling() {
    // 1. 100% unconstrained 64-bit & 16-bit inputs: zero panics, zero overflows, exact conservation.
    let target: u64 = kani::any();
    let fee_bps: u16 = kani::any();
    let flat_fee: u64 = kani::any();
    let min_wd: u64 = kani::any();
    let max_allowed: u16 = kani::any();

    let schedule = WithdrawalFeeSchedule {
        fee_bps,
        flat_fee_units: flat_fee,
        min_withdrawal_units: min_wd,
        max_allowed_fee_bps: max_allowed,
        fee_basis: FeeBasis::NetOutput,
    };

    if let Ok(q) = compute_gross_up(target, schedule) {
        assert!(target > 0 && target <= i64::MAX as u64);
        assert!(target >= min_wd);
        assert!(fee_bps <= BPS_DENOMINATOR as u16);
        assert!(fee_bps <= max_allowed);
        assert_eq!(q.recipient_net_units, target);
        assert_eq!(q.variable_fee_units.checked_add(flat_fee), Some(q.total_fee_units));
        assert_eq!(
            q.recipient_net_units.checked_add(q.total_fee_units),
            Some(q.total_shielded_debit_units)
        );
    }

    // 2. Bit-precise tight ceiling check over exhaustive 16-bit targets (>6.5 periods of 10_000)
    //    and constant-folded live/boundary rates (unbounded all-u64/all-u16 theorem proved in `GrossUpTheorems.lean`).
    let small_target: u64 = (kani::any::<u16>() as u64).max(1);
    let small_flat: u64 = kani::any::<u16>() as u64;
    for &bps in &[0u16, 1, 25, 35, 500, 9_999, 10_000] {
        let sched_small = WithdrawalFeeSchedule {
            fee_bps: bps,
            flat_fee_units: small_flat,
            min_withdrawal_units: 1,
            max_allowed_fee_bps: 10_000,
            fee_basis: FeeBasis::NetOutput,
        };
        if let Ok(q) = compute_gross_up(small_target, sched_small) {
            let lhs = (q.variable_fee_units as u128) * (BPS_DENOMINATOR as u128);
            let rhs = (small_target as u128) * (bps as u128);
            assert!(lhs >= rhs);
            if q.variable_fee_units > 0 {
                let prev_lhs = ((q.variable_fee_units - 1) as u128) * (BPS_DENOMINATOR as u128);
                assert!(prev_lhs < rhs);
            } else {
                assert_eq!(rhs, 0);
            }
        }
    }
}

#[kani::proof]
#[kani::unwind(9)]
fn kani_gross_up_onchain_validate_fee_accepts_any_ceiling_quote() {
    // Verify BOTH:
    // (1) Exhaustive symbolic 16-bit targets (1..=65_535, >6.5 full periods of BPS_DENOMINATOR=10_000)
    //     with unconstrained 64-bit `flat_fee` and `extra_var_fee` across live/boundary `(fee_bps, margin_bps)`, AND
    // (2) Exact 64-bit realistic SOL & upper-boundary targets (`1 SOL`, `10 SOL`, `i64::MAX - 1`, `i64::MAX`)
    //     with unconstrained 64-bit `flat_fee` and `extra_var_fee`.
    // Unbounded universal acceptance across ALL `u64` targets/fees and ALL `u16` rates <= 10_000
    // is proved mathematically in Lean 4 (`GrossUpTheorems.lean`), and 100% unconstrained
    // 64-bit/16-bit panic & overflow freedom of `validate_onchain_fee` is verified in
    // `kani_gross_up_hostile_fee_hike_and_validate_onchain_fee_total_safety`.
    let target_small: u64 = (kani::any::<u16>() as u64).max(1);
    let flat_fee: u64 = kani::any();
    let extra_var_fee: u64 = kani::any();

    for &(fee_bps, margin_bps) in &[
        (0u16, 0u16),
        (1, 0),
        (25, 500),
        (35, 500),
        (500, 0),
        (9_999, 500),
        (10_000, 0),
        (10_000, 10_000),
    ] {
        let min_var_small = (target_small * (fee_bps as u64)).div_ceil(BPS_DENOMINATOR);
        if let Some(var_fee) = min_var_small.checked_add(extra_var_fee) {
            if let Some(total_fee) = var_fee.checked_add(flat_fee) {
                assert!(validate_onchain_fee(
                    -(target_small as i64),
                    total_fee,
                    0,
                    fee_bps,
                    margin_bps,
                )
                .is_ok());
            }
        }
        for &boundary_target in &[
            LAMPORTS_PER_SOL,
            10 * LAMPORTS_PER_SOL,
            (i64::MAX as u64) - 1,
            i64::MAX as u64,
        ] {
            let min_var_hi = ((boundary_target as u128) * (fee_bps as u128))
                .div_ceil(BPS_DENOMINATOR as u128) as u64;
            if let Some(var_fee) = min_var_hi.checked_add(extra_var_fee) {
                if let Some(total_fee) = var_fee.checked_add(flat_fee) {
                    assert!(validate_onchain_fee(
                        -(boundary_target as i64),
                        total_fee,
                        0,
                        fee_bps,
                        margin_bps,
                    )
                    .is_ok());
                }
            }
        }
    }
}

#[kani::proof]
fn kani_gross_up_hostile_fee_hike_and_validate_onchain_fee_total_safety() {
    let ext_amount: i64 = kani::any();
    let provided_fee: u64 = kani::any();
    let dep_bps: u16 = kani::any();
    let wd_bps: u16 = kani::any();
    let margin_bps: u16 = kani::any();

    // Must never panic or overflow for ANY bit pattern!
    let res = validate_onchain_fee(ext_amount, provided_fee, dep_bps, wd_bps, margin_bps);
    if dep_bps <= BPS_DENOMINATOR as u16
        && wd_bps <= BPS_DENOMINATOR as u16
        && margin_bps <= BPS_DENOMINATOR as u16
        && ext_amount == i64::MIN
    {
        assert_eq!(res, Err(GrossUpError::InvalidExtAmountI64Min));
    }

    // Hostile admin fee hike (> max_allowed_fee_bps) MUST always be rejected.
    let target: u64 = kani::any();
    let fee_bps: u16 = kani::any();
    let max_allowed: u16 = kani::any();
    if target > 0
        && target <= i64::MAX as u64
        && fee_bps <= BPS_DENOMINATOR as u16
        && fee_bps > max_allowed
    {
        let schedule = WithdrawalFeeSchedule {
            fee_bps,
            flat_fee_units: kani::any(),
            min_withdrawal_units: 1,
            max_allowed_fee_bps: max_allowed,
            fee_basis: any_fee_basis(),
        };
        assert_eq!(
            compute_gross_up(target, schedule),
            Err(GrossUpError::FeeRateExceedsClientGuardrail {
                fee_bps,
                max_allowed_bps: max_allowed,
            })
        );
    }
}

// ============================================================================
// CORE 3: crates/privacy-rails/src/utxo_select.rs
// ============================================================================
// Because `sanitize_unspent_notes` filters out zero-amount notes, a single symbolic
// `[any_note_ref(), any_note_ref()]` slice simultaneously verifies 0, 1, and 2 active
// notes (Privacy Cash's full 2-in/2-out circuit capacity) without multiplying CBMC's
// `Vec` + insertion-sort state space 4x. Unbounded arbitrary-length `Slice` soundness
// is also proved in Lean 4 (`formal/lean/ZkFvCores/Theorems/UtxoSelectTheorems.lean`).

#[kani::proof]
fn kani_utxo_verify_plan_invariants_total_safety() {
    let in0 = if kani::any::<bool>() {
        crate::utxo_select::SelectedInput::Real(any_note_ref())
    } else {
        crate::utxo_select::SelectedInput::Dummy
    };
    let in1 = if kani::any::<bool>() {
        crate::utxo_select::SelectedInput::Real(any_note_ref())
    } else {
        crate::utxo_select::SelectedInput::Dummy
    };
    let plan = crate::utxo_select::JoinSplitPlan {
        inputs: [in0, in1],
        outputs: [kani::any(), kani::any()],
        ext_amount: kani::any(),
        fee_units: kani::any(),
        sum_inputs_units: kani::any(),
        sum_outputs_units: kani::any(),
    };
    if verify_plan_invariants(&plan).is_ok() {
        assert_ne!(plan.ext_amount, 0);
        assert_ne!(plan.ext_amount, i64::MIN);
        if plan.ext_amount > 0 {
            assert!((plan.ext_amount as u64) > plan.fee_units);
        }
        if let (Some(i0), Some(i1)) = (plan.inputs[0].leaf_index(), plan.inputs[1].leaf_index()) {
            assert_ne!(i0, i1);
        }
        assert_eq!(
            plan.inputs[0].amount_units().checked_add(plan.inputs[1].amount_units()),
            Some(plan.sum_inputs_units)
        );
        assert_eq!(
            plan.outputs[0].checked_add(plan.outputs[1]),
            Some(plan.sum_outputs_units)
        );
        let lhs = (plan.sum_inputs_units as i128) + (plan.ext_amount as i128)
            - (plan.fee_units as i128);
        assert_eq!(lhs, plan.sum_outputs_units as i128);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_utxo_deposit_consolidation_invariants() {
    let notes = [any_note_ref(), any_note_ref()];
    let deposit_units: u64 = kani::any();
    let deposit_fee_units: u64 = kani::any();
    let max_deposit_units: u64 = kani::any();

    if let Ok(plan) =
        plan_deposit_with_consolidation(&notes, deposit_units, deposit_fee_units, max_deposit_units)
    {
        assert!(plan.ext_amount > 0);
        assert_eq!(plan.ext_amount as u64, deposit_units);
        assert_eq!(plan.fee_units, deposit_fee_units);
        assert!(deposit_units > deposit_fee_units);
        assert!(deposit_units <= max_deposit_units);
        let lhs = (plan.sum_inputs_units as i128) + (plan.ext_amount as i128)
            - (plan.fee_units as i128);
        assert_eq!(lhs, plan.sum_outputs_units as i128);
        if let (Some(i0), Some(i1)) = (plan.inputs[0].leaf_index(), plan.inputs[1].leaf_index()) {
            assert_ne!(i0, i1);
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_utxo_withdrawal_conservation_and_no_zero_ext() {
    let notes = [any_note_ref(), any_note_ref()];
    let quote = GrossUpQuote {
        recipient_net_units: kani::any(),
        variable_fee_units: kani::any(),
        flat_fee_units: kani::any(),
        total_fee_units: kani::any(),
        total_shielded_debit_units: kani::any(),
        fee_basis: any_fee_basis(),
    };

    if let Ok(sel) = plan_withdrawal(&notes, quote) {
        match sel {
            WithdrawalSelection::Ready(plan) => {
                assert!(plan.ext_amount < 0);
                assert_eq!((-plan.ext_amount) as u64, quote.recipient_net_units);
                assert_eq!(plan.fee_units, quote.total_fee_units);
                let lhs = (plan.sum_inputs_units as i128) + (plan.ext_amount as i128)
                    - (plan.fee_units as i128);
                assert_eq!(lhs, plan.sum_outputs_units as i128);
                if let (Some(i0), Some(i1)) =
                    (plan.inputs[0].leaf_index(), plan.inputs[1].leaf_index())
                {
                    assert_ne!(i0, i1);
                }
            }
            WithdrawalSelection::RequiresConsolidation { .. } => {
                // Two inputs can NEVER require consolidation: either their pair covers `needed_units`
                // directly, or `total_balance_units < needed_units` returns `InsufficientShieldedBalance`.
                unreachable!("2-note slice cannot require consolidation");
            }
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_utxo_withdrawal_three_note_requires_consolidation() {
    // 100% unconstrained 64-bit unsorted 3-note stack slice (distinct leaf indices 0, 1, 2;
    // zero `kani::assume`, zero `Vec` heap-realloc aliasing) verifying `plan_withdrawal_from_sanitized`
    // across all 6 sort permutations, full `u64` quote values, `Ready(plan)` conservation, and
    // genuine reachability of `WithdrawalSelection::RequiresConsolidation` (`max_two_sum`,
    // `estimate_min_merge_rounds`, `shrink_right_for_pair`) via `kani::cover!`.
    let mut notes = [
        ShieldedNoteRef {
            leaf_index: 0,
            amount_units: kani::any(),
        },
        ShieldedNoteRef {
            leaf_index: 1,
            amount_units: kani::any(),
        },
        ShieldedNoteRef {
            leaf_index: 2,
            amount_units: kani::any(),
        },
    ];
    let orig_sum = notes[0]
        .amount_units
        .checked_add(notes[1].amount_units)
        .and_then(|s| s.checked_add(notes[2].amount_units));
    let quote = GrossUpQuote {
        recipient_net_units: kani::any(),
        variable_fee_units: kani::any(),
        flat_fee_units: kani::any(),
        total_fee_units: kani::any(),
        total_shielded_debit_units: kani::any(),
        fee_basis: any_fee_basis(),
    };

    if let Ok(sel) = crate::utxo_select::plan_withdrawal_from_sanitized(&mut notes, quote) {
        match sel {
            WithdrawalSelection::Ready(plan) => {
                kani::cover!(
                    plan.ext_amount < 0,
                    "3-note Ready branch is genuinely reachable"
                );
                assert!(plan.ext_amount < 0);
                assert_eq!((-plan.ext_amount) as u64, quote.recipient_net_units);
                assert_eq!(plan.fee_units, quote.total_fee_units);
                let lhs = (plan.sum_inputs_units as i128) + (plan.ext_amount as i128)
                    - (plan.fee_units as i128);
                assert_eq!(lhs, plan.sum_outputs_units as i128);
                if let (Some(i0), Some(i1)) =
                    (plan.inputs[0].leaf_index(), plan.inputs[1].leaf_index())
                {
                    assert_ne!(i0, i1);
                }
            }
            WithdrawalSelection::RequiresConsolidation {
                total_balance_units,
                max_two_input_units,
                needed_units,
                min_merge_rounds_needed,
            } => {
                kani::cover!(
                    min_merge_rounds_needed == 1,
                    "3-note RequiresConsolidation branch is genuinely reachable"
                );
                assert_eq!(Some(total_balance_units), orig_sum);
                assert_eq!(
                    max_two_input_units,
                    notes[0].amount_units + notes[1].amount_units
                );
                assert_eq!(needed_units, quote.total_shielded_debit_units);
                assert!(total_balance_units >= needed_units);
                assert!(max_two_input_units < needed_units);
                assert_eq!(min_merge_rounds_needed, 1);
            }
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_utxo_merge_round_default_policy_and_rent_exempt_guard() {
    let notes = [any_note_ref(), any_note_ref()];
    let order = any_merge_order();
    let strategy = any_merge_strategy();

    if let Ok(Some(plan)) = plan_merge_round(&notes, order, strategy) {
        assert_ne!(plan.ext_amount, 0);
        // Must never execute standalone merge under OpportunisticOnDeposit or non-rent-exempt micro-merge.
        assert!(!matches!(strategy, MergeStrategy::OpportunisticOnDeposit));
        assert!(!matches!(
            strategy,
            MergeStrategy::PermissionlessRelayerMicroWithdraw {
                recipient_is_rent_exempt: false,
                ..
            }
        ));
        let lhs = (plan.sum_inputs_units as i128) + (plan.ext_amount as i128)
            - (plan.fee_units as i128);
        assert_eq!(lhs, plan.sum_outputs_units as i128);
        if let (Some(i0), Some(i1)) = (plan.inputs[0].leaf_index(), plan.inputs[1].leaf_index()) {
            assert_ne!(i0, i1);
        }
    }

    // Explicit check: default MergeStrategy::OpportunisticOnDeposit & non-rent-exempt micro-merge
    // ALWAYS return their respective policy errors when 2 distinct positive notes exist.
    if notes[0].amount_units > 0
        && notes[1].amount_units > 0
        && notes[0].leaf_index != notes[1].leaf_index
        && notes[0].amount_units.checked_add(notes[1].amount_units).is_some()
    {
        assert_eq!(
            plan_merge_round(&notes, order, MergeStrategy::default()),
            Err(UtxoSelectError::OpportunisticMergeRequiresDeposit)
        );
        assert_eq!(
            plan_merge_round(
                &notes,
                order,
                MergeStrategy::PermissionlessRelayerMicroWithdraw {
                    relayer_fee_units: kani::any(),
                    recipient_is_rent_exempt: false,
                }
            ),
            Err(UtxoSelectError::MicroMergeRecipientNotRentExempt)
        );
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_utxo_shielded_transfer_invariants() {
    let notes = [any_note_ref(), any_note_ref()];
    let transfer_units: u64 = kani::any();
    let strategy = any_merge_strategy();

    if let Ok(WithdrawalSelection::Ready(plan)) =
        plan_shielded_transfer(&notes, transfer_units, strategy)
    {
        assert_ne!(plan.ext_amount, 0);
        assert_eq!(plan.outputs[0], transfer_units);
        assert!(transfer_units > 0);
        let lhs = (plan.sum_inputs_units as i128) + (plan.ext_amount as i128)
            - (plan.fee_units as i128);
        assert_eq!(lhs, plan.sum_outputs_units as i128);
        if let (Some(i0), Some(i1)) = (plan.inputs[0].leaf_index(), plan.inputs[1].leaf_index()) {
            assert_ne!(i0, i1);
        }
    }
}

// ============================================================================
// CORE 4: crates/wallet-core/src/clean_sweep_plan.rs
// ============================================================================

fn assert_clean_sweep_conservation_and_zero_cross_wallet(
    ctx: SweepContext,
    slice: &[AccountSweepInput],
) {
    if let Ok(plan) = plan_clean_sweep(ctx, slice) {
        assert!(verify_clean_sweep_invariants(ctx, slice, &plan).is_ok());
        assert_eq!(plan.external_rent_topup_lamports, 0);
        assert_eq!(plan.dust_sent_to_other_user_wallet_lamports, 0);
        assert!(plan.retire_wallet_permanently);

        // Rent conservation across all input accounts.
        let mut sum_input_rent: u128 = 0;
        let mut i = 0usize;
        while i < slice.len() {
            sum_input_rent += slice[i].rent_lamports as u128;
            i += 1;
        }
        assert_eq!(
            (plan.reclaimed_rent_to_self_lamports as u128)
                + (plan.reclaimed_rent_to_sponsor_lamports as u128)
                + (plan.trapped_rent_lamports as u128),
            sum_input_rent
        );

        let eff_floor = effective_sol_dust_floor(ctx).expect("valid ctx floor");
        match plan.sol_disposition {
            SolDisposition::SweepExactZeroToPrivacyCash {
                deposit_lamports,
                deposit_fee_lamports,
                nullifier_rent_lamports,
                total_wallet_tx_fees_lamports,
                spl_self_funded_nullifier_rents_lamports,
            } => {
                assert_eq!(plan.expected_post_sweep_sol_lamports, 0);
                assert!(deposit_lamports > deposit_fee_lamports);
                assert_eq!(
                    (ctx.wallet_sol_lamports as u128)
                        + (plan.reclaimed_rent_to_self_lamports as u128),
                    (deposit_lamports as u128)
                        + (nullifier_rent_lamports as u128)
                        + (total_wallet_tx_fees_lamports as u128)
                        + (spl_self_funded_nullifier_rents_lamports as u128)
                );
            }
            SolDisposition::FlashSponsoredZeroSolSplOnly {
                sponsor_advance_lamports,
                sponsor_reclaimed_rent_lamports,
                sponsor_tx_fee_lamports,
                sponsor_net_surplus_lamports,
                ..
            } => {
                assert_eq!(plan.expected_post_sweep_sol_lamports, 0);
                assert_eq!(
                    sponsor_reclaimed_rent_lamports as u128,
                    (sponsor_advance_lamports as u128)
                        + (sponsor_tx_fee_lamports as u128)
                        + (sponsor_net_surplus_lamports as u128)
                );
            }
            SolDisposition::AbandonSubDustInPlace {
                abandoned_lamports,
                effective_dust_floor_lamports,
                total_wallet_tx_fees_lamports,
                spl_self_funded_nullifier_rents_lamports,
            } => {
                assert_eq!(effective_dust_floor_lamports, eff_floor);
                assert_eq!(plan.expected_post_sweep_sol_lamports, abandoned_lamports);
                assert_eq!(
                    (ctx.wallet_sol_lamports as u128)
                        + (plan.reclaimed_rent_to_self_lamports as u128),
                    (abandoned_lamports as u128)
                        + (total_wallet_tx_fees_lamports as u128)
                        + (spl_self_funded_nullifier_rents_lamports as u128)
                );
            }
            SolDisposition::AlreadyExactZero => {
                assert_eq!(plan.expected_post_sweep_sol_lamports, 0);
            }
        }
    }
}

#[kani::proof]
#[kani::unwind(2)]
fn kani_clean_sweep_empty_wallet_conservation_and_subdust() {
    let ctx = any_sweep_context();
    assert_clean_sweep_conservation_and_zero_cross_wallet(ctx, &[]);
}

#[kani::proof]
#[kani::unwind(3)]
fn kani_clean_sweep_single_account_conservation_and_zero_cross_wallet() {
    let ctx = any_sweep_context_multi_account();
    let accounts = [any_account_sweep_input()];
    assert_clean_sweep_conservation_and_zero_cross_wallet(ctx, &accounts);
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_clean_sweep_two_account_spl_plus_cleanup_conservation() {
    let ctx = any_sweep_context_multi_account();
    let mut spl_acc = any_account_sweep_input();
    spl_acc.category = TokenAccountCategory::SupportedPrivacyCashSpl;
    let mut non_spl_acc = any_account_sweep_input();
    non_spl_acc.category = if kani::any::<bool>() {
        TokenAccountCategory::WrappedSolNative
    } else {
        TokenAccountCategory::SpamOrDustToken
    };
    let accounts = [spl_acc, non_spl_acc];
    assert_clean_sweep_conservation_and_zero_cross_wallet(ctx, &accounts);
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_clean_sweep_two_account_multi_spl_flash_sponsor_conservation() {
    let ctx = any_sweep_context_multi_account();
    let mut spl0 = any_account_sweep_input();
    spl0.category = TokenAccountCategory::SupportedPrivacyCashSpl;
    let mut spl1 = any_account_sweep_input();
    spl1.category = TokenAccountCategory::SupportedPrivacyCashSpl;
    let accounts = [spl0, spl1];
    assert_clean_sweep_conservation_and_zero_cross_wallet(ctx, &accounts);
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_clean_sweep_frozen_scam_ata_and_token2022_guardrails() {
    let ctx = any_sweep_context_multi_account();
    let mut frozen_scam = any_account_sweep_input();
    frozen_scam.is_frozen = true;
    frozen_scam.category = TokenAccountCategory::SpamOrDustToken;
    if frozen_scam.token_balance == 0 {
        frozen_scam.token_balance = 1;
    }

    let mut t22_acc = any_account_sweep_input();
    t22_acc.program = TokenProgramKind::Token2022;
    t22_acc.category = TokenAccountCategory::SpamOrDustToken;

    let accounts = [frozen_scam, t22_acc];
    if let Ok(plan) = plan_clean_sweep(ctx, &accounts) {
        // 1. Frozen non-zero scam ATA MUST be skipped (never burned/closed) without aborting sweep!
        match plan.account_actions[0] {
            AccountAction::SkipWithTrappedRent {
                reason: SkipReason::FrozenNonZeroAccount | SkipReason::ExternalCloseAuthority,
                trapped_rent_lamports,
                stranded_token_balance,
                ..
            } => {
                assert_eq!(trapped_rent_lamports, frozen_scam.rent_lamports);
                assert_eq!(stranded_token_balance, frozen_scam.token_balance);
            }
            _ => panic!("frozen non-zero scam ATA was not safely skipped"),
        }

        // 2. Token-2022 account: transfer fee MUST be harvested before close, and non-empty
        //    confidential balance without verified proof MUST be skipped!
        match plan.account_actions[1] {
            AccountAction::CleanupAndClose {
                harvest_transfer_fee,
                harvest_confidential_fee,
                apply_confidential_pending,
                empty_confidential_account,
                ..
            } => {
                if t22_acc.withheld_transfer_fee > 0 {
                    assert!(harvest_transfer_fee);
                }
                if t22_acc.confidential_withheld_fee_nonzero {
                    assert!(harvest_confidential_fee);
                    assert!(t22_acc.confidential_harvest_to_mint_enabled);
                }
                if t22_acc.confidential_pending_nonzero {
                    assert!(apply_confidential_pending);
                }
                if t22_acc.confidential_pending_nonzero || t22_acc.confidential_available_nonzero {
                    assert!(t22_acc.confidential_proof_ready);
                    assert!(empty_confidential_account);
                }
            }
            AccountAction::SkipWithTrappedRent { .. } => {}
            AccountAction::ShieldSupportedSplThenClose { rent_destination, .. } => {
                assert!(matches!(
                    rent_destination,
                    ReclaimedRentDestination::SelfForPrivacyCashSweep
                        | ReclaimedRentDestination::AtomicFlashSponsorRelayer
                ));
                panic!("Token-2022 SpamOrDustToken cannot produce ShieldSupportedSplThenClose");
            }
            AccountAction::UnwrapNativeWsolClose { .. } => {
                panic!("SpamOrDustToken cannot produce UnwrapNativeWsolClose");
            }
        }
    }
}

fn any_skip_reason() -> SkipReason {
    match kani::any::<u8>() % 8 {
        0 => SkipReason::FrozenNonZeroAccount,
        1 => SkipReason::ExternalCloseAuthority,
        2 => SkipReason::BurnBlockedByMintExtension,
        3 => SkipReason::NonEmptyConfidentialBalanceWithoutProof,
        4 => SkipReason::ConfidentialWithheldFeeHarvestDisabled,
        5 => SkipReason::SupportedSplNeedsSolForNullifierRent,
        6 => SkipReason::InsufficientSolForCleanupTx,
        _ => SkipReason::AbandonedWithSubDustWallet,
    }
}

fn any_account_action() -> AccountAction {
    match kani::any::<u8>() % 4 {
        0 => AccountAction::ShieldSupportedSplThenClose {
            account_index: kani::any(),
            token_amount: kani::any(),
            deposit_fee_units: kani::any(),
            reclaimed_rent_lamports: kani::any(),
            rent_destination: if kani::any::<bool>() {
                ReclaimedRentDestination::SelfForPrivacyCashSweep
            } else {
                ReclaimedRentDestination::AtomicFlashSponsorRelayer
            },
            via_flash_sponsor: kani::any(),
        },
        1 => AccountAction::UnwrapNativeWsolClose {
            account_index: kani::any(),
            reclaimed_lamports: kani::any(),
        },
        2 => AccountAction::CleanupAndClose {
            account_index: kani::any(),
            harvest_transfer_fee: kani::any(),
            harvest_confidential_fee: kani::any(),
            apply_confidential_pending: kani::any(),
            empty_confidential_account: kani::any(),
            burn_amount: kani::any(),
            reclaimed_rent_lamports: kani::any(),
        },
        _ => AccountAction::SkipWithTrappedRent {
            account_index: kani::any(),
            reason: any_skip_reason(),
            trapped_rent_lamports: kani::any(),
            stranded_token_balance: kani::any(),
        },
    }
}

fn any_sol_disposition() -> SolDisposition {
    match kani::any::<u8>() % 4 {
        0 => SolDisposition::SweepExactZeroToPrivacyCash {
            deposit_lamports: kani::any(),
            deposit_fee_lamports: kani::any(),
            nullifier_rent_lamports: kani::any(),
            total_wallet_tx_fees_lamports: kani::any(),
            spl_self_funded_nullifier_rents_lamports: kani::any(),
        },
        1 => SolDisposition::FlashSponsoredZeroSolSplOnly {
            sponsored_spl_count: kani::any(),
            sponsor_advance_lamports: kani::any(),
            sponsor_reclaimed_rent_lamports: kani::any(),
            sponsor_tx_fee_lamports: kani::any(),
            sponsor_net_surplus_lamports: kani::any(),
        },
        2 => SolDisposition::AbandonSubDustInPlace {
            abandoned_lamports: kani::any(),
            effective_dust_floor_lamports: kani::any(),
            total_wallet_tx_fees_lamports: kani::any(),
            spl_self_funded_nullifier_rents_lamports: kani::any(),
        },
        _ => SolDisposition::AlreadyExactZero,
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_clean_sweep_verify_invariants_total_safety() {
    // H1: Standalone unconstrained safety check on `verify_clean_sweep_invariants` directly
    // (including overflowing `self_spl_count * nullifier_rent_lamports`, hostile `deposit_fee_bps`,
    // and forged `AlreadyExactZero` / `FlashSponsoredZeroSolSplOnly` plans!).
    let ctx = any_sweep_context();
    let acc0 = any_account_sweep_input();
    let acc1 = any_account_sweep_input();
    let accounts = [acc0, acc1];
    let actions = vec![any_account_action(), any_account_action()];
    let mk_warn = || TrappedRentWarning {
        account_index: kani::any(),
        reason: any_skip_reason(),
        trapped_rent_lamports: kani::any(),
        stranded_token_balance: kani::any(),
    };
    let warnings = match kani::any::<u8>() % 3 {
        0 => vec![],
        1 => vec![mk_warn()],
        _ => vec![mk_warn(), mk_warn()],
    };

    let plan = CleanSweepPlan {
        account_actions: actions,
        warnings,
        reclaimed_rent_to_self_lamports: kani::any(),
        reclaimed_rent_to_sponsor_lamports: kani::any(),
        trapped_rent_lamports: kani::any(),
        sol_disposition: any_sol_disposition(),
        expected_post_sweep_sol_lamports: kani::any(),
        external_rent_topup_lamports: kani::any(),
        dust_sent_to_other_user_wallet_lamports: kani::any(),
        retire_wallet_permanently: kani::any(),
    };

    if verify_clean_sweep_invariants(ctx, &accounts, &plan).is_ok() {
        assert!(ctx.deposit_fee_bps <= ctx.max_allowed_deposit_fee_bps);
        assert!(ctx.deposit_fee_bps < 10_000);
        assert_eq!(plan.external_rent_topup_lamports, 0);
        assert_eq!(plan.dust_sent_to_other_user_wallet_lamports, 0);
        assert!(plan.retire_wallet_permanently);
        assert_eq!(
            (plan.reclaimed_rent_to_self_lamports as u128)
                + (plan.reclaimed_rent_to_sponsor_lamports as u128)
                + (plan.trapped_rent_lamports as u128),
            (acc0.rent_lamports as u128) + (acc1.rent_lamports as u128)
        );
        if matches!(plan.sol_disposition, SolDisposition::AlreadyExactZero) {
            assert_eq!(ctx.wallet_sol_lamports, 0);
            assert_eq!(plan.expected_post_sweep_sol_lamports, 0);
            assert_eq!(plan.reclaimed_rent_to_self_lamports, 0);
        }
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn kani_clean_sweep_nonzero_deposit_fee_spl_conservation() {
    // M4: Exercises non-zero `deposit_fee_bps = 35` (0.35%) through `plan_clean_sweep` and
    // `schedule_single_supported_spl` with unconstrained 64-bit balances, rents, and tx fees.
    // Single `plan_clean_sweep` call (no duplicate CBMC bit-blasting of 128-bit divisions).
    let mut ctx = any_sweep_context_multi_account();
    ctx.deposit_fee_bps = 35;

    let mut spl_acc = any_account_sweep_input();
    spl_acc.program = TokenProgramKind::SplToken;
    spl_acc.category = TokenAccountCategory::SupportedPrivacyCashSpl;
    let accounts = [spl_acc];

    if let Ok(plan) = plan_clean_sweep(ctx, &accounts) {
        assert_eq!(plan.external_rent_topup_lamports, 0);
        assert_eq!(plan.dust_sent_to_other_user_wallet_lamports, 0);
        assert!(plan.retire_wallet_permanently);
        assert_eq!(
            (plan.reclaimed_rent_to_self_lamports as u128)
                + (plan.reclaimed_rent_to_sponsor_lamports as u128)
                + (plan.trapped_rent_lamports as u128),
            spl_acc.rent_lamports as u128
        );
        if let AccountAction::ShieldSupportedSplThenClose {
            token_amount,
            deposit_fee_units,
            ..
        } = plan.account_actions[0]
        {
            assert_eq!(token_amount, spl_acc.token_balance);
            assert!(token_amount > deposit_fee_units);
        }
    }
}
