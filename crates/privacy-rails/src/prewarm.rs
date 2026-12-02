//! Opt-In / User-Budgeted Background Pre-Warming Coordinator.
//!
//! Security & economic guarantees (`AGENTS.md` §3, `VERIFICATION_LOG.md` Step 2B):
//! - **Default OFF** (`PreWarmPolicyConfig::enabled == false`): idle wallets NEVER silently burn
//!   Privacy Cash's `0.35% + 0.006 SOL` withdrawal fee.
//! - Strictly enforces `max_ready_ghosts` (default cap `1`), cumulative `max_fee_budget_lamports`,
//!   exact clean round SOL chunking, and all `policy.rs` Ghost funding-cap guardrails.
//! - Crash-safe ordering: persists the fresh isolated Ghost Compartment key in `.vault` BEFORE
//!   broadcasting the grossed-up relayer withdrawal.

use crate::client::PrivacyCashClient;
use crate::gross_up::GrossUpQuote;
use crate::{RailError, RailTxReceipt, UnshieldRequest};
use zk_wallet_core::policy::{evaluate_and_apply_prewarm, PolicyViolation};
use zk_wallet_core::{GhostCompartment, PreWarmBudgetState, UnlockedVault};

/// Structured result of one opt-in background pre-warming evaluation tick.
#[derive(Debug, Clone)]
pub enum PreWarmTickOutcome {
    /// Pre-warming took zero action (zero RPC/prover calls or zero fee spent) due to an active guardrail.
    Skipped { violation: PolicyViolation },
    /// Pre-warmed one isolated Ghost Compartment with an exact clean round SOL chunk via relayer.
    PreWarmed {
        ghost: Box<GhostCompartment>,
        quote: GrossUpQuote,
        receipt: RailTxReceipt,
        updated_budget: PreWarmBudgetState,
    },
}

/// Runs a single opt-in, user-budgeted pre-warming cycle.
///
/// - When disabled (default) or `current_ready_ghosts >= max_ready_ghosts`, returns
///   `Ok(PreWarmTickOutcome::Skipped { .. })` immediately with **ZERO network or prover calls**.
/// - When enabled and below cap, quotes the exact live Privacy Cash gross-up fee, enforces
///   `policy::evaluate_and_apply_prewarm` against `max_fee_budget_lamports` and `per_ghost_funding_cap_lamports`,
///   persists the new isolated Ghost Compartment in `.vault`, unshields the exact clean round SOL
///   chunk via `relayer_url`, and records the exact fee spent in `.vault`.
pub async fn run_prewarm_cycle_once(
    client: &PrivacyCashClient,
    vault: &mut UnlockedVault,
    relayer_url: &str,
) -> Result<PreWarmTickOutcome, RailError> {
    let cfg = vault.prewarm_config();
    let budget = vault.prewarm_budget();
    let current_ready = vault.count_ready_prewarmed_ghosts();

    // Fast-path zero-I/O checks BEFORE making any RPC/relayer call.
    if !cfg.enabled {
        return Ok(PreWarmTickOutcome::Skipped {
            violation: PolicyViolation::PreWarmDisabled,
        });
    }
    if cfg.max_ready_ghosts == 0 {
        return Ok(PreWarmTickOutcome::Skipped {
            violation: PolicyViolation::PreWarmReadyCapZero,
        });
    }
    if current_ready >= cfg.max_ready_ghosts {
        return Ok(PreWarmTickOutcome::Skipped {
            violation: PolicyViolation::PreWarmReadyCapReached {
                current_ready,
                max_ready: cfg.max_ready_ghosts,
            },
        });
    }

    // Quote live Privacy Cash gross-up fee (`0.35% + 0.006 SOL`) against the EXACT same relayer
    // resolved from `relayer_url` that `unshield_via_relayer_detailed` will submit to.
    let relayer = client.resolve_relayer_by_url(relayer_url)?;
    let quote = client
        .quote_withdrawal("SOL", cfg.chunk_lamports, &relayer)
        .await?;

    // Pure `policy.rs` verification of round chunk, Ghost cap, ready cap, and fee budget ceiling.
    if let Err(violation) =
        evaluate_and_apply_prewarm(cfg, budget, current_ready, quote.total_fee_units)
    {
        return Ok(PreWarmTickOutcome::Skipped { violation });
    }

    // Crash-safe persistence: reserve & write the new independent Ghost key to `.vault` BEFORE broadcast!
    let label = format!("Pre-Warmed Ghost #{}", budget.total_prewarmed_count + 1);
    let reserved_ghost = vault
        .reserve_prewarmed_ghost_compartment(label, quote.total_fee_units)
        .map_err(|e| RailError::Internal(e.to_string()))?;

    let (receipt, actual_quote, _proven) = client
        .unshield_via_relayer_detailed(UnshieldRequest {
            asset_symbol: "SOL".to_string(),
            target_net_units: cfg.chunk_lamports,
            destination_pubkey: reserved_ghost.pubkey,
            relayer_url: relayer_url.to_string(),
        })
        .await?;

    let (funded_ghost, updated_budget) = vault
        .commit_prewarmed_ghost_funding(
            reserved_ghost.id,
            cfg.chunk_lamports,
            actual_quote.total_fee_units,
        )
        .map_err(|e| RailError::Internal(e.to_string()))?;

    Ok(PreWarmTickOutcome::PreWarmed {
        ghost: Box::new(funded_ghost),
        quote: actual_quote,
        receipt,
        updated_budget,
    })
}
