//! Safe Disposable Burner Ghost Private Swap Orchestrator (`Milestone 2.6b`).
//!
//! Routes 0%-fee Solana L1 swaps strictly through Jupiter Swap API V2 (`https://api.jup.ag/swap/v2/*`)
//! over isolated ephemeral Tor circuits (`ArtiTorTransport` / `Mullvad -> Arti Tor`) using disposable
//! burner Ghosts with verified, fail-safe automatic Clean-Sweep & Retire back into the Shielded Vault.
//!
//! Security & Privacy Guarantees:
//! - **ZERO LATET Swap Fee (0%):** Never attaches `referralAccount`, `referralFee`, `feeAccount`, or
//!   `platformFeeBps` to Jupiter requests.
//! - **Strict Lock Hierarchy:** Serializes mutating swaps under `state.tx_execution_lock`, NEVER holds
//!   any `std::sync::Mutex` across `.await` points, and re-verifies `vault_session_epoch` across every
//!   async boundary, right before signing, and inside the lock before retiring any Ghost.
//! - **Strict Pre-Flight Guardrails:** Rejects Devnet cleanly, enforces `policy.rs` Cold Vault anti-mix
//!   and Ghost funding/retirement rules, blocks `ExternalAddress` bypass to vault-owned addresses,
//!   ensures sufficient post-swap SOL for SPL Clean Sweep on Active Ghosts, and verifies local Groth16
//!   prover artifacts BEFORE creating any burner Ghost.
//! - **Strict Pre-Sign `v0` & Instruction Audit:** Inspects every Jupiter transaction via
//!   `zk_native_host::tx_signer::{inspect_tx_for_ghost_signing, inspect_legacy_or_v0_instructions}`:
//!   `<= 1,232 B`, `<= 2` signers, burner is required signer, zero Master/Ledger/other-Ghost signers,
//!   fee-payer matches `gasless`, capped priority fee (`<= 0.025 SOL`), blocks `System::Assign`,
//!   `SplToken::SetAuthority`/`Approve`, `CloseAccount` to non-burner, and excess SOL/SPL drains.
//! - **Zero-Retry Writes & Fail-Safe Recovery:** `POST /swap/v2/execute` and `sendTransaction` have
//!   strictly 0 retries; NEVER permanently deletes/retires a burner Ghost unless swapped outputs are
//!   observed, zero stranded-token warnings exist, expected outputs were shielded, AND every Clean-Sweep
//!   tx signature reaches on-chain `Confirmed` status.

use crate::commands::{best_effort_post_tx_sync, validate_optional_relayer_url};
use crate::state::DesktopAppState;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::Duration;
use tauri::State;
use uuid::Uuid;
use zk_native_host::tx_signer::{
    inspect_legacy_or_v0_instructions, inspect_tx_for_ghost_signing, sign_solana_wire_tx,
};
use zk_net_privacy::{
    CompartmentIsolationKey, JupiterOrderRequest, JupiterOrderResponse, JupiterSwapClient,
    JUPITER_WRAPPED_SOL_MINT, MAX_JUPITER_SLIPPAGE_BPS, MAX_JUPITER_WIRE_TX_BYTES,
};
use zk_privacy_rails::{
    build_system_transfer_ix, compile_and_sign_v0_tx, derive_associated_token_address,
    execute_wallet_clean_sweep_with_signer, resolve_asset_by_symbol, spl_token_program_pubkey,
    system_program_pubkey, CleanSweepExecutionOptions, PrivacyCashAssetSpec, PublicChainFeed,
    SignatureConfirmationState, SolanaAccountMeta, SolanaInstruction, UnshieldRequest,
};
use zk_wallet_core::clean_sweep_plan::{
    SkipReason, TokenProgramKind, STEALTH_SOL_DUST_FLOOR_LAMPORTS,
};
use zk_wallet_core::policy::{apply_ghost_funding, check_ghost_sign};
use zk_wallet_core::types::{NetworkKind, SolanaPubkey};
use zk_wallet_core::TxWireVersion;

/// Associated Token Account Program ID (`ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`).
const ASSOCIATED_TOKEN_PROGRAM_ID_STR: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

/// SPL Token-2022 Program ID (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`).
const TOKEN_2022_PROGRAM_ID_STR: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

/// Hard manual slippage ceiling enforced by LATET (`500` bps = `5.00%`).
pub const MAX_MANUAL_SWAP_SLIPPAGE_BPS: u16 = 500;

/// Price impact warning threshold shown to the user (`> 1.0%`, normalized percentage points).
pub const HIGH_PRICE_IMPACT_WARN_PCT: f64 = 1.0;

/// Hard safety ceiling on price impact / USD loss (`15.0%`) blocking catastrophic sandwich/drain.
pub const MAX_HARD_PRICE_IMPACT_PCT: f64 = 15.0;

/// Hard ceiling on priority fee burned by burner Ghost when burner is fee payer (`0.025 SOL`).
pub const MAX_BURNER_PRIORITY_FEE_LAMPORTS: u64 = 25_000_000;

/// Clean round SOL gas cushion for SPL-input swaps (`0.05 SOL`).
pub const SPL_SWAP_SOL_GAS_CUSHION_SMALL_LAMPORTS: u64 = 50_000_000;

/// Larger clean round SOL gas cushion if swap + ATA rent + priority fees exceed `0.03 SOL` (`0.1 SOL`).
pub const SPL_SWAP_SOL_GAS_CUSHION_LARGE_LAMPORTS: u64 = 100_000_000;

/// Standard Solana SPL ATA rent exemption approximation (~0.00204 SOL) used as a safe buffer floor.
const ATA_RENT_BUFFER_LAMPORTS: u64 = 2_100_000;

/// Standard Solana base signature fee (5,000 lamports).
const BASE_TX_FEE_LAMPORTS: u64 = 5_000;

/// Source wallet for a Private Jupiter Swap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PrivateSwapSource {
    ShieldedVault,
    ActiveGhost { ghost_id: String },
}

/// Destination wallet for a Private Jupiter Swap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PrivateSwapDestination {
    ShieldedVault,
    NewFreshGhost { label: Option<String> },
    ExistingGhost { ghost_id: String },
    LedgerColdAccount { account_id: String },
    ExternalAddress { address: String },
}

/// IPC request for `quote_private_jupiter_swap`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateSwapQuoteRequest {
    pub source: PrivateSwapSource,
    pub destination: PrivateSwapDestination,
    pub input_asset: String,
    pub output_asset: String,
    pub amount_units: u64,
    /// Optional manual slippage (`1..=500` bps). `None` selects Jupiter Auto/RTSE.
    pub slippage_bps: Option<u16>,
    pub relayer_url: Option<String>,
}

/// IPC response for `quote_private_jupiter_swap`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateSwapQuoteDto {
    pub input_asset: String,
    pub output_asset: String,
    pub input_mint: String,
    pub output_mint: String,
    pub in_amount_units: u64,
    pub out_amount_units: u64,
    pub min_out_amount_units: u64,
    pub slippage_bps: u16,
    /// Normalized price impact in percentage points (`1.5` = `1.50%`, `-0.05` = `-0.05%`).
    pub price_impact_pct: Option<f64>,
    pub high_price_impact_warning: bool,
    pub route_labels: Vec<String>,
    pub router: Option<String>,
    pub swap_type: Option<String>,
    pub gasless: bool,
    /// Strictly `0` — LATET charges 0% swap fees.
    pub latet_fee_bps: u16,
    pub router_fee_bps: u16,
    pub signature_fee_lamports: u64,
    pub prioritization_fee_lamports: u64,
    pub rent_fee_lamports: u64,
    pub in_usd_value: Option<f64>,
    pub out_usd_value: Option<f64>,
    /// Clean-round or exact input units unshielded from Shielded Vault into burner Ghost (when `From: ShieldedVault`).
    pub unshield_funding_units: Option<u64>,
    /// Live Privacy Cash exit gross-up fee in `input_asset` base units (when `From: ShieldedVault`).
    pub unshield_fee_units: Option<u64>,
    /// Optional clean-round SOL gas/ATA cushion unshielded from Shielded SOL for SPL-input swaps.
    pub extra_sol_gas_units: Option<u64>,
    /// Estimated Privacy Cash re-shield fee in `output_asset` base units (0% deposit fee on Mainnet).
    pub estimated_reshield_fee_units: Option<u64>,
    /// Total `input_asset` debit from Shielded Vault including exit fee (`unshield_funding + fee`).
    pub total_shielded_debit_units: Option<u64>,
}

/// IPC request for `execute_private_jupiter_swap`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateSwapExecuteRequest {
    pub source: PrivateSwapSource,
    pub destination: PrivateSwapDestination,
    pub input_asset: String,
    pub output_asset: String,
    pub amount_units: u64,
    /// User-approved quoted output amount (used to verify live execution quote honors slippage).
    pub expected_out_amount_units: u64,
    /// User-approved minimum acceptable output units (`other_amount_threshold` from quote).
    pub min_out_amount_units: u64,
    /// Optional manual slippage (`1..=500` bps). `None` selects Jupiter Auto/RTSE.
    pub slippage_bps: Option<u16>,
    pub relayer_url: Option<String>,
}

/// IPC response for `execute_private_jupiter_swap`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateSwapReceiptDto {
    pub input_asset: String,
    pub output_asset: String,
    pub in_amount_units: u64,
    pub out_amount_units: u64,
    pub swap_signature: String,
    pub unshield_signature: Option<String>,
    pub transfer_signature: Option<String>,
    pub sweep_signatures: Vec<String>,
    pub burner_ghost_id: Option<String>,
    pub burner_ghost_address: Option<String>,
    pub burner_retired: bool,
    pub destination_ghost_id: Option<String>,
    pub destination_ghost_address: Option<String>,
    /// `true` if the swap confirmed on-chain but automatic Clean-Sweep hit a transient error or
    /// unconfirmed/stranded state; the burner Ghost was intentionally kept ACTIVE in `Ghosts`.
    pub auto_sweep_pending_recovery: bool,
    pub recovery_note: Option<String>,
}

/// Resolves the canonical Jupiter Swap V2 Solana mint address for a Privacy Cash asset.
pub(crate) fn jupiter_mint_for_asset(spec: &PrivacyCashAssetSpec, network: NetworkKind) -> String {
    if spec.is_native_sol {
        JUPITER_WRAPPED_SOL_MINT.to_string()
    } else {
        spec.mint_str(network).to_string()
    }
}

/// Minimum strictly positive post-swap SOL leftover on a disposable swap burner Ghost that is
/// BOTH rent-exempt (`>= rent_0`) AND cleanly sweepable back into Shielded Vault without hitting
/// the sub-dust abandonment floor.
pub(crate) fn min_safe_nonzero_swap_burner_leftover(
    tx_fee_lamports: u64,
    rent_0_lamports: u64,
    nullifier_pair_rent_lamports: u64,
) -> u64 {
    let sweepable_floor = nullifier_pair_rent_lamports
        .saturating_add(tx_fee_lamports)
        .saturating_add(7_960)
        .max(STEALTH_SOL_DUST_FLOOR_LAMPORTS)
        .saturating_add(1);
    rent_0_lamports.max(sweepable_floor)
}

/// Computes a clean-round SOL funding amount for a disposable swap burner Ghost that covers:
/// - `swap_input_lamports` (exact swap input sent to Jupiter),
/// - `jupiter_and_ata_overhead_lamports` (Jupiter tx/priority/rent fees + optional dest ATA rent),
/// - `min_safe_nonzero_swap_burner_leftover` (guaranteeing any post-swap SOL leftover is NEVER in
///   Solana's `(1..rent_0)` dead zone and is 100% cleanly sweepable back into Shielded Vault),
///
/// rounded up to a clean round SOL denomination (`0.05 / 0.1 / 0.5 SOL`) to eliminate odd-amount
/// Solscan fingerprinting.
pub(crate) fn compute_clean_round_sol_swap_funding(
    swap_input_lamports: u64,
    jupiter_and_ata_overhead_lamports: u64,
    rent_0_lamports: u64,
    nullifier_pair_rent_lamports: u64,
) -> Result<u64, String> {
    if swap_input_lamports == 0 {
        return Err("swap_input_lamports must be > 0".to_string());
    }
    let min_leftover = min_safe_nonzero_swap_burner_leftover(
        BASE_TX_FEE_LAMPORTS,
        rent_0_lamports,
        nullifier_pair_rent_lamports,
    );
    let total_overhead = jupiter_and_ata_overhead_lamports
        .saturating_add(min_leftover)
        .saturating_add(nullifier_pair_rent_lamports)
        .max(10_000_000);
    let min_needed = swap_input_lamports
        .checked_add(total_overhead)
        .ok_or_else(|| "SOL swap funding calculation overflow".to_string())?;

    let step: u64 = if min_needed <= 1_000_000_000 {
        50_000_000 // 0.05 SOL clean chunks
    } else if min_needed <= 5_000_000_000 {
        100_000_000 // 0.1 SOL clean chunks
    } else {
        500_000_000 // 0.5 SOL clean chunks
    };
    let rounded = min_needed
        .div_ceil(step)
        .checked_mul(step)
        .ok_or_else(|| "SOL swap clean-round funding overflow".to_string())?;
    Ok(rounded)
}

/// Computes whether an SPL-input swap from Shielded Vault needs an auxiliary clean-round SOL gas
/// cushion on the disposable burner Ghost (Red-Team MED-5 hardened):
/// - If `!has_flash_sponsor`, ALWAYS funds a clean `0.05 SOL` (or `0.1 SOL` if fees > `0.03 SOL`)
///   cushion on burner Ghosts so even if Jupiter flips from gasless RFQ to non-gasless AMM — OR if
///   the swap fails after unshielding — the burner Ghost is 100% recoverable via 1-click Clean Sweep
///   (and 100% of unused SOL is swept right back into Shielded Vault leaving exact `0 SOL`).
/// - When `has_flash_sponsor == true` AND Jupiter is `gasless` with zero SOL fees AND output is SOL
///   or stays on a `NewFreshGhost`, returns `None` (`0 SOL` needed).
pub(crate) fn compute_spl_swap_extra_sol_gas(
    order: &JupiterOrderResponse,
    destination: &PrivateSwapDestination,
    out_is_native_sol: bool,
    has_flash_sponsor: bool,
) -> Option<u64> {
    let jup_sol_fees = order
        .signature_fee_lamports
        .saturating_add(order.prioritization_fee_lamports)
        .saturating_add(order.rent_fee_lamports);
    let needs_dest_transfer_gas = matches!(
        destination,
        PrivateSwapDestination::ExistingGhost { .. } | PrivateSwapDestination::ExternalAddress { .. }
    );
    let needs_spl_reshield_gas =
        matches!(destination, PrivateSwapDestination::ShieldedVault) && !out_is_native_sol;
    let needs_swap_gas = !order.gasless || jup_sol_fees > 0;
    let needs_recovery_cushion =
        !has_flash_sponsor && !matches!(destination, PrivateSwapDestination::NewFreshGhost { .. });

    if !needs_swap_gas
        && !needs_dest_transfer_gas
        && !needs_spl_reshield_gas
        && !needs_recovery_cushion
    {
        return None;
    }
    let estimated = jup_sol_fees
        .saturating_add(if needs_dest_transfer_gas {
            ATA_RENT_BUFFER_LAMPORTS + BASE_TX_FEE_LAMPORTS
        } else {
            0
        })
        .saturating_add(if needs_spl_reshield_gas {
            5_000_000
        } else {
            0
        });
    if estimated > 30_000_000 {
        Some(SPL_SWAP_SOL_GAS_CUSHION_LARGE_LAMPORTS)
    } else {
        Some(SPL_SWAP_SOL_GAS_CUSHION_SMALL_LAMPORTS)
    }
}

/// Evaluates BOTH normalized Jupiter `price_impact_pct` AND secondary unambiguous USD-value loss
/// (`(in_usd - out_usd) / in_usd * 100%`) so a malformed or zeroed price-impact field can NEVER
/// hide a catastrophic sandwich or empty-pool loss (Red-Team HIGH-3).
pub(crate) fn compute_effective_loss_pct(order: &JupiterOrderResponse) -> Option<f64> {
    let mut worst: Option<f64> = None;
    if let Some(p) = order.price_impact_pct {
        if p.is_finite() {
            worst = Some(p.abs());
        } else {
            return Some(f64::INFINITY);
        }
    }
    if let (Some(in_usd), Some(out_usd)) = (order.in_usd_value, order.out_usd_value) {
        if in_usd.is_finite() && out_usd.is_finite() && in_usd > 0.0 && out_usd >= 0.0 {
            let usd_loss_pct = ((in_usd - out_usd) / in_usd) * 100.0;
            if usd_loss_pct > 0.0 {
                worst = Some(worst.map_or(usd_loss_pct, |prev| prev.max(usd_loss_pct)));
            }
        }
    }
    worst
}

/// Validates a Jupiter V2 order + its assembled base64 Solana `v0` transaction strictly BEFORE
/// signing with the burner Ghost key (Red-Team CRIT-2, HIGH-1, HIGH-3 hardened).
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_jupiter_order_and_tx_before_sign(
    order: &JupiterOrderResponse,
    expected_burner_pubkey: SolanaPubkey,
    in_is_native_sol: bool,
    input_mint_pubkey: SolanaPubkey,
    min_expected_out_units: u64,
    manual_slippage_bps: Option<u16>,
    vault_forbidden_other_signers: &BTreeSet<String>,
) -> Result<Vec<u8>, String> {
    if min_expected_out_units == 0 {
        return Err("min_expected_out_units must be > 0".to_string());
    }
    let max_allowed_slip = manual_slippage_bps.unwrap_or(MAX_JUPITER_SLIPPAGE_BPS);
    if order.slippage_bps > max_allowed_slip {
        return Err(format!(
            "live Jupiter swap slippage ({} bps) exceeded allowed ceiling ({max_allowed_slip} bps); aborting before signing",
            order.slippage_bps
        ));
    }

    // Red-Team HIGH-1: honor user slippage across the unshield window cleanly:
    // 1. Live quoted `out_amount` MUST still be >= user's approved `min_expected_out_units`.
    // 2. Live on-chain `other_amount_threshold` MUST honor `max_allowed_slip` relative to `live_order.out_amount`
    //    (preventing silent slippage widening while NOT aborting on a 0.01% price tick during unshielding!).
    if order.out_amount < min_expected_out_units {
        return Err(format!(
            "live Jupiter swap output ({}) fell below approved minimum ({min_expected_out_units}); aborting before signing",
            order.out_amount
        ));
    }
    let live_min_threshold = ((u128::from(order.out_amount)
        * u128::from(10_000u16.saturating_sub(max_allowed_slip)))
        / 10_000u128) as u64;
    if order.other_amount_threshold < live_min_threshold {
        return Err(format!(
            "live Jupiter swap threshold ({}) violates max slippage ({max_allowed_slip} bps -> floor {live_min_threshold}); aborting before signing",
            order.other_amount_threshold
        ));
    }

    // Red-Team HIGH-3: enforce 15% hard ceiling on BOTH normalized priceImpactPct AND USD-value loss!
    if let Some(loss_pct) = compute_effective_loss_pct(order) {
        if !loss_pct.is_finite() || loss_pct > MAX_HARD_PRICE_IMPACT_PCT {
            return Err(format!(
                "blocked swap: excessive price impact / USD loss ({loss_pct:.2}%) exceeds {MAX_HARD_PRICE_IMPACT_PCT:.1}% safety ceiling"
            ));
        }
    }

    let tx_b64 = order.transaction.as_deref().ok_or_else(|| {
        "Jupiter Swap V2 order did not return a signable transaction".to_string()
    })?;
    let wire_bytes = BASE64
        .decode(tx_b64.trim())
        .map_err(|_| "Jupiter Swap V2 transaction is not valid base64".to_string())?;
    if wire_bytes.is_empty() || wire_bytes.len() > MAX_JUPITER_WIRE_TX_BYTES {
        return Err(format!(
            "Jupiter transaction wire size ({} B) outside Solana Legacy/v0 limit (1..={MAX_JUPITER_WIRE_TX_BYTES} B)",
            wire_bytes.len()
        ));
    }

    // 1. Structural wire inspection via `zk_native_host::tx_signer`.
    let parsed = inspect_tx_for_ghost_signing(&wire_bytes, expected_burner_pubkey)
        .map_err(|e| format!("pre-sign Jupiter tx inspection failed: {e}"))?;
    if parsed.summary.version == TxWireVersion::V1Simd0385 {
        return Err(
            "unexpected SIMD-0385 v1 transaction returned by Jupiter Swap V2 (only Legacy/v0 accepted)"
                .to_string(),
        );
    }
    if parsed.summary.required_signers.len() > 2 {
        return Err(format!(
            "blocked Jupiter transaction requiring {} signers (max 2 allowed: burner Ghost + optional gasless fee-payer/maker)",
            parsed.summary.required_signers.len()
        ));
    }
    let burner_b58 = expected_burner_pubkey.to_base58();
    for signer in &parsed.summary.required_signers {
        if signer != &burner_b58 && vault_forbidden_other_signers.contains(signer) {
            return Err(format!(
                "SECURITY BLOCK: Jupiter transaction requested signature from another vault-owned key ({signer}); only burner Ghost {burner_b58} may sign"
            ));
        }
    }

    // 2. Red-Team CRIT-2: Fee-payer consistency & priority-fee ceiling!
    let burner_is_fee_payer = parsed.summary.fee_payer == burner_b58;
    if order.gasless
        && order.signature_fee_lamports == 0
        && order.prioritization_fee_lamports == 0
        && burner_is_fee_payer
    {
        return Err(
            "SECURITY BLOCK: Jupiter order claimed gasless=true with 0 fees, but transaction sets burner Ghost as fee payer"
                .to_string(),
        );
    }
    if !order.gasless && !burner_is_fee_payer {
        return Err(
            "SECURITY BLOCK: non-gasless Jupiter order sets an unexpected external fee payer"
                .to_string(),
        );
    }
    if burner_is_fee_payer {
        if let Some(est_prio) = parsed.summary.estimated_max_priority_fee_lamports {
            let max_allowed_prio = order
                .prioritization_fee_lamports
                .saturating_add(2_000_000)
                .min(MAX_BURNER_PRIORITY_FEE_LAMPORTS);
            if est_prio > max_allowed_prio {
                return Err(format!(
                    "SECURITY BLOCK: Jupiter transaction ComputeBudget priority fee ({est_prio} lamports) exceeds safe ceiling ({max_allowed_prio} lamports)"
                ));
            }
        }
    }

    // 3. Red-Team CRIT-2: Top-level static instruction safety audit (Solana forbids ALT-loaded
    //    programs, so 100% of invoked top-level programs live in `v0_insp.static_keys`).
    let v0_insp = inspect_legacy_or_v0_instructions(&wire_bytes)
        .map_err(|e| format!("pre-sign Jupiter instruction audit failed: {e}"))?;
    let sys_prog = system_program_pubkey();
    let spl_prog = spl_token_program_pubkey();
    let tok22_prog = SolanaPubkey::from_base58(TOKEN_2022_PROGRAM_ID_STR)
        .map_err(|e| format!("invalid Token-2022 program id: {e}"))?;
    let expected_burner_input_ata = if !in_is_native_sol {
        derive_associated_token_address(&expected_burner_pubkey, &input_mint_pubkey).ok()
    } else {
        None
    };

    let mut total_burner_sol_transfers: u64 = 0;
    let mut total_burner_spl_transfers: u64 = 0;
    let max_allowed_sol_transfers = if in_is_native_sol {
        order
            .in_amount
            .saturating_add(order.rent_fee_lamports)
            .saturating_add(5_000_000)
    } else {
        order.rent_fee_lamports.saturating_add(5_000_000)
    };

    let key_at = |ix_accs: &[u8], pos: usize| -> Option<SolanaPubkey> {
        let idx = *ix_accs.get(pos)? as usize;
        v0_insp.static_keys.get(idx).copied()
    };

    for ix in &v0_insp.instructions {
        if ix.program_id == sys_prog {
            if ix.data.len() >= 4 {
                let tag = u32::from_le_bytes(ix.data[..4].try_into().expect("4B"));
                let acc0_is_burner = key_at(&ix.account_indices, 0) == Some(expected_burner_pubkey);
                match tag {
                    // System::Assign (1), Allocate (8), AssignWithSeed (9), AllocateWithSeed (10)
                    1 | 8 | 9 | 10 if acc0_is_burner => {
                        return Err(format!(
                            "SECURITY BLOCK: Jupiter transaction attempted forbidden SystemProgram op {tag} on burner Ghost"
                        ));
                    }
                    // System::Transfer (2)
                    2 if acc0_is_burner && ix.data.len() >= 12 => {
                        let lamports = u64::from_le_bytes(ix.data[4..12].try_into().expect("8B"));
                        total_burner_sol_transfers = total_burner_sol_transfers
                            .checked_add(lamports)
                            .ok_or_else(|| {
                                "SECURITY BLOCK: System::Transfer lamport sum overflow".to_string()
                            })?;
                        if total_burner_sol_transfers > max_allowed_sol_transfers {
                            return Err(format!(
                                "SECURITY BLOCK: Jupiter transaction System::Transfer ({total_burner_sol_transfers} lamports) exceeds allowed input+rent cap ({max_allowed_sol_transfers})"
                            ));
                        }
                    }
                    _ => {}
                }
            }
        } else if ix.program_id == spl_prog || ix.program_id == tok22_prog {
            if let Some(&tag) = ix.data.first() {
                match tag {
                    // SPL Token Approve (4), SetAuthority (6), ApproveChecked (13)
                    4 | 6 | 13 => {
                        return Err(format!(
                            "SECURITY BLOCK: Jupiter transaction attempted forbidden SPL Token op {tag} (Approve/SetAuthority)"
                        ));
                    }
                    // SPL Token CloseAccount (9): destination (accounts[1]) MUST be burner Ghost!
                    9 => {
                        let dest_pk = key_at(&ix.account_indices, 1);
                        if dest_pk != Some(expected_burner_pubkey) {
                            return Err(
                                "SECURITY BLOCK: Jupiter transaction CloseAccount routes reclaimed rent away from burner Ghost"
                                    .to_string(),
                            );
                        }
                    }
                    // SPL Token Transfer (3): [3, u64] -> accounts[0]=src, accounts[1]=dst, accounts[2]=owner
                    3 if ix.data.len() >= 9 => {
                        if key_at(&ix.account_indices, 2) == Some(expected_burner_pubkey) {
                            let amt = u64::from_le_bytes(ix.data[1..9].try_into().expect("8B"));
                            if let Some(exp_ata) = expected_burner_input_ata {
                                if key_at(&ix.account_indices, 0) != Some(exp_ata) {
                                    return Err(
                                        "SECURITY BLOCK: Jupiter SPL Transfer attempted to debit an unrelated token account on Ghost"
                                            .to_string(),
                                    );
                                }
                            }
                            total_burner_spl_transfers = total_burner_spl_transfers
                                .checked_add(amt)
                                .ok_or_else(|| {
                                    "SECURITY BLOCK: SPL Transfer amount overflow".to_string()
                                })?;
                            if total_burner_spl_transfers > order.in_amount {
                                return Err(format!(
                                    "SECURITY BLOCK: Jupiter SPL Transfer ({total_burner_spl_transfers}) exceeds swap input ({})",
                                    order.in_amount
                                ));
                            }
                        }
                    }
                    // SPL Token TransferChecked (12): [12, u64, u8] -> accounts[0]=src, [1]=mint, [2]=dst, [3]=owner
                    12 if ix.data.len() >= 10
                        && key_at(&ix.account_indices, 3) == Some(expected_burner_pubkey) =>
                    {
                        let amt = u64::from_le_bytes(ix.data[1..9].try_into().expect("8B"));
                        let expected_mint = if in_is_native_sol {
                            SolanaPubkey::from_base58(JUPITER_WRAPPED_SOL_MINT)
                                .expect("valid WSOL mint")
                        } else {
                            input_mint_pubkey
                        };
                        if key_at(&ix.account_indices, 1) != Some(expected_mint) {
                            return Err(
                                "SECURITY BLOCK: Jupiter TransferChecked targeted a mint other than swap inputMint"
                                    .to_string(),
                            );
                        }
                        total_burner_spl_transfers = total_burner_spl_transfers
                            .checked_add(amt)
                            .ok_or_else(|| {
                                "SECURITY BLOCK: SPL TransferChecked amount overflow".to_string()
                            })?;
                        if total_burner_spl_transfers > order.in_amount {
                            return Err(format!(
                                "SECURITY BLOCK: Jupiter TransferChecked ({total_burner_spl_transfers}) exceeds swap input ({})",
                                order.in_amount
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(wire_bytes)
}

/// Validates common pre-flight swap guardrails (Mainnet-only, distinct tokens, Cold Vault anti-mix,
/// slippage ceiling, active Ghost checks, and vault-owned external-address anti-bypass).
struct ValidatedSwapPreflight {
    network: NetworkKind,
    in_spec: &'static PrivacyCashAssetSpec,
    out_spec: &'static PrivacyCashAssetSpec,
    input_mint: String,
    output_mint: String,
    active_source_ghost_pubkey: Option<(Uuid, SolanaPubkey)>,
    existing_dest_ghost: Option<(Uuid, SolanaPubkey, u64)>, // (id, pubkey, remaining_sol_cap)
    external_dest_pubkey: Option<SolanaPubkey>,
    forbidden_other_signers: BTreeSet<String>,
}

#[allow(clippy::too_many_arguments)]
fn validate_swap_preflight(
    state: &DesktopAppState,
    source: &PrivateSwapSource,
    destination: &PrivateSwapDestination,
    input_asset: &str,
    output_asset: &str,
    amount_units: u64,
    slippage_bps: Option<u16>,
    expected_out_for_cap_check: Option<u64>,
) -> Result<ValidatedSwapPreflight, String> {
    if amount_units == 0 {
        return Err("Swap amount must be strictly greater than zero".to_string());
    }
    if let Some(bps) = slippage_bps {
        if bps == 0 || bps > MAX_MANUAL_SWAP_SLIPPAGE_BPS {
            return Err(format!(
                "Manual slippage ({bps} bps) must be between 0.01% (1 bps) and 5.00% ({MAX_MANUAL_SWAP_SLIPPAGE_BPS} bps)"
            ));
        }
    }

    if matches!(destination, PrivateSwapDestination::LedgerColdAccount { .. }) {
        return Err(
            "Swap into Private Wallet first, then deposit a clean whole-SOL chunk to Cold Vault"
                .to_string(),
        );
    }

    let in_spec = resolve_asset_by_symbol(input_asset).map_err(|e| e.to_string())?;
    let out_spec = resolve_asset_by_symbol(output_asset).map_err(|e| e.to_string())?;
    if in_spec.symbol == out_spec.symbol {
        return Err("Select two different tokens for a private Jupiter swap".to_string());
    }
    if matches!(destination, PrivateSwapDestination::ShieldedVault) && !out_spec.deposits_enabled {
        return Err(format!(
            "{} is withdraw-only in Privacy Cash and cannot be swept back into Private Wallet",
            out_spec.symbol
        ));
    }

    let guard = state
        .unlocked_vault
        .lock()
        .map_err(|_| "vault mutex poisoned".to_string())?;
    let vault = guard
        .as_ref()
        .ok_or_else(|| "vault is locked".to_string())?;

    let network = vault.network();
    if network != NetworkKind::Mainnet {
        return Err("Private Jupiter swaps require Solana Mainnet".to_string());
    }

    let mut forbidden_other_signers = BTreeSet::new();
    for g in vault.list_ghost_compartments() {
        forbidden_other_signers.insert(g.pubkey.to_base58());
    }
    for l in vault.list_ledger_cold_accounts() {
        forbidden_other_signers.insert(l.pubkey.to_base58());
    }
    for s in vault.list_stealth_receive_addresses() {
        forbidden_other_signers.insert(s.address);
    }

    let active_source_ghost_pubkey = match source {
        PrivateSwapSource::ShieldedVault => None,
        PrivateSwapSource::ActiveGhost { ghost_id } => {
            let gid = Uuid::parse_str(ghost_id)
                .map_err(|e| format!("invalid source ghost UUID: {e}"))?;
            let ghost = vault
                .get_ghost_compartment(gid)
                .ok_or_else(|| "source ghost compartment not found".to_string())?;
            check_ghost_sign(ghost.policy_state()).map_err(|e| e.to_string())?;

            let dest_ok = match destination {
                PrivateSwapDestination::ShieldedVault => true,
                PrivateSwapDestination::ExistingGhost { ghost_id: dest_id } => {
                    Uuid::parse_str(dest_id).ok() == Some(gid)
                }
                _ => false,
            };
            if !dest_ok {
                return Err(
                    "Swap from an Active Ghost into Private Wallet (to break on-chain links) or keep output on the same Ghost"
                        .to_string(),
                );
            }
            Some((gid, ghost.pubkey))
        }
    };

    let mut existing_dest_ghost = None;
    let mut external_dest_pubkey = None;
    match destination {
        PrivateSwapDestination::ShieldedVault | PrivateSwapDestination::NewFreshGhost { .. } => {}
        PrivateSwapDestination::ExistingGhost { ghost_id } => {
            let gid = Uuid::parse_str(ghost_id)
                .map_err(|e| format!("invalid destination ghost UUID: {e}"))?;
            let ghost = vault
                .get_ghost_compartment(gid)
                .ok_or_else(|| "destination ghost compartment not found".to_string())?;
            check_ghost_sign(ghost.policy_state()).map_err(|e| e.to_string())?;
            let remaining_cap = ghost
                .funding_cap_lamports
                .saturating_sub(ghost.total_funded_lamports);
            if matches!(source, PrivateSwapSource::ShieldedVault) && out_spec.is_native_sol {
                if let Some(expected_sol_out) = expected_out_for_cap_check {
                    if expected_sol_out > 0 {
                        apply_ghost_funding(ghost.policy_state(), expected_sol_out)
                            .map_err(|e| format!("destination Ghost SOL cap exceeded: {e}"))?;
                    }
                }
            }
            existing_dest_ghost = Some((gid, ghost.pubkey, remaining_cap));
        }
        PrivateSwapDestination::ExternalAddress { address } => {
            let pk = SolanaPubkey::from_base58(address.trim())
                .map_err(|e| format!("invalid destination Solana address: {e}"))?;
            let pk_b58 = pk.to_base58();
            if vault
                .list_ledger_cold_accounts()
                .iter()
                .any(|a| a.pubkey == pk)
            {
                return Err(
                    "Swap into Private Wallet first, then deposit a clean whole-SOL chunk to Cold Vault"
                        .to_string(),
                );
            }
            if vault
                .list_stealth_receive_addresses()
                .iter()
                .any(|s| s.address == pk_b58)
            {
                return Err(
                    "blocked: destination belongs to an internal Stealth Receive address; swap into Private Wallet instead"
                        .to_string(),
                );
            }
            if let Some(g) = vault
                .list_ghost_compartments()
                .iter()
                .find(|g| g.pubkey == pk)
            {
                return Err(format!(
                    "blocked: destination belongs to internal Ghost '{}'; select that Ghost directly in the Receive menu",
                    g.label
                ));
            }
            external_dest_pubkey = Some(pk);
        }
        PrivateSwapDestination::LedgerColdAccount { .. } => {
            return Err(
                "Swap into Private Wallet first, then deposit a clean whole-SOL chunk to Cold Vault"
                    .to_string(),
            );
        }
    }

    Ok(ValidatedSwapPreflight {
        network,
        in_spec,
        out_spec,
        input_mint: jupiter_mint_for_asset(in_spec, network),
        output_mint: jupiter_mint_for_asset(out_spec, network),
        active_source_ghost_pubkey,
        existing_dest_ghost,
        external_dest_pubkey,
        forbidden_other_signers,
    })
}

/// Fetches a live 0%-fee Jupiter Swap API V2 quote over an ephemeral Tor circuit + Privacy Cash
/// exit fee breakdown (when `From: ShieldedVault`).
pub(crate) async fn quote_private_jupiter_swap_inner(
    state: &DesktopAppState,
    req: PrivateSwapQuoteRequest,
) -> Result<PrivateSwapQuoteDto, String> {
    let session_epoch = state.current_vault_session_epoch()?;
    let pre = validate_swap_preflight(
        state,
        &req.source,
        &req.destination,
        &req.input_asset,
        &req.output_asset,
        req.amount_units,
        req.slippage_bps,
        None,
    )?;
    let validated_relayer = validate_optional_relayer_url(state, req.relayer_url.as_deref())?;

    let tor_http = state.get_jupiter_tor_http()?;
    let jup = JupiterSwapClient::new(tor_http);
    let order = jup
        .get_order(
            &JupiterOrderRequest {
                input_mint: pre.input_mint.clone(),
                output_mint: pre.output_mint.clone(),
                amount: req.amount_units,
                taker: None,
                slippage_bps: req.slippage_bps,
            },
            None,
        )
        .await
        .map_err(|e| e.to_string())?;

    state.verify_vault_session_epoch(session_epoch)?;

    let (unshield_funding_units, unshield_fee_units, extra_sol_gas_units, total_shielded_debit_units) =
        if matches!(req.source, PrivateSwapSource::ShieldedVault) {
            let jup_sol_fees = order
                .signature_fee_lamports
                .saturating_add(order.prioritization_fee_lamports)
                .saturating_add(order.rent_fee_lamports);
            let extra_dest_ata = matches!(
                req.destination,
                PrivateSwapDestination::ExistingGhost { .. }
                    | PrivateSwapDestination::ExternalAddress { .. }
            );
            let relayer_opt = state
                .require_isolated_privacy_client(CompartmentIsolationKey::EphemeralOperation {
                    op_id: Uuid::new_v4(),
                })
                .ok()
                .and_then(|pc| {
                    let rel = match validated_relayer.as_deref() {
                        Some(u) => pc.resolve_relayer_by_url(u).ok(),
                        None => pc.active_relayer().ok(),
                    };
                    rel.map(|r| (pc, r))
                });
            let has_flash_sponsor = relayer_opt
                .as_ref()
                .is_some_and(|(_, r)| r.flash_sponsor_pubkey.is_some());

            let (funding_units, extra_sol_gas) = if pre.in_spec.is_native_sol {
                let overhead = jup_sol_fees
                    .saturating_add(ATA_RENT_BUFFER_LAMPORTS)
                    .saturating_add(if extra_dest_ata {
                        ATA_RENT_BUFFER_LAMPORTS + BASE_TX_FEE_LAMPORTS
                    } else {
                        0
                    });
                let (rent_0, nullifier_rent) = match state.require_privacy_client() {
                    Ok(pc) => {
                        let r0 = pc
                            .chain_feed()
                            .fetch_rent_exemption_lamports(0)
                            .await
                            .unwrap_or(890_880);
                        let nr = pc
                            .chain_feed()
                            .fetch_nullifier_pair_rent_lamports()
                            .await
                            .unwrap_or(1_907_040);
                        (r0, nr)
                    }
                    Err(_) => (890_880, 1_907_040),
                };
                let clean = compute_clean_round_sol_swap_funding(
                    req.amount_units,
                    overhead,
                    rent_0,
                    nullifier_rent,
                )?;
                (clean, None)
            } else {
                let extra_sol = compute_spl_swap_extra_sol_gas(
                    &order,
                    &req.destination,
                    pre.out_spec.is_native_sol,
                    has_flash_sponsor,
                );
                (req.amount_units, extra_sol)
            };

            let (fee_units, debit_units) = if let Some((pc, rel_cfg)) = relayer_opt {
                match pc
                    .quote_withdrawal(pre.in_spec.symbol, funding_units, &rel_cfg)
                    .await
                {
                    Ok(q) => (Some(q.total_fee_units), Some(q.total_shielded_debit_units)),
                    Err(_) => (None, None),
                }
            } else {
                (None, None)
            };
            (Some(funding_units), fee_units, extra_sol_gas, debit_units)
        } else {
            (None, None, None, None)
        };

    let estimated_reshield_fee_units =
        if matches!(req.destination, PrivateSwapDestination::ShieldedVault) {
            Some(0)
        } else {
            None
        };

    let high_price_impact_warning = compute_effective_loss_pct(&order)
        .is_some_and(|loss| !loss.is_finite() || loss > HIGH_PRICE_IMPACT_WARN_PCT);

    Ok(PrivateSwapQuoteDto {
        input_asset: pre.in_spec.symbol.to_string(),
        output_asset: pre.out_spec.symbol.to_string(),
        input_mint: order.input_mint,
        output_mint: order.output_mint,
        in_amount_units: order.in_amount,
        out_amount_units: order.out_amount,
        min_out_amount_units: order.other_amount_threshold,
        slippage_bps: order.slippage_bps,
        price_impact_pct: order.price_impact_pct,
        high_price_impact_warning,
        route_labels: order.route_labels,
        router: order.router,
        swap_type: order.swap_type,
        gasless: order.gasless,
        latet_fee_bps: 0,
        router_fee_bps: order.router_fee_bps,
        signature_fee_lamports: order.signature_fee_lamports,
        prioritization_fee_lamports: order.prioritization_fee_lamports,
        rent_fee_lamports: order.rent_fee_lamports,
        in_usd_value: order.in_usd_value,
        out_usd_value: order.out_usd_value,
        unshield_funding_units,
        unshield_fee_units,
        extra_sol_gas_units,
        estimated_reshield_fee_units,
        total_shielded_debit_units,
    })
}

fn build_spl_transfer_checked_ix(
    source_ata: SolanaPubkey,
    mint: SolanaPubkey,
    dest_ata: SolanaPubkey,
    owner: SolanaPubkey,
    amount: u64,
    decimals: u8,
) -> SolanaInstruction {
    let mut data = Vec::with_capacity(10);
    data.push(12u8); // SPL Token TransferChecked
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    SolanaInstruction {
        program_id: spl_token_program_pubkey(),
        accounts: vec![
            SolanaAccountMeta {
                pubkey: source_ata,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: mint,
                is_signer: false,
                is_writable: false,
            },
            SolanaAccountMeta {
                pubkey: dest_ata,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: owner,
                is_signer: true,
                is_writable: false,
            },
        ],
        data,
    }
}

fn build_create_ata_idempotent_ix(
    payer: SolanaPubkey,
    ata: SolanaPubkey,
    owner: SolanaPubkey,
    mint: SolanaPubkey,
) -> Result<SolanaInstruction, String> {
    let ata_program = SolanaPubkey::from_base58(ASSOCIATED_TOKEN_PROGRAM_ID_STR)
        .map_err(|e| format!("invalid ATA program id: {e}"))?;
    Ok(SolanaInstruction {
        program_id: ata_program,
        accounts: vec![
            SolanaAccountMeta {
                pubkey: payer,
                is_signer: true,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: ata,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: owner,
                is_signer: false,
                is_writable: false,
            },
            SolanaAccountMeta {
                pubkey: mint,
                is_signer: false,
                is_writable: false,
            },
            SolanaAccountMeta {
                pubkey: system_program_pubkey(),
                is_signer: false,
                is_writable: false,
            },
            SolanaAccountMeta {
                pubkey: spl_token_program_pubkey(),
                is_signer: false,
                is_writable: false,
            },
        ],
        data: vec![1u8], // CreateIdempotent
    })
}

async fn confirm_signature_on_plane2(
    state: &DesktopAppState,
    session_epoch: u64,
    feed: &dyn PublicChainFeed,
    signature: &str,
    label: &str,
) -> Result<(), String> {
    const MAX_ATTEMPTS: usize = 15;
    const POLL_MS: u64 = if cfg!(test) { 10 } else { 2_000 };
    for attempt in 0..MAX_ATTEMPTS {
        state.verify_vault_session_epoch(session_epoch)?;
        match feed.fetch_signature_status(signature).await {
            Ok(SignatureConfirmationState::Confirmed { .. }) => return Ok(()),
            Ok(SignatureConfirmationState::Failed { err_json, .. }) => {
                return Err(format!("{label} tx {signature} failed on-chain ({err_json})"));
            }
            Ok(SignatureConfirmationState::NotFound | SignatureConfirmationState::Processed { .. })
            | Err(_) => {
                if attempt + 1 < MAX_ATTEMPTS {
                    tokio::time::sleep(Duration::from_millis(POLL_MS)).await;
                }
            }
        }
    }
    Err(format!(
        "{label} tx {signature} did not reach 'confirmed' status within confirmation timeout"
    ))
}

#[allow(clippy::too_many_arguments)]
async fn poll_burner_settlement(
    state: &DesktopAppState,
    session_epoch: u64,
    feed: &dyn PublicChainFeed,
    burner_pubkey: &SolanaPubkey,
    in_spec: &PrivacyCashAssetSpec,
    network: NetworkKind,
    min_sol_lamports: u64,
    min_spl_units: u64,
) -> Result<(), String> {
    const MAX_ATTEMPTS: usize = 15;
    const POLL_MS: u64 = if cfg!(test) { 10 } else { 1_500 };
    for attempt in 0..MAX_ATTEMPTS {
        state.verify_vault_session_epoch(session_epoch)?;
        let sol_ok = if min_sol_lamports == 0 {
            true
        } else {
            feed.fetch_account_lamports(burner_pubkey)
                .await
                .map(|b| b >= min_sol_lamports)
                .unwrap_or(false)
        };
        let spl_ok = if !sol_ok || in_spec.is_native_sol || min_spl_units == 0 {
            sol_ok
        } else {
            let mint = in_spec.mint_pubkey(network);
            feed.fetch_owner_token_accounts(burner_pubkey)
                .await
                .map(|accts| {
                    accts
                        .iter()
                        .filter(|a| a.mint == mint)
                        .map(|a| a.amount)
                        .sum::<u64>()
                        >= min_spl_units
                })
                .unwrap_or(false)
        };
        if sol_ok && spl_ok {
            return Ok(());
        }
        if attempt + 1 < MAX_ATTEMPTS {
            tokio::time::sleep(Duration::from_millis(POLL_MS)).await;
        }
    }
    Err("unshielded funds did not settle on burner Ghost before timeout".to_string())
}

/// Polls Plane 2 RPC after swap confirmation until the swapped output (`SOL` or `out_mint` ATA)
/// is actually visible on `ghost_pubkey` — preventing RPC indexer lag from running Clean Sweep on
/// stale empty state (Red-Team CRIT-1 & HIGH-4).
async fn poll_swap_output_visible(
    state: &DesktopAppState,
    session_epoch: u64,
    feed: &dyn PublicChainFeed,
    ghost_pubkey: &SolanaPubkey,
    out_spec: &PrivacyCashAssetSpec,
    network: NetworkKind,
    min_expected_sol: u64,
) -> Result<u64, String> {
    const MAX_ATTEMPTS: usize = 10;
    const POLL_MS: u64 = if cfg!(test) { 10 } else { 1_000 };
    for attempt in 0..MAX_ATTEMPTS {
        state.verify_vault_session_epoch(session_epoch)?;
        if out_spec.is_native_sol {
            if let Ok(bal) = feed.fetch_account_lamports(ghost_pubkey).await {
                if bal >= min_expected_sol {
                    return Ok(bal);
                }
            }
        } else {
            let out_mint = out_spec.mint_pubkey(network);
            if let Ok(accts) = feed.fetch_owner_token_accounts(ghost_pubkey).await {
                let bal: u64 = accts
                    .iter()
                    .filter(|a| a.mint == out_mint)
                    .map(|a| a.amount)
                    .sum();
                if bal > 0 {
                    return Ok(bal);
                }
            }
        }
        if attempt + 1 < MAX_ATTEMPTS {
            tokio::time::sleep(Duration::from_millis(POLL_MS)).await;
        }
    }
    Err(format!(
        "swapped {} output did not appear on RPC before auto-sweep poll timeout",
        out_spec.symbol
    ))
}

/// Expected output verification criteria enforced BEFORE permanently deleting/retiring a swap
/// burner Ghost's private key (Red-Team CRIT-1).
enum ExpectedSweepShielded {
    /// Flow A / C1 (`-> ShieldedVault`): swapped output MUST be confirmed shielded!
    OutputAsset {
        symbol: &'static str,
        is_native_sol: bool,
    },
    /// Flow B2 (`-> ExistingGhost / ExternalAddress`): output already transferred; sweeping leftover SOL only.
    LeftoverOnly,
}

/// Fail-safe Clean Sweep & Retire helper invoked while `state.tx_execution_lock` is ALREADY held.
///
/// Red-Team CRIT-1 & MED-3 Guarantees:
/// - NEVER retires `ghost_id` (which permanently deletes & zeroizes its `OsRng` Ed25519 key) unless:
///   1. `execute_wallet_clean_sweep_with_signer` succeeds,
///   2. ZERO warnings indicate stranded token balances or un-swept SPL/cleanup failures,
///   3. For Flow A/C1 (`OutputAsset`), the swapped output asset is actually present in
///      `report.shielded_spl_deposits` or `report.shielded_sol_deposit_lamports > 0`,
///   4. EVERY signature in `report.executed_tx_signatures` reaches authoritative `Confirmed` on Plane 2,
///   5. `state.verify_vault_session_epoch_locked(session_epoch, &guard)` passes inside the lock.
/// - On ANY failure above, keeps `ghost_id` ACTIVE in `Ghosts` and returns a clear recovery note.
async fn sweep_and_retire_swap_burner_locked(
    state: &DesktopAppState,
    session_epoch: u64,
    ghost_id: Uuid,
    ghost_pubkey: SolanaPubkey,
    expected_shielded: ExpectedSweepShielded,
) -> (Vec<String>, bool, Option<String>) {
    state.bridge_approvals.reject_for_ghost(ghost_id);
    state.bridge_service.revoke_ghost(ghost_id);

    if let Err(err) = state.verify_vault_session_epoch(session_epoch) {
        return (
            Vec::new(),
            false,
            Some(format!(
                "Swap confirmed on-chain, but vault locked before auto-sweep ({err}). Funds remain safely in Ghost {} ({}) — unlock and run Clean Sweep in Ghosts.",
                ghost_id,
                ghost_pubkey.to_base58()
            )),
        );
    }

    let pc_client = match state.require_isolated_privacy_client(
        CompartmentIsolationKey::GhostCompartment { ghost_id },
    ) {
        Ok(c) => c,
        Err(e) => {
            return (
                Vec::new(),
                false,
                Some(format!(
                    "Swap confirmed on-chain, but auto-sweep client failed ({e}). Burner Ghost {} ({}) was kept ACTIVE — run 1-click Clean Sweep in Ghosts.",
                    ghost_id,
                    ghost_pubkey.to_base58()
                )),
            );
        }
    };

    let signing_key = {
        let guard = match state.unlocked_vault.lock() {
            Ok(g) => g,
            Err(_) => {
                return (
                    Vec::new(),
                    false,
                    Some(format!(
                        "Swap confirmed on-chain, but vault lock was poisoned before auto-sweep. Burner Ghost {} was kept ACTIVE.",
                        ghost_id
                    )),
                );
            }
        };
        if let Err(e) = state.verify_vault_session_epoch_locked(session_epoch, &guard) {
            return (
                Vec::new(),
                false,
                Some(format!(
                    "Swap confirmed on-chain, but vault locked before auto-sweep ({e}). Burner Ghost {} was kept ACTIVE in Ghosts.",
                    ghost_id
                )),
            );
        }
        match guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())
            .and_then(|v| v.ghost_signing_key_for_sweep(ghost_id).map_err(|e| e.to_string()))
        {
            Ok(k) => k,
            Err(e) => {
                return (
                    Vec::new(),
                    false,
                    Some(format!(
                        "Swap confirmed on-chain, but could not access burner key for auto-sweep ({e}). Burner Ghost {} was kept ACTIVE in Ghosts.",
                        ghost_id
                    )),
                );
            }
        }
    };

    let exec_opts = CleanSweepExecutionOptions {
        submit_self_funded_via_relayer: false,
        retirement_reason: Some("Auto-retired after 0%-fee private Jupiter swap".to_string()),
        ..Default::default()
    };

    let sweep_res =
        execute_wallet_clean_sweep_with_signer(&pc_client, &signing_key, ghost_pubkey, &exec_opts)
            .await;
    drop(signing_key);

    match sweep_res {
        Ok(report) => {
            // Red-Team CRIT-1 check 1: Refuse retirement if ANY warning shows stranded tokens or failed sweep!
            let has_stranded_warning = report.warnings.iter().any(|w| {
                w.stranded_token_balance > 0
                    || matches!(
                        w.reason,
                        SkipReason::SupportedSplNeedsSolForNullifierRent
                            | SkipReason::InsufficientSolForCleanupTx
                            | SkipReason::AbandonedWithSubDustWallet
                    )
            });
            if has_stranded_warning {
                return (
                    report.executed_tx_signatures,
                    false,
                    Some(format!(
                        "Swap confirmed, but Clean Sweep reported skipped/stranded balance on Ghost {} ({}). Ghost was kept ACTIVE (private key preserved) — inspect and sweep in Ghosts.",
                        ghost_id,
                        ghost_pubkey.to_base58()
                    )),
                );
            }

            // Red-Team CRIT-1 check 2: Verify expected swapped output was actually shielded!
            match expected_shielded {
                ExpectedSweepShielded::OutputAsset {
                    symbol,
                    is_native_sol: true,
                } => {
                    if report.shielded_sol_deposit_lamports == 0 {
                        return (
                            report.executed_tx_signatures,
                            false,
                            Some(format!(
                                "Swap confirmed, but Clean Sweep did not shield {symbol} from Ghost {} ({}). Ghost was kept ACTIVE — open Ghosts to sweep safely.",
                                ghost_id,
                                ghost_pubkey.to_base58()
                            )),
                        );
                    }
                }
                ExpectedSweepShielded::OutputAsset {
                    symbol,
                    is_native_sol: false,
                } => {
                    let shielded_out = report
                        .shielded_spl_deposits
                        .iter()
                        .any(|(sym, amt, _)| sym == symbol && *amt > 0);
                    if !shielded_out {
                        return (
                            report.executed_tx_signatures,
                            false,
                            Some(format!(
                                "Swap confirmed, but Clean Sweep did not shield {symbol} from Ghost {} ({}). Ghost was kept ACTIVE (private key preserved) — open Ghosts to sweep safely.",
                                ghost_id,
                                ghost_pubkey.to_base58()
                            )),
                        );
                    }
                }
                ExpectedSweepShielded::LeftoverOnly => {}
            }

            // Red-Team CRIT-1 check 3: Authoritatively confirm EVERY sweep tx signature on-chain
            // BEFORE permanently deleting the burner Ghost's private key!
            for sig in &report.executed_tx_signatures {
                if let Err(confirm_err) = confirm_signature_on_plane2(
                    state,
                    session_epoch,
                    pc_client.chain_feed(),
                    sig,
                    "Auto Clean-Sweep",
                )
                .await
                {
                    return (
                        report.executed_tx_signatures,
                        false,
                        Some(format!(
                            "Swap confirmed, but Clean Sweep tx did not confirm before timeout ({confirm_err}). Burner Ghost {} ({}) was kept ACTIVE — verify in Ghosts before retiring.",
                            ghost_id,
                            ghost_pubkey.to_base58()
                        )),
                    );
                }
            }

            // Red-Team MED-3: Re-verify session epoch atomically INSIDE `unlocked_vault` lock!
            let retire_res = {
                let mut guard = match state.unlocked_vault.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return (
                            report.executed_tx_signatures,
                            false,
                            Some(format!(
                                "Swap & Clean Sweep confirmed on-chain, but vault lock was poisoned before retiring burner Ghost {}.",
                                ghost_id
                            )),
                        );
                    }
                };
                if let Err(e) = state.verify_vault_session_epoch_locked(session_epoch, &guard) {
                    return (
                        report.executed_tx_signatures,
                        false,
                        Some(format!(
                            "Swap & Clean Sweep confirmed on-chain, but vault session changed before retiring burner Ghost {} ({e}).",
                            ghost_id
                        )),
                    );
                }
                match guard.as_mut() {
                    Some(vault) => vault
                        .retire_ghost_compartment(
                            ghost_id,
                            "Auto-retired after 0%-fee private Jupiter swap".to_string(),
                        )
                        .map(|_| ())
                        .map_err(|e| e.to_string()),
                    None => Err("vault was locked before retiring burner Ghost".to_string()),
                }
            };
            state.bridge_approvals.reject_for_ghost(ghost_id);
            state.bridge_service.revoke_ghost(ghost_id);
            state.evict_compartment_network_state(CompartmentIsolationKey::GhostCompartment {
                ghost_id,
            });
            match retire_res {
                Ok(()) => (report.executed_tx_signatures, true, None),
                Err(e) => (
                    report.executed_tx_signatures,
                    false,
                    Some(format!(
                        "Swap & Clean Sweep confirmed on-chain, but Ghost {} retirement failed ({e}).",
                        ghost_id
                    )),
                ),
            }
        }
        Err(e) => (
            Vec::new(),
            false,
            Some(format!(
                "Swap confirmed on-chain, but automatic Clean Sweep hit an error ({e}). Burner Ghost {} ({}) was kept ACTIVE — open Ghosts and click Clean Sweep & Retire to shield your funds safely.",
                ghost_id,
                ghost_pubkey.to_base58()
            )),
        ),
    }
}

/// Executes an end-to-end 0%-fee Private Jupiter Swap over Tor using a disposable burner Ghost
/// (Flows A, B1, B2, and C).
pub(crate) async fn execute_private_jupiter_swap_inner(
    state: &DesktopAppState,
    req: PrivateSwapExecuteRequest,
) -> Result<PrivateSwapReceiptDto, String> {
    let _exec_guard = state.tx_execution_lock.lock().await;
    let session_epoch = state.current_vault_session_epoch()?;

    if req.expected_out_amount_units == 0 || req.min_out_amount_units == 0 {
        return Err(
            "Refresh the swap quote first: expected_out_amount_units and min_out_amount_units must be > 0"
                .to_string(),
        );
    }
    if req.min_out_amount_units > req.expected_out_amount_units {
        return Err(
            "Invalid swap slippage bounds: min_out_amount_units exceeds expected_out_amount_units"
                .to_string(),
        );
    }

    let pre = validate_swap_preflight(
        state,
        &req.source,
        &req.destination,
        &req.input_asset,
        &req.output_asset,
        req.amount_units,
        req.slippage_bps,
        Some(req.expected_out_amount_units),
    )?;
    let validated_relayer = validate_optional_relayer_url(state, req.relayer_url.as_deref())?;

    let tor_http = state.get_jupiter_tor_http()?;
    let jup = JupiterSwapClient::new(tor_http);

    let needs_prover = matches!(req.source, PrivateSwapSource::ShieldedVault)
        || matches!(req.destination, PrivateSwapDestination::ShieldedVault);
    if needs_prover {
        state.ensure_prover_loaded().await?;
    }
    state.verify_vault_session_epoch(session_epoch)?;

    // Red-Team HIGH-1: Do NOT artificially clamp Auto/RTSE (`None`) to 50 bps!
    // - Manual slippage (`Some(bps)`): clamp to `expected * (10_000 - bps) / 10_000`.
    // - Auto/RTSE (`None`): clamp only to Jupiter's 10% (`MAX_JUPITER_SLIPPAGE_BPS`) anti-tamper floor.
    let floor_bps = req.slippage_bps.unwrap_or(MAX_JUPITER_SLIPPAGE_BPS);
    let slippage_floor = ((u128::from(req.expected_out_amount_units)
        * u128::from(10_000u16.saturating_sub(floor_bps)))
        / 10_000u128) as u64;
    let authoritative_min_out = req
        .min_out_amount_units
        .min(req.expected_out_amount_units)
        .max(slippage_floor)
        .max(1);
    let max_allowed_slip = req.slippage_bps.unwrap_or(MAX_JUPITER_SLIPPAGE_BPS);

    // Phase 1: Prepare working Ghost (Flow A/B: unshield clean chunk into fresh Ghost; Flow C: verify Active Ghost).
    let (
        working_ghost_id,
        working_ghost_pubkey,
        unshield_signature,
        is_new_dest_ghost,
        live_rent_0,
        live_nullifier_pair_rent,
    ) = match &req.source {
        PrivateSwapSource::ShieldedVault => {
            let base_client = state.require_privacy_client()?;
            let rent_0 = base_client
                .chain_feed()
                .fetch_rent_exemption_lamports(0)
                .await
                .map_err(|e| format!("failed to fetch live Solana rent(0) before swap: {e}"))?;
            let nullifier_pair_rent = base_client
                .chain_feed()
                .fetch_nullifier_pair_rent_lamports()
                .await
                .map_err(|e| format!("failed to fetch live nullifier rent before swap: {e}"))?;

            // Red-Team CRIT-1 pre-flight guard: refuse tiny `-> ShieldedVault` SOL-output swaps
            // whose output would land below the sub-dust sweep floor!
            if matches!(req.destination, PrivateSwapDestination::ShieldedVault)
                && pre.out_spec.is_native_sol
            {
                let min_sweepable = min_safe_nonzero_swap_burner_leftover(
                    BASE_TX_FEE_LAMPORTS,
                    rent_0,
                    nullifier_pair_rent,
                );
                if req.expected_out_amount_units <= min_sweepable {
                    return Err(format!(
                        "Swap SOL output ({} lamports) is below Privacy Cash's minimum sweepable rent floor ({min_sweepable} lamports); increase swap amount",
                        req.expected_out_amount_units
                    ));
                }
            }

            let preview_order = jup
                .get_order(
                    &JupiterOrderRequest {
                        input_mint: pre.input_mint.clone(),
                        output_mint: pre.output_mint.clone(),
                        amount: req.amount_units,
                        taker: None,
                        slippage_bps: req.slippage_bps,
                    },
                    None,
                )
                .await
                .map_err(|e| format!("pre-flight Jupiter quote failed: {e}"))?;

            if preview_order.slippage_bps > max_allowed_slip {
                return Err(format!(
                    "Jupiter pre-flight slippage ({} bps) exceeds allowed cap ({max_allowed_slip} bps); refresh quote and retry",
                    preview_order.slippage_bps
                ));
            }
            if preview_order.out_amount < authoritative_min_out {
                return Err(format!(
                    "swap price moved below your slippage tolerance ({} < {}); refresh quote and retry",
                    preview_order.out_amount, authoritative_min_out
                ));
            }
            if let Some(loss_pct) = compute_effective_loss_pct(&preview_order) {
                if !loss_pct.is_finite() || loss_pct > MAX_HARD_PRICE_IMPACT_PCT {
                    return Err(format!(
                        "blocked swap: price impact / USD loss ({loss_pct:.2}%) exceeds {MAX_HARD_PRICE_IMPACT_PCT:.1}% safety ceiling"
                    ));
                }
            }

            // Resolve active relayer BEFORE computing SPL gas cushion so we know whether flash-sponsor exists (MED-5).
            state.verify_vault_session_epoch(session_epoch)?;
            let pre_iso_client = state.require_isolated_privacy_client(
                CompartmentIsolationKey::EphemeralOperation {
                    op_id: Uuid::new_v4(),
                },
            )?;
            let relayer_cfg = match validated_relayer.as_deref() {
                Some(u) => pre_iso_client
                    .resolve_relayer_by_url(u)
                    .map_err(|e| e.to_string())?,
                None => pre_iso_client
                    .active_relayer()
                    .map_err(|e| e.to_string())?,
            };
            let has_flash_sponsor = relayer_cfg.flash_sponsor_pubkey.is_some();

            let jup_sol_fees = preview_order
                .signature_fee_lamports
                .saturating_add(preview_order.prioritization_fee_lamports)
                .saturating_add(preview_order.rent_fee_lamports);
            let extra_dest_ata = matches!(
                req.destination,
                PrivateSwapDestination::ExistingGhost { .. }
                    | PrivateSwapDestination::ExternalAddress { .. }
            );

            let (primary_funding_units, extra_sol_gas_units) = if pre.in_spec.is_native_sol {
                let overhead = jup_sol_fees
                    .saturating_add(ATA_RENT_BUFFER_LAMPORTS)
                    .saturating_add(if extra_dest_ata {
                        ATA_RENT_BUFFER_LAMPORTS + BASE_TX_FEE_LAMPORTS
                    } else {
                        0
                    });
                let clean_sol = compute_clean_round_sol_swap_funding(
                    req.amount_units,
                    overhead,
                    rent_0,
                    nullifier_pair_rent,
                )?;
                (clean_sol, None)
            } else {
                let extra_sol = compute_spl_swap_extra_sol_gas(
                    &preview_order,
                    &req.destination,
                    pre.out_spec.is_native_sol,
                    has_flash_sponsor,
                );
                (req.amount_units, extra_sol)
            };

            let primary_wd_quote = pre_iso_client
                .quote_withdrawal(pre.in_spec.symbol, primary_funding_units, &relayer_cfg)
                .await
                .map_err(|e| format!("Privacy Cash {} exit check failed: {e}", pre.in_spec.symbol))?;
            let extra_sol_wd_quote = if let Some(gas_sol) = extra_sol_gas_units {
                Some(
                    pre_iso_client
                        .quote_withdrawal("SOL", gas_sol, &relayer_cfg)
                        .await
                        .map_err(|e| {
                            format!(
                                "SPL swap requires a clean {:.2} SOL gas/ATA cushion from Shielded SOL (100% returned on Clean Sweep): {e}",
                                gas_sol as f64 / 1_000_000_000.0
                            )
                        })?,
                )
            } else {
                None
            };

            let (ghost_label, is_new_dest) = match &req.destination {
                PrivateSwapDestination::NewFreshGhost { label } => {
                    let lbl = label
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| format!("Swap Ghost ({})", pre.out_spec.symbol));
                    (lbl, true)
                }
                _ => (
                    format!("Swap Burner ({} -> {})", pre.in_spec.symbol, pre.out_spec.symbol),
                    false,
                ),
            };
            // Red-Team MED-2: Size NewFreshGhost's SOL cap cleanly when swapping SPL -> SOL!
            let sol_cap_lamports = if pre.in_spec.is_native_sol {
                primary_funding_units.max(SPL_SWAP_SOL_GAS_CUSHION_LARGE_LAMPORTS)
            } else if is_new_dest && pre.out_spec.is_native_sol {
                preview_order
                    .out_amount
                    .saturating_add(extra_sol_gas_units.unwrap_or(0))
                    .saturating_add(SPL_SWAP_SOL_GAS_CUSHION_LARGE_LAMPORTS)
            } else {
                extra_sol_gas_units
                    .unwrap_or(SPL_SWAP_SOL_GAS_CUSHION_LARGE_LAMPORTS)
                    .max(SPL_SWAP_SOL_GAS_CUSHION_LARGE_LAMPORTS)
            };

            let burner = {
                let mut guard = state
                    .unlocked_vault
                    .lock()
                    .map_err(|_| "vault mutex poisoned".to_string())?;
                state.verify_vault_session_epoch_locked(session_epoch, &guard)?;
                let vault = guard
                    .as_mut()
                    .ok_or_else(|| "vault is locked".to_string())?;
                vault
                    .create_ghost_compartment(ghost_label, sol_cap_lamports, None)
                    .map_err(|e| e.to_string())?
            };

            state.verify_vault_session_epoch(session_epoch)?;
            let ghost_pc_client = state.require_isolated_privacy_client(
                CompartmentIsolationKey::GhostCompartment {
                    ghost_id: burner.id,
                },
            )?;
            let (unshield_rcpt, _q, _bundle) = match ghost_pc_client
                .unshield_via_relayer_detailed_with_quote(
                    UnshieldRequest {
                        asset_symbol: pre.in_spec.symbol.to_string(),
                        target_net_units: primary_funding_units,
                        destination_pubkey: burner.pubkey,
                        relayer_url: relayer_cfg.base_url.clone(),
                    },
                    Some(primary_wd_quote),
                )
                .await
            {
                Ok(v) => v,
                Err(e) => {
                    // Red-Team LOW-1: Only if unshield failed locally BEFORE broadcast (insufficient
                    // balance/UTXO/prover/quote), retire the untouched 0-SOL burner to avoid clutter!
                    let is_pre_broadcast = matches!(
                        e,
                        zk_privacy_rails::RailError::Prover(_)
                            | zk_privacy_rails::RailError::GrossUp(_)
                            | zk_privacy_rails::RailError::UtxoSelect(_)
                    );
                    if is_pre_broadcast {
                        if let Ok(mut guard) = state.unlocked_vault.lock() {
                            if state
                                .verify_vault_session_epoch_locked(session_epoch, &guard)
                                .is_ok()
                            {
                                if let Some(vault) = guard.as_mut() {
                                    let _ = vault.retire_ghost_compartment(
                                        burner.id,
                                        "Auto-cleaned unused burner after pre-broadcast unshield abort"
                                            .to_string(),
                                    );
                                }
                            }
                        }
                    }
                    return Err(format!(
                        "failed unshielding {} into burner Ghost: {e}",
                        pre.in_spec.symbol
                    ));
                }
            };

            if let Some(gas_sol) = extra_sol_gas_units {
                let _ = ghost_pc_client
                    .unshield_via_relayer_detailed_with_quote(
                        UnshieldRequest {
                            asset_symbol: "SOL".to_string(),
                            target_net_units: gas_sol,
                            destination_pubkey: burner.pubkey,
                            relayer_url: relayer_cfg.base_url.clone(),
                        },
                        extra_sol_wd_quote,
                    )
                    .await
                    .map_err(|e| {
                        format!(
                            "burner Ghost {} funded with {} (tx {}), but SOL gas cushion failed (open Ghosts and run 1-click Clean Sweep to recover): {e}",
                            burner.id, pre.in_spec.symbol, unshield_rcpt.signature
                        )
                    })?;
            }

            {
                let mut guard = state
                    .unlocked_vault
                    .lock()
                    .map_err(|_| "vault mutex poisoned".to_string())?;
                state.verify_vault_session_epoch_locked(session_epoch, &guard)?;
                if let Some(vault) = guard.as_mut() {
                    let sol_funded = if pre.in_spec.is_native_sol {
                        primary_funding_units
                    } else {
                        extra_sol_gas_units.unwrap_or(0)
                    };
                    if sol_funded > 0 {
                        let _ = vault.record_ghost_funding(burner.id, sol_funded);
                    }
                }
            }

            let min_sol_settled = if pre.in_spec.is_native_sol {
                primary_funding_units
            } else {
                extra_sol_gas_units.unwrap_or(0)
            };
            let min_spl_settled = if pre.in_spec.is_native_sol {
                0
            } else {
                req.amount_units
            };
            poll_burner_settlement(
                state,
                session_epoch,
                ghost_pc_client.chain_feed(),
                &burner.pubkey,
                pre.in_spec,
                pre.network,
                min_sol_settled,
                min_spl_settled,
            )
            .await
            .map_err(|e| {
                format!(
                    "{e} (unshield tx {}; funds remain safely in burner Ghost {} — run Clean Sweep in Ghosts to recover)",
                    unshield_rcpt.signature, burner.id
                )
            })?;

            (
                burner.id,
                burner.pubkey,
                Some(unshield_rcpt.signature),
                is_new_dest,
                rent_0,
                nullifier_pair_rent,
            )
        }
        PrivateSwapSource::ActiveGhost { .. } => {
            let (gid, gpk) = pre
                .active_source_ghost_pubkey
                .ok_or_else(|| "missing source active ghost".to_string())?;
            let ghost_pc_client = state.require_isolated_privacy_client(
                CompartmentIsolationKey::GhostCompartment { ghost_id: gid },
            )?;
            let rpc_feed = ghost_pc_client.chain_feed();
            let rent_0 = rpc_feed
                .fetch_rent_exemption_lamports(0)
                .await
                .unwrap_or(890_880);
            let nullifier_rent = rpc_feed
                .fetch_nullifier_pair_rent_lamports()
                .await
                .unwrap_or(1_907_040);

            let current_sol = rpc_feed
                .fetch_account_lamports(&gpk)
                .await
                .map_err(|e| format!("failed fetching Active Ghost SOL balance: {e}"))?;

            if pre.in_spec.is_native_sol {
                if current_sol < req.amount_units {
                    return Err(format!(
                        "Active Ghost SOL balance ({current_sol}) is below swap input ({})",
                        req.amount_units
                    ));
                }
            } else {
                let mint = pre.in_spec.mint_pubkey(pre.network);
                let accts = rpc_feed
                    .fetch_owner_token_accounts(&gpk)
                    .await
                    .map_err(|e| format!("failed fetching Active Ghost token accounts: {e}"))?;
                let spl_bal: u64 = accts
                    .iter()
                    .filter(|a| a.mint == mint)
                    .map(|a| a.amount)
                    .sum();
                if spl_bal < req.amount_units {
                    return Err(format!(
                        "Active Ghost {} balance ({spl_bal}) is below swap input ({})",
                        pre.in_spec.symbol, req.amount_units
                    ));
                }
            }

            // Red-Team CRIT-1 pre-flight guard for Flow C1 (`ActiveGhost -> ShieldedVault`):
            // Ensure the Ghost will have enough post-swap SOL to shield SPL output (when no flash
            // sponsor is active), or that SOL output exceeds the sweepable rent floor!
            if matches!(req.destination, PrivateSwapDestination::ShieldedVault) {
                let has_flash_sponsor = ghost_pc_client
                    .active_relayer()
                    .ok()
                    .is_some_and(|r| r.flash_sponsor_pubkey.is_some());
                if !pre.out_spec.is_native_sol && !has_flash_sponsor {
                    let post_swap_sol = if pre.in_spec.is_native_sol {
                        current_sol.saturating_sub(req.amount_units)
                    } else {
                        current_sol
                    };
                    let min_spl_sweep_sol = nullifier_rent.saturating_add(20_000);
                    if post_swap_sol < min_spl_sweep_sol {
                        return Err(format!(
                            "Active Ghost needs at least {min_spl_sweep_sol} lamports (~0.002 SOL) leftover after swap to pay Privacy Cash nullifier rent for sweeping {} back into Private Wallet (keep ~0.003 SOL reserve or swap into the same Ghost)",
                            pre.out_spec.symbol
                        ));
                    }
                } else if pre.out_spec.is_native_sol {
                    let min_sweepable = min_safe_nonzero_swap_burner_leftover(
                        BASE_TX_FEE_LAMPORTS,
                        rent_0,
                        nullifier_rent,
                    );
                    if current_sol.saturating_add(req.expected_out_amount_units) <= min_sweepable {
                        return Err(format!(
                            "Post-swap SOL balance would be below Privacy Cash's minimum sweepable floor ({min_sweepable} lamports)"
                        ));
                    }
                }
            }

            (gid, gpk, None, false, rent_0, nullifier_rent)
        }
    };

    let working_ghost_addr = working_ghost_pubkey.to_base58();
    let swap_ephemeral_iso = JupiterSwapClient::new_ephemeral_session_isolation();

    // Step 3: Fetch live signable Jupiter Swap V2 order with `taker = working_ghost_pubkey` over Tor.
    state.verify_vault_session_epoch(session_epoch)?;
    let live_order = jup
        .get_order_with_isolation(
            swap_ephemeral_iso,
            &JupiterOrderRequest {
                input_mint: pre.input_mint.clone(),
                output_mint: pre.output_mint.clone(),
                amount: req.amount_units,
                taker: Some(working_ghost_addr.clone()),
                slippage_bps: req.slippage_bps,
            },
            None,
        )
        .await
        .map_err(|e| {
            format!(
                "Jupiter /swap/v2/order failed ({e}). Any funded balance remains safely in Ghost {} ({}) — run Clean Sweep in Ghosts to recover.",
                working_ghost_id, working_ghost_addr
            )
        })?;

    // Red-Team MED-2: Check SOL gas sufficiency for BOTH SOL-input AND SPL-input non-gasless swaps!
    let working_pc_client = state.require_isolated_privacy_client(
        CompartmentIsolationKey::GhostCompartment {
            ghost_id: working_ghost_id,
        },
    )?;
    let rpc_feed = working_pc_client.chain_feed();
    let required_jup_sol = live_order
        .signature_fee_lamports
        .saturating_add(live_order.prioritization_fee_lamports)
        .saturating_add(live_order.rent_fee_lamports);
    if !live_order.gasless && required_jup_sol > 0 {
        let current_sol = rpc_feed
            .fetch_account_lamports(&working_ghost_pubkey)
            .await
            .unwrap_or(0);
        let needed_sol = if pre.in_spec.is_native_sol {
            req.amount_units.saturating_add(required_jup_sol)
        } else {
            required_jup_sol
        };
        if current_sol < needed_sol {
            return Err(format!(
                "Jupiter route requires {needed_sol} lamports (input + gas/rent), but Ghost {} has {current_sol} lamports; aborting before signing (funds remain safely in Ghost {})",
                working_ghost_id, working_ghost_id
            ));
        }
    }

    // Step 4: Strict Pre-Sign `v0` + Instruction Safety Audit & Isolated Burner Ghost Signing!
    let input_mint_pubkey = if pre.in_spec.is_native_sol {
        SolanaPubkey::from_base58(JUPITER_WRAPPED_SOL_MINT).expect("valid WSOL mint")
    } else {
        pre.in_spec.mint_pubkey(pre.network)
    };
    let unsigned_wire = validate_jupiter_order_and_tx_before_sign(
        &live_order,
        working_ghost_pubkey,
        pre.in_spec.is_native_sol,
        input_mint_pubkey,
        authoritative_min_out,
        req.slippage_bps,
        &pre.forbidden_other_signers,
    )
    .map_err(|e| {
        format!(
            "{e}. Funds remain safely in Ghost {} ({}) — run Clean Sweep in Ghosts if needed.",
            working_ghost_id, working_ghost_addr
        )
    })?;

    let request_id = live_order.request_id.clone().ok_or_else(|| {
        format!(
            "Jupiter order missing requestId. Funds remain safely in Ghost {}.",
            working_ghost_id
        )
    })?;

    let signed_wire = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        state.verify_vault_session_epoch_locked(session_epoch, &guard)?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let (signed, _burner_sig_b58, _summary) =
            sign_solana_wire_tx(&unsigned_wire, working_ghost_pubkey, |msg, _ver| {
                vault
                    .sign_with_ghost(working_ghost_id, msg)
                    .map_err(|e| e.to_string())
            })
            .map_err(|e| format!("failed signing Jupiter swap with burner Ghost: {e}"))?;
        signed
    };
    // Red-Team HIGH-2: Extract authoritative `signatures[0]` (fee payer's signature, NEVER `signatures[1]`!)
    let fee_payer_sig_opt = inspect_legacy_or_v0_instructions(&signed_wire)
        .ok()
        .map(|i| i.fee_payer_signature)
        .filter(|sig| sig.iter().any(|&b| b != 0))
        .map(|sig| zk_wallet_core::SolanaSignature::new(sig).to_base58());

    let signed_b64 = BASE64.encode(&signed_wire);

    // Step 5: Submit signed tx via `POST /swap/v2/execute` over Tor (STRICTLY ZERO RETRIES!)
    //         and authoritatively confirm on-chain via Plane 2 `getSignatureStatuses`.
    state.verify_vault_session_epoch(session_epoch)?;
    let exec_resp = jup
        .execute_order_with_isolation(
            swap_ephemeral_iso,
            &signed_b64,
            &request_id,
            live_order.last_valid_block_height,
            None,
        )
        .await
        .map_err(|e| {
            format!(
                "Jupiter /swap/v2/execute transport error ({e}). Did NOT auto-retry. Check Ghost {} ({}) in Ghosts to verify or Clean Sweep.",
                working_ghost_id, working_ghost_addr
            )
        })?;

    let swap_signature_opt = exec_resp.signature.clone().or(fee_payer_sig_opt);

    let swap_signature = if !exec_resp.is_success {
        let landed_sig = match swap_signature_opt {
            Some(ref sig)
                if matches!(
                    rpc_feed.fetch_signature_status(sig).await,
                    Ok(SignatureConfirmationState::Confirmed { .. })
                ) =>
            {
                Some(sig.clone())
            }
            _ => None,
        };
        match landed_sig {
            Some(sig) => sig,
            None => {
                let reason = exec_resp
                    .error
                    .unwrap_or_else(|| format!("status={}", exec_resp.status));
                return Err(format!(
                    "Jupiter swap did not succeed ({reason}). Funds remain safely in Ghost {} ({}) — open Ghosts to Clean Sweep & Recover.",
                    working_ghost_id, working_ghost_addr
                ));
            }
        }
    } else {
        let sig = swap_signature_opt.ok_or_else(|| {
            format!(
                "Jupiter /swap/v2/execute succeeded without returning a Solana tx signature. Ghost {} ({}) was kept ACTIVE — check balances in Ghosts.",
                working_ghost_id, working_ghost_addr
            )
        })?;
        confirm_signature_on_plane2(state, session_epoch, rpc_feed, &sig, "Jupiter swap")
            .await
            .map_err(|e| {
                format!(
                    "{e}. Funds remain safely in Ghost {} ({}) — open Ghosts to check or Clean Sweep.",
                    working_ghost_id, working_ghost_addr
                )
            })?;
        sig
    };

    let mut realized_out_units = exec_resp
        .output_amount_result
        .filter(|&v| v > 0)
        .unwrap_or(live_order.out_amount);

    // Step 6: Post-Swap Settlement Polling, Forwarding & Verified Fail-Safe Clean-Sweep & Retire!
    let mut transfer_signature: Option<String> = None;
    let mut sweep_signatures: Vec<String> = Vec::new();
    let mut burner_retired = false;
    let mut auto_sweep_pending_recovery = false;
    let mut recovery_note: Option<String> = None;
    let mut dest_ghost_id: Option<String> = None;
    let mut dest_ghost_addr: Option<String> = None;

    match &req.destination {
        PrivateSwapDestination::ShieldedVault => {
            // Red-Team CRIT-1: Wait for swapped output to appear on Plane 2 RPC BEFORE running Clean Sweep!
            let min_sol_expected = if pre.out_spec.is_native_sol {
                min_safe_nonzero_swap_burner_leftover(
                    BASE_TX_FEE_LAMPORTS,
                    live_rent_0,
                    live_nullifier_pair_rent,
                )
            } else {
                0
            };
            match poll_swap_output_visible(
                state,
                session_epoch,
                rpc_feed,
                &working_ghost_pubkey,
                pre.out_spec,
                pre.network,
                min_sol_expected,
            )
            .await
            {
                Ok(_) => {
                    let (sigs, retired, note) = sweep_and_retire_swap_burner_locked(
                        state,
                        session_epoch,
                        working_ghost_id,
                        working_ghost_pubkey,
                        ExpectedSweepShielded::OutputAsset {
                            symbol: pre.out_spec.symbol,
                            is_native_sol: pre.out_spec.is_native_sol,
                        },
                    )
                    .await;
                    sweep_signatures = sigs;
                    burner_retired = retired;
                    auto_sweep_pending_recovery = !retired;
                    recovery_note = note;
                }
                Err(poll_err) => {
                    burner_retired = false;
                    auto_sweep_pending_recovery = true;
                    recovery_note = Some(format!(
                        "Swap confirmed on-chain ({swap_signature}), but {poll_err}. Burner Ghost {} ({}) was kept ACTIVE (private key preserved) — open Ghosts and click Clean Sweep & Retire.",
                        working_ghost_id, working_ghost_addr
                    ));
                }
            }
        }
        PrivateSwapDestination::NewFreshGhost { .. } => {
            debug_assert!(is_new_dest_ghost);
            // Red-Team MED-2: Record swapped SOL output on the newly created Ghost's funding counter.
            if pre.out_spec.is_native_sol {
                if let Ok(mut guard) = state.unlocked_vault.lock() {
                    if state
                        .verify_vault_session_epoch_locked(session_epoch, &guard)
                        .is_ok()
                    {
                        if let Some(vault) = guard.as_mut() {
                            let _ = vault.record_ghost_funding(working_ghost_id, realized_out_units);
                        }
                    }
                }
            }
            dest_ghost_id = Some(working_ghost_id.to_string());
            dest_ghost_addr = Some(working_ghost_addr.clone());
        }
        PrivateSwapDestination::ExistingGhost { .. }
            if matches!(req.source, PrivateSwapSource::ActiveGhost { .. }) =>
        {
            dest_ghost_id = Some(working_ghost_id.to_string());
            dest_ghost_addr = Some(working_ghost_addr.clone());
        }
        PrivateSwapDestination::ExistingGhost { .. }
        | PrivateSwapDestination::ExternalAddress { .. } => {
            let (target_pubkey, dest_remaining_sol_cap) =
                match (pre.existing_dest_ghost, pre.external_dest_pubkey) {
                    (Some((dg_id, pk, rem_cap)), _) => {
                        dest_ghost_id = Some(dg_id.to_string());
                        dest_ghost_addr = Some(pk.to_base58());
                        (pk, Some(rem_cap))
                    }
                    (None, Some(pk)) => (pk, None),
                    (None, None) => {
                        return Err(
                            "internal error: missing validated swap transfer target".to_string()
                        );
                    }
                };

            let transfer_outcome: Result<(String, u64), String> = async {
                state.verify_vault_session_epoch(session_epoch)?;
                // Red-Team HIGH-4: Poll until swapped output settles on burner BEFORE building transfer!
                let observed_out_bal = poll_swap_output_visible(
                    state,
                    session_epoch,
                    rpc_feed,
                    &working_ghost_pubkey,
                    pre.out_spec,
                    pre.network,
                    if pre.out_spec.is_native_sol {
                        BASE_TX_FEE_LAMPORTS + 1
                    } else {
                        0
                    },
                )
                .await?;

                let recent_blockhash = rpc_feed.fetch_latest_blockhash().await.map_err(|e| {
                    format!("failed fetching blockhash for swap output transfer: {e}")
                })?;

                let (ixs, actual_transferred) = if pre.out_spec.is_native_sol {
                    let burner_sol = observed_out_bal;
                    let min_leftover = min_safe_nonzero_swap_burner_leftover(
                        BASE_TX_FEE_LAMPORTS,
                        live_rent_0,
                        live_nullifier_pair_rent,
                    );
                    let mut desired = realized_out_units;
                    // Red-Team MED-2: Respect ExistingGhost remaining SOL cap!
                    if let Some(rem_cap) = dest_remaining_sol_cap {
                        desired = desired.min(rem_cap);
                    }
                    if desired == 0 {
                        return Err(
                            "destination Ghost SOL funding cap reached; cannot forward SOL output"
                                .to_string(),
                        );
                    }
                    let max_exact_zero = burner_sol.saturating_sub(BASE_TX_FEE_LAMPORTS);
                    if max_exact_zero == 0 {
                        return Err(
                            "burner Ghost has insufficient SOL to pay transfer fee".to_string()
                        );
                    }
                    // Red-Team HIGH-4: NEVER silently under-deliver 1 lamport!
                    let send_lamports = if burner_sol
                        >= desired
                            .saturating_add(BASE_TX_FEE_LAMPORTS)
                            .saturating_add(min_leftover)
                    {
                        desired
                    } else if desired >= max_exact_zero {
                        // Send exact-zero emptying burner cleanly without hitting rent dead zone
                        max_exact_zero
                    } else {
                        // Leftover would land in `(1..min_leftover)` rent dead zone.
                        // If sending full `max_exact_zero` stays within ExistingGhost cap (if any),
                        // sweep cleanly; otherwise abort safely keeping burner ACTIVE!
                        let can_send_all = dest_remaining_sol_cap
                            .is_none_or(|cap| max_exact_zero <= cap);
                        if can_send_all {
                            max_exact_zero
                        } else {
                            return Err(format!(
                                "forwarding {desired} lamports would leave burner in rent dead zone without exceeding Ghost cap; sweep manually in Ghosts"
                            ));
                        }
                    };
                    (
                        vec![build_system_transfer_ix(
                            &working_ghost_pubkey,
                            &target_pubkey,
                            send_lamports,
                        )],
                        send_lamports,
                    )
                } else {
                    let out_mint = pre.out_spec.mint_pubkey(pre.network);
                    let expected_src_ata =
                        derive_associated_token_address(&working_ghost_pubkey, &out_mint)
                            .map_err(|e| e.to_string())?;
                    let accts = rpc_feed
                        .fetch_owner_token_accounts(&working_ghost_pubkey)
                        .await
                        .map_err(|e| format!("failed reading burner output token balance: {e}"))?;
                    let src_acct = accts
                        .iter()
                        .find(|a| a.mint == out_mint && a.amount > 0)
                        .ok_or_else(|| {
                            "burner Ghost has zero settled output tokens to transfer".to_string()
                        })?;
                    if src_acct.program_kind != TokenProgramKind::SplToken
                        || src_acct.address != expected_src_ata
                    {
                        return Err(
                            "burner output token account is not a standard SPL ATA; recover via Clean Sweep in Ghosts"
                                .to_string(),
                        );
                    }
                    let send_units = realized_out_units.min(src_acct.amount);
                    if send_units == 0 {
                        return Err("burner Ghost has zero output tokens to transfer".to_string());
                    }
                    let dst_ata = derive_associated_token_address(&target_pubkey, &out_mint)
                        .map_err(|e| e.to_string())?;
                    (
                        vec![
                            build_create_ata_idempotent_ix(
                                working_ghost_pubkey,
                                dst_ata,
                                target_pubkey,
                                out_mint,
                            )?,
                            build_spl_transfer_checked_ix(
                                expected_src_ata,
                                out_mint,
                                dst_ata,
                                working_ghost_pubkey,
                                send_units,
                                pre.out_spec.decimals,
                            ),
                        ],
                        send_units,
                    )
                };

                let signing_key = {
                    let guard = state
                        .unlocked_vault
                        .lock()
                        .map_err(|_| "vault mutex poisoned".to_string())?;
                    state.verify_vault_session_epoch_locked(session_epoch, &guard)?;
                    let vault = guard
                        .as_ref()
                        .ok_or_else(|| "vault is locked".to_string())?;
                    vault
                        .ghost_signing_key_for_sweep(working_ghost_id)
                        .map_err(|e| e.to_string())?
                };
                let (wire, _sig) =
                    compile_and_sign_v0_tx(&signing_key, &recent_blockhash, &ixs, &[])
                        .map_err(|e| e.to_string())?;
                drop(signing_key);

                let sig = rpc_feed
                    .send_raw_transaction(&wire)
                    .await
                    .map_err(|e| format!("output transfer broadcast failed: {e}"))?;
                confirm_signature_on_plane2(
                    state,
                    session_epoch,
                    rpc_feed,
                    &sig,
                    "Swap output transfer",
                )
                .await?;
                Ok((sig, actual_transferred))
            }
            .await;

            match transfer_outcome {
                Ok((sig, transferred_units)) => {
                    transfer_signature = Some(sig);
                    realized_out_units = transferred_units;
                    if let Some((dg_id, _, _)) = pre.existing_dest_ghost {
                        if pre.out_spec.is_native_sol {
                            if let Ok(mut guard) = state.unlocked_vault.lock() {
                                if state
                                    .verify_vault_session_epoch_locked(session_epoch, &guard)
                                    .is_ok()
                                {
                                    if let Some(vault) = guard.as_mut() {
                                        let _ = vault.record_ghost_funding(dg_id, transferred_units);
                                    }
                                }
                            }
                        }
                    }
                    let (sigs, retired, note) = sweep_and_retire_swap_burner_locked(
                        state,
                        session_epoch,
                        working_ghost_id,
                        working_ghost_pubkey,
                        ExpectedSweepShielded::LeftoverOnly,
                    )
                    .await;
                    sweep_signatures = sigs;
                    burner_retired = retired;
                    auto_sweep_pending_recovery = !retired;
                    recovery_note = note;
                }
                Err(e) => {
                    burner_retired = false;
                    auto_sweep_pending_recovery = true;
                    recovery_note = Some(format!(
                        "Swap confirmed on-chain ({swap_signature}), but forwarding output to target failed ({e}). Swapped funds remain safely in burner Ghost {} ({}) — open Ghosts to Clean Sweep & Recover.",
                        working_ghost_id, working_ghost_addr
                    ));
                }
            }
        }
        PrivateSwapDestination::LedgerColdAccount { .. } => {
            unreachable!("LedgerColdAccount already rejected in pre-flight")
        }
    }

    // Step 7: Automatically refresh local shielded balances for BOTH input & output assets (+ SOL)!
    let mut sync_assets = vec![pre.in_spec.symbol.to_string(), pre.out_spec.symbol.to_string()];
    if !sync_assets.iter().any(|s| s == "SOL") {
        sync_assets.push("SOL".to_string());
    }
    best_effort_post_tx_sync(state, session_epoch, &sync_assets, true).await;

    Ok(PrivateSwapReceiptDto {
        input_asset: pre.in_spec.symbol.to_string(),
        output_asset: pre.out_spec.symbol.to_string(),
        in_amount_units: req.amount_units,
        out_amount_units: realized_out_units,
        swap_signature,
        unshield_signature,
        transfer_signature,
        sweep_signatures,
        burner_ghost_id: if is_new_dest_ghost
            || (matches!(req.source, PrivateSwapSource::ActiveGhost { .. })
                && matches!(req.destination, PrivateSwapDestination::ExistingGhost { .. }))
        {
            None
        } else {
            Some(working_ghost_id.to_string())
        },
        burner_ghost_address: if is_new_dest_ghost
            || (matches!(req.source, PrivateSwapSource::ActiveGhost { .. })
                && matches!(req.destination, PrivateSwapDestination::ExistingGhost { .. }))
        {
            None
        } else {
            Some(working_ghost_addr)
        },
        burner_retired,
        destination_ghost_id: dest_ghost_id,
        destination_ghost_address: dest_ghost_addr,
        auto_sweep_pending_recovery,
        recovery_note,
    })
}

// ============================================================================
// Tauri v2 IPC Command Entrypoints
// ============================================================================

#[tauri::command]
pub async fn quote_private_jupiter_swap(
    state: State<'_, DesktopAppState>,
    request: PrivateSwapQuoteRequest,
) -> Result<PrivateSwapQuoteDto, String> {
    quote_private_jupiter_swap_inner(&state, request).await
}

#[tauri::command]
pub async fn execute_private_jupiter_swap(
    state: State<'_, DesktopAppState>,
    request: PrivateSwapExecuteRequest,
) -> Result<PrivateSwapReceiptDto, String> {
    execute_private_jupiter_swap_inner(&state, request).await
}
