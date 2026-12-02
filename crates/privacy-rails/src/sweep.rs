//! Zero-Leak Stealth Receive (SOL auto-shield + 1-tx atomic flash-sponsor SPL) and
//! Clean Sweep & Burn (SPL + Token-2022) execution engine with mandatory permanent retirement.
//!
//! All planning and anti-leak conservation decisions delegate strictly to the 4th Stage-1 Formal
//! Verification Core (`zk_wallet_core::clean_sweep_plan::plan_clean_sweep`).

use crate::assets::resolve_asset_by_mint;
use crate::client::PrivacyCashClient;
use crate::protocol::{
    build_partially_signed_tx_for_sponsor, SolanaInstruction, SolanaTxWireVersion, TxV1Config,
};
use crate::relayer::{
    RelayerEndpointConfig, RelayerFlashSponsorSplRequest, RelayerSignedDepositRequest,
};
use crate::sync::fetch_onchain_global_config;
use crate::token_ops::{
    build_spl_burn_ix, build_spl_close_account_ix, build_system_transfer_ix,
    build_token2022_apply_pending_balance_ix, build_token2022_empty_confidential_account_ix,
    build_token2022_harvest_confidential_withheld_to_mint_ix,
    build_token2022_harvest_withheld_tokens_to_mint_ix, spl_token_program_pubkey,
    ConfidentialCleanupContext, ParsedTokenAccount, Token2022MintSweepFlags,
};
use crate::RailError;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;
use zk_wallet_core::clean_sweep_plan::{
    plan_clean_sweep, verify_clean_sweep_invariants, AccountAction, AccountSweepInput,
    CleanSweepPlan, SolDisposition, SweepContext, TrappedRentWarning,
};
use zk_wallet_core::{SolanaPubkey, UnlockedVault};

/// Optional execution parameters for Clean Sweep & Burn or Stealth Receive auto-shielding.
#[derive(Debug, Clone, Default)]
pub struct CleanSweepExecutionOptions {
    /// Optional non-custodial flash-sponsor relayer config for `0 SOL` supported SPL receives.
    pub flash_sponsor_relayer: Option<RelayerEndpointConfig>,
    /// Optional per-mint Token-2022 extension flags (e.g., paused mint, harvest disabled).
    pub mint_flags: BTreeMap<SolanaPubkey, Token2022MintSweepFlags>,
    /// Optional per-account pre-verified confidential-balance cleanup proofs/contexts.
    pub confidential_contexts: BTreeMap<SolanaPubkey, ConfidentialCleanupContext>,
    /// If true, submits self-funded deposit txs via relayer (`/deposit`, `/deposit/spl`);
    /// if false (default), submits directly via `PublicChainFeed::send_raw_transaction`
    /// supporting SIMD-0385 Transaction v1 (`<= 4,096 B`) for multi-instruction bundles.
    pub submit_self_funded_via_relayer: bool,
    /// Optional explicit retirement reason recorded in `.vault`.
    pub retirement_reason: Option<String>,
}

/// Outcome of auto-shielding a one-time Stealth Receive address into Master Vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StealthAutoShieldReport {
    pub stealth_index: u64,
    pub stealth_address: SolanaPubkey,
    pub plan: CleanSweepPlan,
    pub warnings: Vec<TrappedRentWarning>,
    pub executed_tx_signatures: Vec<String>,
    pub tx_wire_versions: Vec<(SolanaTxWireVersion, usize)>,
    pub shielded_spl_deposits: Vec<(String, u64, String)>,
    pub shielded_sol_deposit_lamports: u64,
    pub post_sweep_sol_lamports: u64,
    pub retired_permanently: bool,
}

/// Outcome of executing Clean Sweep & Burn + permanent retirement on a Ghost Compartment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanSweepExecutionReport {
    pub ghost_id: Uuid,
    pub ghost_address: SolanaPubkey,
    pub plan: CleanSweepPlan,
    pub warnings: Vec<TrappedRentWarning>,
    pub executed_tx_signatures: Vec<String>,
    pub tx_wire_versions: Vec<(SolanaTxWireVersion, usize)>,
    pub shielded_spl_deposits: Vec<(String, u64, String)>,
    pub shielded_sol_deposit_lamports: u64,
    pub post_sweep_sol_lamports: u64,
    pub retired_permanently: bool,
}

/// Read-only Clean Sweep / Stealth Auto-Shield preview computed from live on-chain balances
/// via the pure formally-verified `clean_sweep_plan.rs` planner (zero transactions broadcast).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepPreview {
    pub wallet_address: SolanaPubkey,
    pub sol_lamports: u64,
    pub token_account_count: usize,
    pub plan: CleanSweepPlan,
    pub warnings: Vec<TrappedRentWarning>,
}

/// Completed on-chain sweep result prior to vault retirement persistence (lets callers avoid
/// holding `UnlockedVault` mutexes across async network/proving operations).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutedWalletSweep {
    pub plan: CleanSweepPlan,
    pub warnings: Vec<TrappedRentWarning>,
    pub executed_tx_signatures: Vec<String>,
    pub tx_wire_versions: Vec<(SolanaTxWireVersion, usize)>,
    pub shielded_spl_deposits: Vec<(String, u64, String)>,
    pub shielded_sol_deposit_lamports: u64,
    pub post_sweep_sol_lamports: u64,
}

/// Returns the canonical retirement reason string for a completed Stealth Receive auto-shield.
pub fn default_stealth_retirement_reason(plan: &CleanSweepPlan) -> String {
    match plan.sol_disposition {
        SolDisposition::SweepExactZeroToPrivacyCash { .. } => {
            "Auto-shielded SOL to Master Vault (exact 0 SOL remaining)".to_string()
        }
        SolDisposition::FlashSponsoredZeroSolSplOnly { .. } => {
            "Auto-shielded 0-SOL SPL via 1-tx atomic flash-sponsor (exact 0 SOL & 0 ATAs)"
                .to_string()
        }
        SolDisposition::AbandonSubDustInPlace { .. } => {
            "Sub-dust below nullifier-rent floor abandoned in place (zero cross-wallet link)"
                .to_string()
        }
        SolDisposition::AlreadyExactZero => "Stealth address empty (0 SOL) — retired".to_string(),
    }
}

/// Returns the canonical retirement reason string for a completed Ghost Clean Sweep & Burn.
pub fn default_ghost_retirement_reason(warnings: &[TrappedRentWarning]) -> String {
    if warnings.is_empty() {
        "Clean Sweep & Burn complete (exact 0 SOL, permanently retired)".to_string()
    } else {
        format!(
            "Clean Sweep & Burn complete ({} skipped trapped-rent warning(s), permanently retired)",
            warnings.len()
        )
    }
}

/// Computes a read-only Clean Sweep / Stealth Auto-Shield preview for `wallet_pk` using live
/// on-chain balances and Privacy Cash config, verified against `clean_sweep_plan.rs`.
pub async fn preview_wallet_clean_sweep(
    client: &PrivacyCashClient,
    wallet_pk: SolanaPubkey,
    options: &CleanSweepExecutionOptions,
) -> Result<SweepPreview, RailError> {
    let wallet_sol = client.chain_feed().fetch_account_lamports(&wallet_pk).await?;
    let token_accounts = client
        .chain_feed()
        .fetch_owner_token_accounts(&wallet_pk)
        .await?;
    let (sol_tree_pda, _) = crate::protocol::derive_sol_tree_pda(&client.program_pubkey())?;
    let sol_tree = client.chain_feed().fetch_tree_account(&sol_tree_pda).await?;
    let onchain_cfg =
        fetch_onchain_global_config(client.chain_feed(), &client.program_pubkey()).await?;
    let active_relayer = client.active_relayer()?;

    let flash_relayer = options
        .flash_sponsor_relayer
        .clone()
        .or_else(|| {
            if active_relayer.flash_sponsor_pubkey.is_some() {
                Some(active_relayer.clone())
            } else {
                None
            }
        });
    let allow_flash_sponsor = flash_relayer
        .as_ref()
        .and_then(|r| r.flash_sponsor_pubkey)
        .is_some();

    let live_nullifier_rent = client.chain_feed().fetch_nullifier_pair_rent_lamports().await?;
    let mut ctx = SweepContext::standard(wallet_sol, allow_flash_sponsor);
    ctx.nullifier_rent_lamports = live_nullifier_rent;
    ctx.dust_floor_lamports = live_nullifier_rent
        .saturating_add(ctx.per_tx_fee_lamports)
        .saturating_add(7_960);
    ctx.deposit_fee_bps = onchain_cfg.deposit_fee_rate;
    ctx.max_allowed_deposit_fee_bps = active_relayer.max_allowed_fee_bps;
    ctx.max_sol_deposit_lamports = sol_tree.max_deposit_amount;

    let sweep_inputs: Vec<AccountSweepInput> = token_accounts
        .iter()
        .enumerate()
        .map(|(i, acct)| {
            let flags = options
                .mint_flags
                .get(&acct.mint)
                .copied()
                .unwrap_or_else(Token2022MintSweepFlags::permissive_default);
            let conf_ready = options.confidential_contexts.contains_key(&acct.address);
            acct.to_sweep_input(i as u32, client.network(), flags, conf_ready)
        })
        .collect();

    let plan = plan_clean_sweep(ctx, &sweep_inputs)
        .map_err(|e| RailError::Protocol(format!("clean_sweep_plan rejected sweep: {e}")))?;
    verify_clean_sweep_invariants(ctx, &sweep_inputs, &plan)
        .map_err(|e| RailError::Protocol(format!("clean_sweep_plan invariant violation: {e}")))?;
    let warnings = plan.warnings.clone();

    Ok(SweepPreview {
        wallet_address: wallet_pk,
        sol_lamports: wallet_sol,
        token_account_count: token_accounts.len(),
        plan,
        warnings,
    })
}

/// Auto-shields incoming SOL (`> ~0.00192 SOL`) or `0 SOL` USDC/USDT/SPL (via 1-tx atomic
/// flash-sponsor) from an active one-time Stealth Receive address directly into the Master Vault's
/// shielded UTXO pubkey, then permanently retires the one-time Stealth Receive address and wipes
/// its private key from `.vault`.
pub async fn auto_shield_stealth_receive(
    client: &PrivacyCashClient,
    vault: &mut UnlockedVault,
    stealth_index: u64,
    options: CleanSweepExecutionOptions,
) -> Result<StealthAutoShieldReport, RailError> {
    let record = vault
        .get_stealth_receive_record(stealth_index)
        .ok_or_else(|| RailError::Protocol("stealth receive address not found".to_string()))?
        .clone();
    // Enforce pure policy retirement gate & acquire zeroize-on-drop SigningKey strictly in RAM.
    let signing_key = vault
        .stealth_signing_key_for_sweep(stealth_index)
        .map_err(|e| RailError::Protocol(e.to_string()))?;

    let inner =
        execute_wallet_clean_sweep_with_signer(client, &signing_key, record.pubkey, &options)
            .await?;

    // Permanently retire the one-time Stealth Receive address & cryptographically wipe its secret key.
    let reason = options
        .retirement_reason
        .unwrap_or_else(|| default_stealth_retirement_reason(&inner.plan));
    let primary_sig = inner.executed_tx_signatures.last().cloned();
    vault
        .retire_stealth_receive_address(stealth_index, reason, primary_sig)
        .map_err(|e| RailError::Internal(e.to_string()))?;

    Ok(StealthAutoShieldReport {
        stealth_index,
        stealth_address: record.pubkey,
        plan: inner.plan,
        warnings: inner.warnings,
        executed_tx_signatures: inner.executed_tx_signatures,
        tx_wire_versions: inner.tx_wire_versions,
        shielded_spl_deposits: inner.shielded_spl_deposits,
        shielded_sol_deposit_lamports: inner.shielded_sol_deposit_lamports,
        post_sweep_sol_lamports: inner.post_sweep_sol_lamports,
        retired_permanently: true,
    })
}

/// Executes Clean Sweep & Burn (SPL + Token-2022) on an active Ghost Compartment using the pure
/// `clean_sweep_plan.rs` planner, sweeps reclaimed rent + remaining SOL into Privacy Cash leaving
/// exact `0 SOL` (or abandons sub-dust `<= ~0.00192 SOL` in place), and permanently locks/retires
/// the Ghost Wallet via `policy.rs` while cryptographically wiping its private key from `.vault`.
pub async fn clean_sweep_and_retire_ghost(
    client: &PrivacyCashClient,
    vault: &mut UnlockedVault,
    ghost_id: Uuid,
    options: CleanSweepExecutionOptions,
) -> Result<CleanSweepExecutionReport, RailError> {
    let ghost = vault
        .get_ghost_compartment(ghost_id)
        .ok_or_else(|| RailError::Protocol("ghost compartment not found".to_string()))?
        .clone();
    // Enforce pure policy retirement gate & acquire zeroize-on-drop SigningKey strictly in RAM.
    let signing_key = vault
        .ghost_signing_key_for_sweep(ghost_id)
        .map_err(|e| RailError::Protocol(e.to_string()))?;

    let inner =
        execute_wallet_clean_sweep_with_signer(client, &signing_key, ghost.pubkey, &options).await?;

    // Permanently retire & lock the Ghost Compartment via `policy.rs` and wipe its secret key.
    let reason = options
        .retirement_reason
        .unwrap_or_else(|| default_ghost_retirement_reason(&inner.warnings));
    vault
        .retire_ghost_compartment(ghost_id, reason)
        .map_err(|e| RailError::Internal(e.to_string()))?;

    Ok(CleanSweepExecutionReport {
        ghost_id,
        ghost_address: ghost.pubkey,
        plan: inner.plan,
        warnings: inner.warnings,
        executed_tx_signatures: inner.executed_tx_signatures,
        tx_wire_versions: inner.tx_wire_versions,
        shielded_spl_deposits: inner.shielded_spl_deposits,
        shielded_sol_deposit_lamports: inner.shielded_sol_deposit_lamports,
        post_sweep_sol_lamports: inner.post_sweep_sol_lamports,
        retired_permanently: true,
    })
}

/// Executes the full on-chain Clean Sweep & Burn / Stealth Auto-Shield flow using an already
/// extracted zeroize-on-drop `SigningKey`, without holding any `UnlockedVault` lock across `.await`.
///
/// Callers MUST permanently retire the Stealth Receive address or Ghost Compartment in `.vault`
/// immediately after this succeeds.
pub async fn execute_wallet_clean_sweep_with_signer(
    client: &PrivacyCashClient,
    wallet_signer: &SigningKey,
    wallet_pk: SolanaPubkey,
    options: &CleanSweepExecutionOptions,
) -> Result<ExecutedWalletSweep, RailError> {
    if SolanaPubkey::new(wallet_signer.verifying_key().to_bytes()) != wallet_pk {
        return Err(RailError::Protocol(
            "sweep signer key does not match target wallet pubkey".to_string(),
        ));
    }

    // 1. Inspect on-chain SOL balance, SPL + Token-2022 accounts, and live Privacy Cash config.
    let wallet_sol = client.chain_feed().fetch_account_lamports(&wallet_pk).await?;
    let token_accounts = client
        .chain_feed()
        .fetch_owner_token_accounts(&wallet_pk)
        .await?;
    let sol_sync = client.sync_asset("SOL").await?;
    let onchain_cfg =
        fetch_onchain_global_config(client.chain_feed(), &client.program_pubkey()).await?;
    let active_relayer = client.active_relayer()?;

    let flash_relayer = options
        .flash_sponsor_relayer
        .clone()
        .or_else(|| {
            if active_relayer.flash_sponsor_pubkey.is_some() {
                Some(active_relayer.clone())
            } else {
                None
            }
        });
    let allow_flash_sponsor = flash_relayer
        .as_ref()
        .and_then(|r| r.flash_sponsor_pubkey)
        .is_some();

    let live_nullifier_rent = client.chain_feed().fetch_nullifier_pair_rent_lamports().await?;
    let mut ctx = SweepContext::standard(wallet_sol, allow_flash_sponsor);
    ctx.nullifier_rent_lamports = live_nullifier_rent;
    ctx.dust_floor_lamports = live_nullifier_rent
        .saturating_add(ctx.per_tx_fee_lamports)
        .saturating_add(7_960);
    ctx.deposit_fee_bps = onchain_cfg.deposit_fee_rate;
    ctx.max_allowed_deposit_fee_bps = active_relayer.max_allowed_fee_bps;
    ctx.max_sol_deposit_lamports = sol_sync.max_deposit_amount;

    // 2. Map every SPL / Token-2022 account into the pure verification core input.
    let sweep_inputs: Vec<AccountSweepInput> = token_accounts
        .iter()
        .enumerate()
        .map(|(i, acct)| {
            let flags = options
                .mint_flags
                .get(&acct.mint)
                .copied()
                .unwrap_or_else(Token2022MintSweepFlags::permissive_default);
            let conf_ready = options.confidential_contexts.contains_key(&acct.address);
            acct.to_sweep_input(i as u32, client.network(), flags, conf_ready)
        })
        .collect();

    // 3. Plan & formally verify all conservation / anti-leak invariants before sending any tx.
    let plan = plan_clean_sweep(ctx, &sweep_inputs)
        .map_err(|e| RailError::Protocol(format!("clean_sweep_plan rejected sweep: {e}")))?;
    verify_clean_sweep_invariants(ctx, &sweep_inputs, &plan)
        .map_err(|e| RailError::Protocol(format!("clean_sweep_plan invariant violation: {e}")))?;

    let mut executed_tx_signatures = Vec::new();
    let mut tx_wire_versions = Vec::new();
    let mut shielded_spl_deposits = Vec::new();
    let mut shielded_sol_deposit_lamports = 0u64;

    // 4. Build ordered SPL / Token-2022 cleanup instructions (`Harvest`, `ApplyPending`, `Empty`, `Burn`, `CloseAccount`).
    let cleanup_ixs = build_cleanup_instructions(
        &wallet_pk,
        &token_accounts,
        &plan.account_actions,
        &options.confidential_contexts,
    )?;

    let has_self_funded_spl = plan.account_actions.iter().any(|a| {
        matches!(
            a,
            AccountAction::ShieldSupportedSplThenClose {
                via_flash_sponsor: false,
                ..
            }
        )
    });

    // If self-funded SPL deposits will execute, run non-SPL cleanup FIRST so reclaimed rent
    // increases liquid SOL before `transact_spl` pays nullifier rent.
    let mut cleanup_already_executed = false;
    if !cleanup_ixs.is_empty() && has_self_funded_spl {
        let blockhash = client.chain_feed().fetch_latest_blockhash().await?;
        let (tx_bytes, local_sig, wire_ver) = client
            .compile_and_sign_instruction_bundle(
                wallet_signer,
                &blockhash,
                &cleanup_ixs,
                &active_relayer,
                false,
            )
            .await?;
        let sig = client.chain_feed().send_raw_transaction(&tx_bytes).await?;
        executed_tx_signatures.push(if sig.is_empty() { local_sig } else { sig });
        tx_wire_versions.push((wire_ver, tx_bytes.len()));
        cleanup_already_executed = true;
    }

    // 5. Execute every planned `ShieldSupportedSplThenClose` action (self-funded OR 1-tx atomic flash-sponsor).
    for action in &plan.account_actions {
        if let AccountAction::ShieldSupportedSplThenClose {
            account_index,
            token_amount,
            reclaimed_rent_lamports,
            via_flash_sponsor,
            ..
        } = *action
        {
            let acct = &token_accounts[account_index as usize];
            let asset_spec = resolve_asset_by_mint(&acct.mint, client.network())?;

            if via_flash_sponsor {
                let sponsor_relayer = flash_relayer.as_ref().ok_or_else(|| {
                    RailError::Protocol(
                        "flash-sponsor planned without configured flash_sponsor_relayer".to_string(),
                    )
                })?;
                let sponsor_pk = sponsor_relayer.flash_sponsor_pubkey.ok_or_else(|| {
                    RailError::Protocol("flash_sponsor_relayer missing sponsor pubkey".to_string())
                })?;

                let (_proven, transact_spl_ix) = client
                    .prepare_deposit_instruction(
                        asset_spec.symbol,
                        token_amount,
                        &wallet_pk,
                        sponsor_relayer,
                    )
                    .await?;

                // Exact 3-instruction 1-tx atomic flash-sponsor bundle:
                // Ix 0: Sponsor fronts exact 1,907,040 lamports (2x NullifierAccount rent) -> Stealth
                // Ix 1: PrivacyCash::transact_spl shields 100% of SPL -> Master Vault UTXO pubkey
                // Ix 2: SPL::CloseAccount closes empty ATA, returning 2,039,280 lamports -> Sponsor
                let ix0_transfer = build_system_transfer_ix(
                    &sponsor_pk,
                    &wallet_pk,
                    live_nullifier_rent,
                );
                let ix2_close = build_spl_close_account_ix(
                    &spl_token_program_pubkey(),
                    &acct.address,
                    &sponsor_pk,
                    &wallet_pk,
                );

                let lookup_tables = match sponsor_relayer.lookup_table_address {
                    Some(alt_addr) => client
                        .chain_feed()
                        .fetch_address_lookup_table(&alt_addr)
                        .await
                        .ok()
                        .into_iter()
                        .collect::<Vec<_>>(),
                    None => Vec::new(),
                };
                let blockhash = client.chain_feed().fetch_latest_blockhash().await?;
                let partial = build_partially_signed_tx_for_sponsor(
                    sponsor_pk,
                    wallet_signer,
                    &blockhash,
                    &[ix0_transfer, transact_spl_ix, ix2_close],
                    &lookup_tables,
                    TxV1Config::privacy_cash_default(),
                )?;

                let req = RelayerFlashSponsorSplRequest {
                    partially_signed_transaction: BASE64.encode(&partial.tx_bytes),
                    stealth_signer: wallet_pk.to_base58(),
                    mint_address: acct.mint.to_base58(),
                    sponsor_advance_lamports: live_nullifier_rent,
                    expected_reclaimed_rent_lamports: reclaimed_rent_lamports,
                };
                let sig = client
                    .relayer_transport()
                    .submit_flash_sponsor_spl(sponsor_relayer, &req)
                    .await?;
                tx_wire_versions.push((partial.version, partial.tx_bytes.len()));
                executed_tx_signatures.push(sig.clone());
                shielded_spl_deposits.push((asset_spec.symbol.to_string(), token_amount, sig));
            } else {
                // Self-funded Privacy Cash SPL deposit + CloseAccount into self in ONE atomic tx!
                let (_proven, transact_spl_ix) = client
                    .prepare_deposit_instruction(
                        asset_spec.symbol,
                        token_amount,
                        &wallet_pk,
                        &active_relayer,
                    )
                    .await?;
                let close_ix = build_spl_close_account_ix(
                    &spl_token_program_pubkey(),
                    &acct.address,
                    &wallet_pk,
                    &wallet_pk,
                );
                let blockhash = client.chain_feed().fetch_latest_blockhash().await?;
                // Compile v0+ALT if it fits <= 1,232 B, otherwise SIMD-0385 v1 <= 4,096 B.
                let (tx_bytes, local_sig, wire_ver) = client
                    .compile_and_sign_instruction_bundle(
                        wallet_signer,
                        &blockhash,
                        &[transact_spl_ix, close_ix],
                        &active_relayer,
                        false,
                    )
                    .await?;
                let sig = if options.submit_self_funded_via_relayer
                    && wire_ver == SolanaTxWireVersion::V0
                {
                    let req = RelayerSignedDepositRequest {
                        signed_transaction: BASE64.encode(&tx_bytes),
                        sender_address: wallet_pk.to_base58(),
                        mint_address: Some(acct.mint.to_base58()),
                    };
                    client
                        .relayer_transport()
                        .submit_signed_deposit(&active_relayer, true, &req)
                        .await?
                } else {
                    client.chain_feed().send_raw_transaction(&tx_bytes).await?
                };
                let final_sig = if sig.is_empty() { local_sig } else { sig };
                tx_wire_versions.push((wire_ver, tx_bytes.len()));
                executed_tx_signatures.push(final_sig.clone());
                shielded_spl_deposits.push((asset_spec.symbol.to_string(), token_amount, final_sig));
            }
        }
    }

    // 6. Execute final SOL disposition (exact `0 SOL` sweep bundled with any remaining cleanup,
    //    OR sub-dust abandoned cleanly in place).
    match plan.sol_disposition {
        SolDisposition::SweepExactZeroToPrivacyCash {
            deposit_lamports, ..
        } => {
            let (_proven, sol_transact_ix) = client
                .prepare_deposit_instruction("SOL", deposit_lamports, &wallet_pk, &active_relayer)
                .await?;
            let mut final_ixs = Vec::new();
            if !cleanup_already_executed && !cleanup_ixs.is_empty() {
                // Bundle ALL SPL + Token-2022 Harvest/Empty/Burn/CloseAccount instructions
                // directly with the final Privacy Cash SOL deposit so rent reclaims & deposits
                // atomically in ONE transaction leaving exact `0 SOL`!
                final_ixs.extend(cleanup_ixs);
            }
            final_ixs.push(sol_transact_ix);

            let use_relayer = options.submit_self_funded_via_relayer && final_ixs.len() == 1;
            let blockhash = client.chain_feed().fetch_latest_blockhash().await?;
            let (tx_bytes, local_sig, wire_ver) = client
                .compile_and_sign_instruction_bundle(
                    wallet_signer,
                    &blockhash,
                    &final_ixs,
                    &active_relayer,
                    use_relayer,
                )
                .await?;
            let sig = if use_relayer {
                let req = RelayerSignedDepositRequest {
                    signed_transaction: BASE64.encode(&tx_bytes),
                    sender_address: wallet_pk.to_base58(),
                    mint_address: None,
                };
                client
                    .relayer_transport()
                    .submit_signed_deposit(&active_relayer, false, &req)
                    .await?
            } else {
                client.chain_feed().send_raw_transaction(&tx_bytes).await?
            };
            let final_sig = if sig.is_empty() { local_sig } else { sig };
            tx_wire_versions.push((wire_ver, tx_bytes.len()));
            executed_tx_signatures.push(final_sig);
            shielded_sol_deposit_lamports = deposit_lamports;
        }
        SolDisposition::FlashSponsoredZeroSolSplOnly { .. }
        | SolDisposition::AbandonSubDustInPlace { .. }
        | SolDisposition::AlreadyExactZero => {
            // No SOL deposit tx: either already exact 0 SOL (including flash-sponsored SPL),
            // or sub-dust permanently abandoned in place (zero cross-wallet link).
        }
    }

    // 7. Re-query on-chain post-sweep SOL balance to confirm exact conservation!
    //    When transactions were just submitted directly via `sendTransaction`, Solana confirmation
    //    can take several seconds, so poll briefly until the confirmed balance matches.
    let mut post_sweep_sol_lamports = client.chain_feed().fetch_account_lamports(&wallet_pk).await?;
    if !executed_tx_signatures.is_empty()
        && post_sweep_sol_lamports != plan.expected_post_sweep_sol_lamports
    {
        for _ in 0..15 {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            post_sweep_sol_lamports = client.chain_feed().fetch_account_lamports(&wallet_pk).await?;
            if post_sweep_sol_lamports == plan.expected_post_sweep_sol_lamports {
                break;
            }
        }
    }
    if post_sweep_sol_lamports != plan.expected_post_sweep_sol_lamports {
        return Err(RailError::Protocol(format!(
            "post-sweep SOL balance mismatch: expected {}, observed {}",
            plan.expected_post_sweep_sol_lamports, post_sweep_sol_lamports
        )));
    }

    let warnings = plan.warnings.clone();
    Ok(ExecutedWalletSweep {
        plan,
        warnings,
        executed_tx_signatures,
        tx_wire_versions,
        shielded_spl_deposits,
        shielded_sol_deposit_lamports,
        post_sweep_sol_lamports,
    })
}

fn build_cleanup_instructions(
    wallet_pk: &SolanaPubkey,
    accounts: &[ParsedTokenAccount],
    actions: &[AccountAction],
    confidential_contexts: &BTreeMap<SolanaPubkey, ConfidentialCleanupContext>,
) -> Result<Vec<SolanaInstruction>, RailError> {
    let mut ixs = Vec::new();
    for action in actions {
        match *action {
            AccountAction::UnwrapNativeWsolClose { account_index, .. } => {
                let acct = &accounts[account_index as usize];
                ixs.push(build_spl_close_account_ix(
                    &acct.program_id,
                    &acct.address,
                    wallet_pk,
                    wallet_pk,
                ));
            }
            AccountAction::CleanupAndClose {
                account_index,
                harvest_transfer_fee,
                harvest_confidential_fee,
                apply_confidential_pending,
                empty_confidential_account,
                burn_amount,
                ..
            } => {
                let acct = &accounts[account_index as usize];
                // Strict Token-2022 & SPL on-chain order (`processor.rs:1156-1443`):
                // 1. TransferFee::HarvestWithheldTokensToMint (`[26, 4]`)
                if harvest_transfer_fee {
                    ixs.push(build_token2022_harvest_withheld_tokens_to_mint_ix(
                        &acct.mint,
                        &[acct.address],
                    ));
                }
                // 2. ConfidentialTransferFee::HarvestWithheldTokensToMint (`[37, 3]`)
                if harvest_confidential_fee {
                    ixs.push(build_token2022_harvest_confidential_withheld_to_mint_ix(
                        &acct.mint,
                        &[acct.address],
                    ));
                }
                // 3. ConfidentialTransfer::ApplyPendingBalance (`[27, 8, ...]`)
                if apply_confidential_pending {
                    let ctx = confidential_contexts.get(&acct.address).ok_or_else(|| {
                        RailError::Protocol(format!(
                            "missing ConfidentialCleanupContext for {}",
                            acct.address
                        ))
                    })?;
                    ixs.push(build_token2022_apply_pending_balance_ix(
                        &acct.address,
                        wallet_pk,
                        acct.confidential_pending_credit_counter,
                        &ctx.new_decryptable_available_balance,
                    ));
                }
                // 4. Optional Withdraw + ConfidentialTransfer::EmptyAccount (`[27, 4, offset]`)
                if empty_confidential_account {
                    let ctx = confidential_contexts.get(&acct.address).ok_or_else(|| {
                        RailError::Protocol(format!(
                            "missing ConfidentialCleanupContext for {}",
                            acct.address
                        ))
                    })?;
                    for w_ix in &ctx.withdraw_instructions {
                        ixs.push(w_ix.clone());
                    }
                    ixs.push(build_token2022_empty_confidential_account_ix(
                        &acct.address,
                        &ctx.empty_proof_account,
                        wallet_pk,
                        ctx.empty_proof_instruction_offset,
                    ));
                    if let Some(ref verify_ix) = ctx.inline_verify_zero_ciphertext_ix {
                        ixs.push(verify_ix.clone());
                    }
                }
                // 5. SPL / Token-2022 Burn (`[8, amount]`)
                if burn_amount > 0 {
                    ixs.push(build_spl_burn_ix(
                        &acct.program_id,
                        &acct.address,
                        &acct.mint,
                        wallet_pk,
                        burn_amount,
                    ));
                }
                // 6. SPL / Token-2022 CloseAccount (`[9]`, destination = wallet itself!)
                ixs.push(build_spl_close_account_ix(
                    &acct.program_id,
                    &acct.address,
                    wallet_pk,
                    wallet_pk,
                ));
            }
            AccountAction::ShieldSupportedSplThenClose { .. }
            | AccountAction::SkipWithTrappedRent { .. } => {}
        }
    }
    Ok(ixs)
}
